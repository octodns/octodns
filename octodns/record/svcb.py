#
# This file describes the SVCB records as defined in RFC 9460
# It also supports the 'ech' SvcParam as defined in draft-ietf-tls-svcb-ech-02,
# 'dohpath' as defined in RFC 9461, 'ohttp' as defined in RFC 9540, and
# 'tls-supported-groups' as defined in draft-ietf-tls-key-share-prediction
#

import re
from base64 import b64decode, b64encode
from ipaddress import AddressValueError, IPv4Address, IPv6Address

from ..deprecation import deprecated
from ..equality import EqualityTupleMixin
from ..idna import idna_encode
from .base import (
    Record,
    ValuesMixin,
    _deprecated_parse_rdata_text,
    _deprecated_rdata_text,
    unquote,
)
from .rr import RdataParseError
from .target import _check_target_format, _check_target_trailing_dot
from .validator import (
    ValidationReason,
    ValueValidator,
    values_required_validator,
)

SUPPORTED_PARAMS = {}

# an RFC 6570 expression with a variable named `dns`, e.g. `{?dns}`
_dohpath_dns_variable_re = re.compile(
    r'\{[+#./;?&]?(?:[^{},]*,)*dns(?::\d+|\*)?(?:,[^{}]*)?\}'
)

# the generic form of a SvcParamKey. Key numbers have at most 5 digits, anything
# longer can't be a registered key
_generic_svcparamkey_re = re.compile(r'key0*([0-9]{1,5})')


def validate_svcparam_port(svcparamvalue, validator_id=None):
    reasons = []
    try:
        port = int(svcparamvalue)
        if 0 < port > 65535:
            reasons.append(
                ValidationReason(
                    f'port {port} is not a valid number',
                    validator_id=validator_id,
                )
            )
    # OverflowError is an infinite float
    except (OverflowError, TypeError, ValueError):
        reasons.append(
            ValidationReason('port is not a number', validator_id=validator_id)
        )
    return reasons


def validate_list(svcparamkey, svcparamvalue, validator_id=None):
    if not isinstance(svcparamvalue, list):
        return [
            ValidationReason(
                f'{svcparamkey} is not a list', validator_id=validator_id
            )
        ]
    return list()


def validate_svcparam_alpn(svcparamvalue, validator_id=None):
    reasons = validate_list('alpn', svcparamvalue, validator_id=validator_id)
    if len(reasons) != 0:
        return reasons
    if not svcparamvalue:
        return [ValidationReason('missing value(s)', validator_id=validator_id)]
    # alpn ids are literal values of any octets, quoted and escaped when
    # rendered, so unlike TXT-style chunked values there are no escaping or
    # character set rules to check here
    for alpn_id in svcparamvalue:
        if alpn_id is None:
            reasons.append(
                ValidationReason('missing value(s)', validator_id=validator_id)
            )
    return reasons


def validate_svcparam_iphint(ip_version, svcparamvalue, validator_id=None):
    reasons = validate_list(
        f'ipv{ip_version}hint', svcparamvalue, validator_id=validator_id
    )
    if len(reasons) != 0:
        return reasons
    for address in svcparamvalue:
        try:
            # the address classes also take integers, which aren't addresses
            # as far as presentation format goes
            if not isinstance(address, str):
                raise AddressValueError()
            if ip_version == 4:
                IPv4Address(address)
            if ip_version == 6:
                IPv6Address(address)
        except AddressValueError:
            reasons.append(
                ValidationReason(
                    f'ipv{ip_version}hint "{address}" is not a valid IPv{ip_version} address',
                    validator_id=validator_id,
                )
            )
    return reasons


def validate_svcparam_ipv4hint(svcparamvalue, validator_id=None):
    return validate_svcparam_iphint(4, svcparamvalue, validator_id=validator_id)


def validate_svcparam_ipv6hint(svcparamvalue, validator_id=None):
    return validate_svcparam_iphint(6, svcparamvalue, validator_id=validator_id)


def validate_svcparam_mandatory(svcparamvalue, validator_id=None):
    reasons = validate_list(
        'mandatory', svcparamvalue, validator_id=validator_id
    )
    if len(reasons) != 0:
        return reasons
    # number of times each key has been seen, in either spelling
    seen = {}
    for mandatory in svcparamvalue:
        if not isinstance(mandatory, str) or (
            mandatory not in SUPPORTED_PARAMS.keys()
            and not mandatory.startswith('key')
        ):
            reasons.append(
                ValidationReason(
                    f'unsupported SvcParam "{mandatory}" in mandatory',
                    validator_id=validator_id,
                )
            )
            continue
        if mandatory.startswith('key'):
            reasons += validate_svckey_number(
                mandatory, validator_id=validator_id
            )
        key = _canonical_svcparamkey(mandatory)
        seen[key] = seen.get(key, 0) + 1
        # only once, however many times it's repeated
        if seen[key] == 2:
            reasons.append(
                ValidationReason(
                    f'SvcParam "{key}" is listed twice in mandatory',
                    validator_id=validator_id,
                )
            )
    return reasons


def validate_svcparam_ech(svcparamvalue, validator_id=None):
    try:
        b64decode(svcparamvalue, validate=True)
    # ValueError covers binascii.Error as well as a value with non-ASCII
    # characters, which b64decode refuses before it gets to decoding.
    # TypeError is a value that isn't a string
    except (TypeError, ValueError):
        return [
            ValidationReason(
                'ech SvcParam is invalid Base64', validator_id=validator_id
            )
        ]
    return []


def validate_svcparam_dohpath(svcparamvalue, validator_id=None):
    # cc https://datatracker.ietf.org/doc/html/rfc9461#name-new-svcparamkey-dohpath
    if not isinstance(svcparamvalue, str):
        return [
            ValidationReason(
                'dohpath is not a string', validator_id=validator_id
            )
        ]
    reasons = []
    if not svcparamvalue.startswith('/'):
        reasons.append(
            ValidationReason(
                f'dohpath "{svcparamvalue}" does not start with "/"',
                validator_id=validator_id,
            )
        )
    if not _dohpath_dns_variable_re.search(svcparamvalue):
        reasons.append(
            ValidationReason(
                f'dohpath "{svcparamvalue}" does not contain a "dns" variable',
                validator_id=validator_id,
            )
        )
    return reasons


def _tls_group(item):
    '''Get the number of a TLS group written as a ``tls-supported-groups`` item.

    :param item: decimal group number, a ``str`` or an ``int``
    :returns: the number
    :rtype: int
    :raises ValueError: if ``item`` isn't a number from 0 to 65535
    '''
    if isinstance(item, str) and item.isascii() and item.isdigit():
        # without the padding, however much there is, so that it doesn't
        # count toward the limit on the digits int() takes
        item = int(item.lstrip('0') or '0')
    if isinstance(item, bool) or not isinstance(item, int):
        raise ValueError('group is not a number')
    if not 0 <= item <= 65535:
        raise ValueError('group is out of range')
    return item


def validate_svcparam_tls_supported_groups(svcparamvalue, validator_id=None):
    reasons = validate_list(
        'tls-supported-groups', svcparamvalue, validator_id=validator_id
    )
    if len(reasons) != 0:
        return reasons
    if not svcparamvalue:
        return [ValidationReason('missing value(s)', validator_id=validator_id)]
    # number of times each group has been seen
    seen = {}
    for item in svcparamvalue:
        try:
            group = _tls_group(item)
        except ValueError:
            reasons.append(
                ValidationReason(
                    f'tls-supported-groups "{item}" is not a valid TLS group number',
                    validator_id=validator_id,
                )
            )
            continue
        seen[group] = seen.get(group, 0) + 1
        # only once, however many times it's repeated
        if seen[group] == 2:
            reasons.append(
                ValidationReason(
                    f'tls-supported-groups "{group}" is listed twice',
                    validator_id=validator_id,
                )
            )
    return reasons


def validate_svckey_number(paramkey, validator_id=None):
    try:
        paramkeynum = int(paramkey[3:])
        if 7 < paramkeynum > 65535:
            return [
                ValidationReason(
                    f'SvcParam key "{paramkey}" has wrong key number',
                    validator_id=validator_id,
                )
            ]
    except ValueError:
        return [
            ValidationReason(
                f'SvcParam key "{paramkey}" has wrong format',
                validator_id=validator_id,
            )
        ]
    return []


def _charstring_encode(value, quote=False):
    '''Encode a decoded SvcParam value as a presentation char-string.

    Values that are unambiguous without quotes are returned bare, anything else
    is quoted and escaped per RFC 9460 Appendix A.

    :param value: decoded value, converted with ``str`` when it isn't one
    :param bool quote: quote the value even when it doesn't need it
    :returns: the char-string
    :rtype: str
    '''
    value = str(value)
    # surrogateescape carries octets that aren't valid UTF-8, see
    # _charstring_decode
    octets = value.encode('utf-8', 'surrogateescape')
    # _charstring_decode strips a surrounding pair of single quotes, so a value
    # that really has them can't be left bare
    single_quoted = len(value) >= 2 and value[0] == value[-1] == "'"
    if (
        not quote
        and octets
        and not single_quoted
        and all(0x21 <= o <= 0x7E and o not in b'";()\\' for o in octets)
    ):
        return value
    pieces = []
    for octet in octets:
        if octet in b'"\\':
            pieces.append(f'\\{chr(octet)}')
        elif 0x20 <= octet <= 0x7E:
            pieces.append(chr(octet))
        else:
            pieces.append(f'\\{octet:03d}')
    return f'"{"".join(pieces)}"'


def _charstring_decode(raw):
    '''Decode a presentation char-string, the inverse of `_charstring_encode`.

    :param str raw: char-string, quoted or not, with its escapes intact
    :returns: the decoded value, octets that aren't valid UTF-8 are represented
              using ``surrogateescape``
    :rtype: str
    :raises octodns.record.rr.RdataParseError: if ``raw`` has a bad escape
    '''
    # not part of the presentation format, but has always been accepted. A
    # final quote that's escaped, an odd number of backslashes before it, is
    # part of the value and doesn't close anything
    if len(raw) >= 2 and raw[0] == raw[-1] == "'":
        body = raw[:-1]
        if (len(body) - len(body.rstrip('\\'))) % 2 == 0:
            raw = body[1:]
    octets = bytearray()
    i = 0
    while i < len(raw):
        char = raw[i]
        i += 1
        if char == '"':
            continue
        if char == '\\':
            char = raw[i : i + 1]
            if not char:
                raise RdataParseError(f'trailing backslash in {raw}')
            if char in '0123456789':
                ddd = raw[i : i + 3]
                if (
                    len(ddd) != 3
                    or not (ddd.isascii() and ddd.isdigit())
                    or int(ddd) > 255
                ):
                    raise RdataParseError(f'invalid escape \\{ddd} in {raw}')
                octets.append(int(ddd))
                i += 3
                continue
            i += 1
        octets += char.encode('utf-8', 'surrogateescape')
    return octets.decode('utf-8', 'surrogateescape')


def _split_fields(value):
    '''Split RDATA presentation text on whitespace outside of double quotes.

    :param str value: RDATA in DNS master-file presentation format
    :returns: the fields, with their quotes and escapes intact
    :rtype: list[str]
    :raises octodns.record.rr.RdataParseError: if ``value`` has an unterminated
        quoted section or ends with a lone backslash
    '''
    fields = []
    field = ''
    quoted = False
    escaped = False
    for char in value:
        if char in ' \t' and not quoted and not escaped:
            if field:
                fields.append(field)
                field = ''
            continue
        field += char
        if escaped:
            escaped = False
        elif char == '\\':
            escaped = True
        elif char == '"':
            quoted = not quoted
    if escaped:
        raise RdataParseError(f'trailing backslash in {value}')
    if quoted:
        raise RdataParseError(f'unterminated quoted string in {value}')
    if field:
        fields.append(field)
    return fields


def _join_list(items):
    '''Join list items per RFC 9460 Appendix A.1, escaping ``\\`` and ``,``.'''
    return ','.join(
        str(item).replace('\\', '\\\\').replace(',', '\\,') for item in items
    )


def svcparam_value_to_rdata_text(svcparamvalue, quote=False):
    '''Render one SvcParam value as RDATA presentation text.

    This is the value rendering `SvcbValue.svcparams_to_rdata_text` uses, for
    providers that build the SvcParams text themselves because their APIs want
    it in a specific form.

    :param svcparamvalue: octoDNS internal-format value, a list for list
                          params
    :param bool quote: double-quote the value even when it doesn't need it.
                       By default only values that need quoting get it.
    :returns: the value quoted and escaped per RFC 9460 Appendix A, with list
              items escaped and joined per Appendix A.1
    :rtype: str
    :raises ValueError: if ``svcparamvalue`` is ``None``. A param with no value
                        is rendered as its key alone, with no ``=``.
    '''
    if svcparamvalue is None:
        raise ValueError(
            'a SvcParam with no value is rendered as its key alone'
        )
    if isinstance(svcparamvalue, list):
        svcparamvalue = _join_list(svcparamvalue)
    return _charstring_encode(svcparamvalue, quote=quote)


def _svcparamvalue_list_from_rdata_text(svcparamvalue):
    '''Split a decoded value-list per RFC 9460 Appendix A.1.

    :param str svcparamvalue: value with its char-string quoting and escaping
                              already decoded
    :returns: the list items
    :rtype: list[str]
    '''
    items = ['']
    escaped = False
    for char in svcparamvalue:
        if escaped:
            # other escapes aren't defined for lists, keep them as-is
            items[-1] += char if char in '\\,' else f'\\{char}'
            escaped = False
        elif char == '\\':
            escaped = True
        elif char == ',':
            items.append('')
        else:
            items[-1] += char
    if escaped:
        items[-1] += '\\'
    return items


# ``SUPPORTED_PARAMS`` is the extension point 3rd-parties use to register
# custom svcparams, so the pre-1.22.0 name is retained as an alias throughout
# 1.x. It will be removed in 2.0. It has always been handed, and unquoted, the
# raw presentation text, so it keeps doing that for anything calling it
# directly. When it's registered as a param's parser the value has already been
# decoded, so a list whose first item starts with a quote character and whose
# last item ends with the same one loses them.
def parse_rdata_text_svcparamvalue_list(svcparamvalue):
    return _svcparamvalue_list_from_rdata_text(unquote(svcparamvalue))


def _svcparam_parser(paramkey):
    '''Look up a svcparam's RDATA parser, honoring the deprecated key name.

    :param str paramkey: svcparam key being parsed
    :returns: the registered parser, or ``None`` if the param has no parser
    '''
    param = SUPPORTED_PARAMS.get(paramkey, {})
    parser = param.get('from_rdata_text', None)
    if parser is not None:
        return parser
    parser = param.get('parse_rdata_text', None)
    if parser is not None:
        deprecated(
            f'The `parse_rdata_text` key in SUPPORTED_PARAMS["{paramkey}"] is '
            'DEPRECATED. Use `from_rdata_text` instead. Will be removed in '
            '2.0.',
            stacklevel=4,
        )
    return parser


def _generic_svcparamkey_num(key):
    '''Get the key number of a SvcParamKey in the generic ``keyNNNNN`` form.

    :param key: SvcParamKey as written
    :returns: the number, or ``None`` if ``key`` isn't in the generic form or
              has itself been registered in ``SUPPORTED_PARAMS``
    '''
    if not isinstance(key, str) or key in SUPPORTED_PARAMS:
        return None
    match = _generic_svcparamkey_re.fullmatch(key)
    return int(match[1]) if match else None


def _canonical_svcparamkey(key, convertible=False):
    '''Map a generic ``keyNNNNN`` SvcParamKey to its registered name.

    This is for keys on their own, such as the items of ``mandatory``. Use
    `_canonical_svcparam` when there's a value, it has to be converted too.

    :param key: SvcParamKey as written
    :param bool convertible: only use the names of entries with a
                             ``from_wire``, the ones a generic param can be
                             converted to
    :returns: the name of the ``SUPPORTED_PARAMS`` entry with that key number,
              ``keyN`` without leading zeros if there isn't one, or ``key``
              unchanged if it isn't in the generic form
    '''
    key_num = _generic_svcparamkey_num(key)
    if key_num is None:
        return key
    # searched on every call since 3rd-parties can register params at any time
    for name, param in SUPPORTED_PARAMS.items():
        if param.get('key_num') == key_num and (
            not convertible or 'from_wire' in param
        ):
            return name
    # no registered name, drop any leading zeros so there's one spelling
    return f'key{key_num}'


def _canonical_svcparam(key, value):
    '''Convert a generic ``keyNNNNN`` SvcParam to its registered form.

    The value of a generic SvcParam is the wire-format octets, see RFC 9460
    section 2.1, so the key can only be renamed when its value can be converted
    along with it.

    :param key: SvcParamKey as written
    :param value: decoded value, for a generic key a ``str`` holding the octets
                  as returned by `_charstring_decode`, or ``None``
    :returns: the registered name and converted value, ``keyN`` without leading
              zeros and ``value`` unchanged if it can't be converted, or both
              unchanged if ``key`` isn't in the generic form
    :rtype: tuple
    '''
    key_num = _generic_svcparamkey_num(key)
    if key_num is None:
        return key, value
    name = _canonical_svcparamkey(key)
    from_wire = SUPPORTED_PARAMS.get(name, {}).get('from_wire')
    if from_wire is not None:
        # the octets the value would be rendered as, so that what's stored
        # matches what parsing the rendered text gives
        if value is None:
            text = ''
        elif isinstance(value, list):
            text = _join_list(value)
        else:
            text = str(value)
        try:
            return name, from_wire(text.encode('utf-8', 'surrogateescape'))
        # UnicodeEncodeError, a surrogate that doesn't stand for an octet, is
        # a ValueError
        except ValueError:
            pass
    return f'key{key_num}', value


def _canonical_svcparams(svcparams):
    '''Copy svcparams, using the registered form of params and mandatory items.

    When a generic param converts to a registered name that's also present,
    which validation rejects but lenient allows, the value written with the
    registered name is used. A generic param that doesn't convert is kept
    alongside it.

    :param dict svcparams: svcparams with keys in either spelling
    :returns: svcparams with canonical keys and values, in the same order
    :rtype: dict
    '''
    canonical = {}
    for key, value in svcparams.items():
        name, value = _canonical_svcparam(key, value)
        if name != key and name in svcparams:
            continue
        if name == 'mandatory' and isinstance(value, list):
            value = [
                _canonical_svcparamkey(item, convertible=True) for item in value
            ]
        elif name == 'ech':
            # nameservers refuse or rewrite other spellings of the same octets
            value = _canonical_ech(value)
        canonical[name] = value
    return canonical


def _wire_chunks(octets, size):
    '''Split a wire-format list of fixed size items.

    :param bytes octets: the whole value
    :param int size: number of octets in each item
    :returns: the items
    :rtype: list[bytes]
    :raises ValueError: if there are no items or the last one is incomplete
    '''
    if not octets or len(octets) % size:
        raise ValueError(f'length is not a non-zero multiple of {size}')
    return [octets[i : i + size] for i in range(0, len(octets), size)]


def _mandatory_from_wire(octets):
    return [
        _canonical_svcparamkey(
            f'key{int.from_bytes(chunk, "big")}', convertible=True
        )
        for chunk in _wire_chunks(octets, 2)
    ]


def _alpn_from_wire(octets):
    if not octets:
        raise ValueError('missing alpn id')
    alpn_ids = []
    while octets:
        # each id is prefixed with its length
        end = octets[0] + 1
        if end == 1 or end > len(octets):
            raise ValueError('invalid alpn id length')
        alpn_ids.append(octets[1:end].decode('utf-8', 'surrogateescape'))
        octets = octets[end:]
    return alpn_ids


def _no_value_from_wire(octets):
    if octets:
        raise ValueError('unexpected value')
    return None


def _port_from_wire(octets):
    if len(octets) != 2:
        raise ValueError('port is not 2 octets')
    # a string, the same as parsing `port=443` gives
    return str(int.from_bytes(octets, 'big'))


def _ipv4hint_from_wire(octets):
    return [str(IPv4Address(chunk)) for chunk in _wire_chunks(octets, 4)]


def _ipv6hint_from_wire(octets):
    return [str(IPv6Address(chunk)) for chunk in _wire_chunks(octets, 16)]


def _ech_from_wire(octets):
    if not octets:
        raise ValueError('missing ech value')
    return b64encode(octets).decode('ascii')


def _dohpath_from_wire(octets):
    if not octets:
        raise ValueError('missing dohpath value')
    return octets.decode('utf-8', 'surrogateescape')


def _tls_supported_groups_from_wire(octets):
    chunks = _wire_chunks(octets, 2)
    # not valid on the wire, and `to_wire` couldn't write it back
    if len(set(chunks)) != len(chunks):
        raise ValueError('a group is listed twice')
    return [str(int.from_bytes(chunk, 'big')) for chunk in chunks]


def _tls_supported_groups_to_wire(value):
    groups = [_tls_group(item) for item in _wire_items(value)]
    if len(set(groups)) != len(groups):
        raise ValueError('a group is listed twice')
    return b''.join(group.to_bytes(2, 'big') for group in groups)


def _svcparamkey_num(key):
    '''Get the key number of a SvcParamKey in either spelling.

    :param key: registered name or generic ``keyNNNNN``
    :returns: the key number
    :rtype: int
    :raises ValueError: if ``key`` is neither, or its number is out of range
    '''
    key_num = _generic_svcparamkey_num(key)
    if key_num is None:
        if not isinstance(key, str) or key not in SUPPORTED_PARAMS:
            raise ValueError(f'unknown SvcParamKey "{key}"')
        key_num = SUPPORTED_PARAMS[key].get('key_num')
    if key_num is None or key_num > 65535:
        raise ValueError(f'SvcParamKey "{key}" is out of range')
    return key_num


def _wire_items(items):
    if not isinstance(items, list) or not items:
        raise ValueError('value is not a list with items')
    # numbers are rendered with str by name, so they are here too
    if any(
        isinstance(item, bool) or not isinstance(item, (str, int, float))
        for item in items
    ):
        raise ValueError('list item is not a string or a number')
    return [str(item) for item in items]


def _mandatory_to_wire(value):
    # ascending order is required on the wire
    key_nums = sorted(_svcparamkey_num(item) for item in _wire_items(value))
    if len(set(key_nums)) != len(key_nums):
        raise ValueError('a key is listed twice')
    if key_nums[0] == 0:
        raise ValueError('mandatory is listed')
    return b''.join(key_num.to_bytes(2, 'big') for key_num in key_nums)


def _alpn_to_wire(value):
    octets = b''
    for alpn_id in _wire_items(value):
        alpn_id = alpn_id.encode('utf-8', 'surrogateescape')
        if not 0 < len(alpn_id) < 256:
            raise ValueError('alpn id is not 1 to 255 octets')
        octets += bytes([len(alpn_id)]) + alpn_id
    return octets


def _no_value_to_wire(value):
    if value is not None and value != '':
        raise ValueError('unexpected value')
    return b''


def _port_to_wire(value):
    if isinstance(value, (bool, float)):
        raise ValueError('port is not an integer')
    port = int(value)
    if not 0 <= port <= 65535:
        raise ValueError('port is out of range')
    return port.to_bytes(2, 'big')


def _ipv4hint_to_wire(value):
    return b''.join(IPv4Address(item).packed for item in _wire_items(value))


def _ipv6hint_to_wire(value):
    items = _wire_items(value)
    # the address class takes a zone, `fe80::1%eth0`, the wire-format can't
    if any('%' in item for item in items):
        raise ValueError('address has a zone')
    return b''.join(IPv6Address(item).packed for item in items)


def _ech_to_wire(value):
    octets = b64decode(value, validate=True)
    if not octets:
        raise ValueError('missing ech value')
    return octets


def _dohpath_to_wire(value):
    if not isinstance(value, str) or not value:
        raise ValueError('missing dohpath value')
    return value.encode('utf-8', 'surrogateescape')


def svcparam_to_generic_rdata_text(svcparamkey, svcparamvalue, quote=False):
    '''Render one SvcParam in the generic ``keyNNNNN`` form.

    This is for providers whose nameserver or API doesn't know a param by its
    registered name. The value of a generic param is the wire-format octets,
    see RFC 9460 section 2.1, so ``ohttp`` renders as ``key8`` and
    ``port: 443`` as ``key3="\\001\\187"``.

    :param str svcparamkey: registered name, or a ``keyNNNNN`` that isn't
                            registered, whose value already is the octets
    :param svcparamvalue: octoDNS internal-format value
    :param bool quote: double-quote the value even when it doesn't need it.
                       An empty value is always the key alone.
    :returns: ``keyN=value``, with the value quoted and escaped per RFC 9460
              Appendix A, or ``keyN`` alone when the wire-format value is empty
    :rtype: str
    :raises ValueError: if a key given by name isn't registered with a
                        ``to_wire``, or the value isn't valid for it
    '''
    key_num = _generic_svcparamkey_num(svcparamkey)
    if key_num is not None:
        # already generic, the value is the octets
        if key_num > 65535:
            raise ValueError(
                f'SvcParam "{svcparamkey}" can\'t be rendered in the generic form, its key number is out of range'
            )
        if svcparamvalue is None or svcparamvalue == '':
            return f'key{key_num}'
        return f'key{key_num}={svcparam_value_to_rdata_text(svcparamvalue, quote=quote)}'
    param = (
        SUPPORTED_PARAMS.get(svcparamkey, {})
        if isinstance(svcparamkey, str)
        else {}
    )
    to_wire = param.get('to_wire')
    if to_wire is None or 'key_num' not in param:
        raise ValueError(
            f'SvcParam "{svcparamkey}" can\'t be rendered in the generic form'
        )
    try:
        octets = to_wire(svcparamvalue)
    # TypeError is a value of a type the encoder doesn't expect
    except (TypeError, ValueError) as e:
        raise ValueError(
            f'SvcParam "{svcparamkey}" value can\'t be rendered in the generic form: {e}'
        ) from e
    key_num = param['key_num']
    if not octets:
        return f'key{key_num}'
    text = octets.decode('utf-8', 'surrogateescape')
    return f'key{key_num}={_charstring_encode(text, quote=quote)}'


def _canonical_ech(value):
    '''Get the canonical Base64 of an ech value.

    More than one Base64 text can decode to the same octets. Nameservers
    return the canonical one, and some refuse the others.

    :param value: the ech value
    :returns: the canonical Base64 of its octets, or ``value`` unchanged if
              it isn't valid Base64
    '''
    try:
        return b64encode(b64decode(value, validate=True)).decode('ascii')
    # values that validation would reject, lenient lets them through
    except (TypeError, ValueError):
        return value


def _comparable_list(svcparamkey, items):
    '''Normalize a list value for comparison.

    Nameservers store these in a canonical form, so spellings that are the same
    on the wire shouldn't show up as changes.

    :param str svcparamkey: canonical SvcParamKey the list belongs to
    :param list items: the list value
    :returns: ``mandatory`` sorted by key number, ``ipv6hint`` addresses in
              their compressed form, and ``tls-supported-groups`` numbers
              without leading zeros, anything else, or anything that can't be
              normalized, unchanged
    :rtype: list
    '''
    try:
        if svcparamkey == 'mandatory':
            return sorted(items, key=lambda item: (svcparamkeysort(item), item))
        # the address class also takes integers, which aren't addresses here
        if svcparamkey == 'ipv6hint' and all(
            isinstance(item, str) for item in items
        ):
            return [str(IPv6Address(item)) for item in items]
        if svcparamkey == 'tls-supported-groups':
            return [str(_tls_group(item)) for item in items]
    # values that validation would reject, lenient lets them through.
    # ValueError is a key number with more digits than int() takes
    except (AddressValueError, AttributeError, TypeError, ValueError):
        pass
    return items


def svcparamkeysort(svcparamkey):
    '''Sort key that orders SvcParamKeys by key number, as on the wire.

    Use it as the ``key`` for ``sorted``, the way `svcparams_to_rdata_text`
    does, when building SvcParams text or ordering the items of ``mandatory``.

    :param str svcparamkey: registered name or generic ``keyNNNNN``
    :returns: the key number, or 65536 for a key that's neither
    :rtype: int
    '''
    if svcparamkey.startswith('key') and svcparamkey[3:].isdecimal():
        return int(svcparamkey[3:])
    # unknown keys are possible with lenient, sort them after all others
    return SUPPORTED_PARAMS.get(svcparamkey, {}).get('key_num', 65536)


# `from_rdata_text`, `from_wire`, and `to_wire` are optional. `from_rdata_text`
# takes the decoded presentation value, a str. `from_wire` takes the value's
# wire-format octets, bytes, and raises ValueError if they aren't valid for the
# param. Both return the octoDNS value. Without a `from_wire` the param isn't
# recognized when it's written as `keyNNNNN`, since the value there is the
# wire-format. `to_wire` is the inverse, it takes the octoDNS value and returns
# the octets, or raises ValueError. Without it
# `svcparam_to_generic_rdata_text` can't render the param.
# `escapes` is optional too, set it to False for a param whose presentation
# value can't have escape sequences, parsing then refuses them.
#
# cc https://datatracker.ietf.org/doc/html/rfc9460#keys
SUPPORTED_PARAMS = {
    'no-default-alpn': {
        'key_num': 2,
        'has_arg': False,
        'from_wire': _no_value_from_wire,
        'to_wire': _no_value_to_wire,
    },
    'alpn': {
        'key_num': 1,
        'validate': validate_svcparam_alpn,
        'from_rdata_text': _svcparamvalue_list_from_rdata_text,
        'from_wire': _alpn_from_wire,
        'to_wire': _alpn_to_wire,
    },
    'port': {
        'key_num': 3,
        'validate': validate_svcparam_port,
        'from_wire': _port_from_wire,
        'to_wire': _port_to_wire,
    },
    'ipv4hint': {
        'key_num': 4,
        'validate': validate_svcparam_ipv4hint,
        'from_rdata_text': _svcparamvalue_list_from_rdata_text,
        'from_wire': _ipv4hint_from_wire,
        'to_wire': _ipv4hint_to_wire,
    },
    'ipv6hint': {
        'key_num': 6,
        'validate': validate_svcparam_ipv6hint,
        'from_rdata_text': _svcparamvalue_list_from_rdata_text,
        'from_wire': _ipv6hint_from_wire,
        'to_wire': _ipv6hint_to_wire,
    },
    'mandatory': {
        'key_num': 0,
        'validate': validate_svcparam_mandatory,
        'from_rdata_text': _svcparamvalue_list_from_rdata_text,
        'from_wire': _mandatory_from_wire,
        'to_wire': _mandatory_to_wire,
    },
    'ech': {
        'key_num': 5,
        'validate': validate_svcparam_ech,
        'from_wire': _ech_from_wire,
        'to_wire': _ech_to_wire,
    },
    'dohpath': {
        'key_num': 7,
        'validate': validate_svcparam_dohpath,
        'from_wire': _dohpath_from_wire,
        'to_wire': _dohpath_to_wire,
    },
    'ohttp': {
        'key_num': 8,
        'has_arg': False,
        'from_wire': _no_value_from_wire,
        'to_wire': _no_value_to_wire,
    },
    'tls-supported-groups': {
        'key_num': 9,
        'validate': validate_svcparam_tls_supported_groups,
        'from_rdata_text': _svcparamvalue_list_from_rdata_text,
        'from_wire': _tls_supported_groups_from_wire,
        # the spec forbids escape sequences in the presentation value
        'escapes': False,
        'to_wire': _tls_supported_groups_to_wire,
    },
}


class SvcbValueValidator(ValueValidator):
    '''
    Validates SVCB/HTTPS rdata per RFC 9460: ``svcpriority`` in
    [0, 65535], ``targetname`` is a valid FQDN, and each SvcParam is
    either a recognized key (validated by its per-key helper) or a
    properly-formed ``keyNNN`` number. Also rejects SvcParams on
    AliasMode (``svcpriority`` == 0) records.
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            svcpriority = -1
            if 'svcpriority' not in value:
                reasons.append(
                    ValidationReason(
                        'missing svcpriority', validator_id=self.id
                    )
                )
            else:
                try:
                    svcpriority = int(value.get('svcpriority', 0))
                    if svcpriority < 0 or svcpriority > 65535:
                        reasons.append(
                            ValidationReason(
                                f'invalid priority "{svcpriority}"',
                                validator_id=self.id,
                            )
                        )
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid priority "{value["svcpriority"]}"',
                            validator_id=self.id,
                        )
                    )

            reasons += _check_target_format(
                value.get('targetname'),
                _type,
                'targetname',
                validator_id=self.id,
            )

            if 'svcparams' in value:
                svcparams = value.get('svcparams', dict())
                if svcpriority == 0 and len(svcparams) != 0:
                    reasons.append(
                        ValidationReason(
                            'svcparams set on AliasMode SVCB record',
                            validator_id=self.id,
                        )
                    )
                spellings = {}
                for spelling, svcparamvalue in svcparams.items():
                    written = svcparamvalue
                    svcparamkey, svcparamvalue = _canonical_svcparam(
                        spelling, svcparamvalue
                    )
                    # by key number, a generic param that couldn't be converted
                    # is still the same key on the wire as the named one
                    name = _canonical_svcparamkey(svcparamkey)
                    first = spellings.setdefault(name, spelling)
                    if first != spelling:
                        reasons.append(
                            ValidationReason(
                                f'SvcParam {name} is specified twice, as "{first}" and "{spelling}"',
                                validator_id=self.id,
                            )
                        )
                    # still generic when its key has a converter, the value
                    # isn't the key's wire-format. Often that's presentation
                    # text, `key3: 443`, which nameservers refuse or publish
                    # as something else. A number or a list is never octets,
                    # even when its text happens to convert, `key3: 80`
                    convertible = _canonical_svcparamkey(
                        spelling, convertible=True
                    )
                    if (
                        _generic_svcparamkey_num(spelling) is not None
                        and convertible in SUPPORTED_PARAMS
                    ):
                        if not isinstance(written, (str, type(None))):
                            reasons.append(
                                ValidationReason(
                                    f'SvcParam {spelling} value must be a string of wire-format octets, use "{convertible}" to give the value in its usual form',
                                    validator_id=self.id,
                                )
                            )
                        elif convertible != svcparamkey:
                            reasons.append(
                                ValidationReason(
                                    f'SvcParam {spelling} value is not valid wire-format data for {convertible}',
                                    validator_id=self.id,
                                )
                            )
                    # numbers are rendered with str, anything else in a list
                    # would be published as its python representation. This
                    # is the list as written, a generic one has been joined
                    # and converted by now
                    if isinstance(written, list) and any(
                        isinstance(item, bool)
                        or not isinstance(item, (str, int, float))
                        for item in written
                    ):
                        reasons.append(
                            ValidationReason(
                                f'SvcParam {spelling} has an invalid list item',
                                validator_id=self.id,
                            )
                        )
                        continue
                    # XXX: Should we test for keys existing when set in 'mandatory'?
                    if svcparamkey.startswith('key'):
                        reasons += validate_svckey_number(
                            svcparamkey, validator_id=self.id
                        )
                        continue
                    if (
                        svcparamkey not in SUPPORTED_PARAMS.keys()
                        and not svcparamkey.startswith('key')
                    ):
                        reasons.append(
                            ValidationReason(
                                f'Unknown SvcParam {svcparamkey}',
                                validator_id=self.id,
                            )
                        )
                        continue
                    if SUPPORTED_PARAMS[svcparamkey].get('has_arg', True):
                        reasons += SUPPORTED_PARAMS[svcparamkey]['validate'](
                            svcparamvalue, validator_id=self.id
                        )
                    if (
                        not SUPPORTED_PARAMS[svcparamkey].get('has_arg', True)
                        and svcparamvalue is not None
                    ):
                        reasons.append(
                            ValidationReason(
                                f'SvcParam {svcparamkey} has value when it should not',
                                validator_id=self.id,
                            )
                        )

        return reasons


class _SvcbValueBase(EqualityTupleMixin, dict):
    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['svcpriority', 'targetname'],
            'properties': {
                'svcpriority': {
                    'type': 'integer',
                    'minimum': 0,
                    'maximum': 65535,
                },
                'targetname': {'type': 'string'},
                'svcparams': {'type': 'object', 'additionalProperties': True},
            },
        }

    @classmethod
    def from_rdata_text(cls, value):
        '''Parse SVCB/HTTPS RDATA presentation text into internal field data.

        SvcParam values are unquoted and unescaped per RFC 9460 Appendix A, the
        returned ``svcparams`` hold the decoded values. SvcParams written as
        ``keyNNNNN`` are converted to their registered name and value when the
        key has one and the octets can be decoded as its wire format.

        :param str value: RDATA in DNS master-file presentation format
        :returns: octoDNS internal-format SVCB/HTTPS field mapping
        :rtype: dict
        :raises octodns.record.rr.RdataParseError: if ``value`` is invalid
        '''
        try:
            svcpriority, targetname, *svcparams = _split_fields(value)
        except ValueError:
            raise RdataParseError()
        try:
            svcpriority = int(svcpriority)
        except ValueError:
            pass
        targetname = unquote(targetname)
        params = dict()
        seen = set()
        for svcparam in svcparams:
            paramkey, *paramvalue = svcparam.split('=', maxsplit=1)
            # by key number, before any conversion, so that a generic key is a
            # repeat of the name, and of itself, whether or not its value
            # converts
            name = _canonical_svcparamkey(paramkey)
            if name in seen:
                raise RdataParseError(f'{name} is specified twice')
            seen.add(name)
            decoded = None
            if len(paramvalue) != 0:
                if '\\' in paramvalue[0] and not SUPPORTED_PARAMS.get(
                    paramkey, {}
                ).get('escapes', True):
                    raise RdataParseError(
                        f'{paramkey} can\'t have escape sequences'
                    )
                decoded = _charstring_decode(paramvalue[0])
                # only registered names have a parser. A generic value is
                # wire-format, `_canonical_svcparam` converts it
                param_parser = _svcparam_parser(paramkey)
                if param_parser is not None:
                    decoded = param_parser(decoded)
            paramkey, decoded = _canonical_svcparam(paramkey, decoded)
            params[paramkey] = decoded
        return {
            'svcpriority': svcpriority,
            'targetname': targetname,
            # the params already are canonical, but mandatory's items may not
            # be
            'svcparams': _canonical_svcparams(params),
        }

    @classmethod
    def process(cls, values):
        return [cls(v) for v in values]

    def __init__(self, value):
        super().__init__(
            {
                'svcpriority': int(value['svcpriority']),
                'targetname': idna_encode(value['targetname']),
                'svcparams': _canonical_svcparams(
                    value.get('svcparams', dict())
                ),
            }
        )

    @property
    def svcpriority(self):
        return self['svcpriority']

    @svcpriority.setter
    def svcpriority(self, value):
        self['svcpriority'] = value

    @property
    def targetname(self):
        return self['targetname']

    @targetname.setter
    def targetname(self, value):
        self['targetname'] = value

    @property
    def svcparams(self):
        return self['svcparams']

    @svcparams.setter
    def svcparams(self, value):
        self['svcparams'] = _canonical_svcparams(value)

    @classmethod
    def parse_rdata_text(cls, value):
        _deprecated_parse_rdata_text(cls)
        return cls.from_rdata_text(value)

    @property
    def rdata_text(self):
        _deprecated_rdata_text(self)
        return self.to_rdata_text()

    def to_rdata_text(self):
        '''Render this internal SVCB/HTTPS value as RDATA presentation text.

        SvcParam values are quoted and escaped, when they need to be, per RFC
        9460 Appendix A.

        :returns: RDATA in DNS master-file presentation format
        :rtype: str
        '''
        params = self.svcparams_to_rdata_text()
        if params:
            params = f' {params}'
        return f'{self.svcpriority} {self.targetname}{params}'

    def svcparams_to_rdata_text(self):
        '''Render only this value's SvcParams as RDATA presentation text.

        This is the SvcParams portion of `to_rdata_text`, for providers whose
        APIs take the priority, target, and SvcParams as separate fields.

        :returns: the SvcParams in DNS master-file presentation format, sorted
                  by key number and separated by single spaces, or an empty
                  string if there are none
        :rtype: str
        '''
        params = []
        for svcparamkey in sorted(self.svcparams, key=svcparamkeysort):
            svcparamvalue = self.svcparams[svcparamkey]
            if svcparamvalue is None:
                params.append(svcparamkey)
                continue
            params.append(
                f'{svcparamkey}={svcparam_value_to_rdata_text(svcparamvalue)}'
            )
        return ' '.join(params)

    def template(self, params):
        if '{' not in self.targetname:
            return self
        new = self.__class__(self)
        new.targetname = new.targetname.format(**params)
        # TODO: what, if any of the svcparams should be templated
        return new

    def _equality_tuple(self):
        params = []
        for svcparamkey, svcparamvalue in self.svcparams.items():
            # an empty value and no value are the same thing on the wire, and
            # nameservers render both as the bare key
            if isinstance(svcparamvalue, list):
                svcparamvalue = _join_list(
                    _comparable_list(svcparamkey, svcparamvalue)
                )
            elif svcparamkey == 'ech':
                svcparamvalue = _canonical_ech(svcparamvalue)
            if svcparamvalue is not None and svcparamvalue != '':
                params.append(f'{svcparamkey}={svcparamvalue}')
            else:
                params.append(f'{svcparamkey}')
        # sorted so that ordering/equality don't depend on svcparams
        # insertion order, and so that comparisons form a total order (a set
        # here would compare as a subset, not lexicographically)
        return (self.svcpriority, self.targetname, tuple(sorted(params)))

    def __repr__(self):
        return f"'{self.to_rdata_text()}'"


class SvcbValueBestPracticeValidator(ValueValidator):
    '''
    Checks that the SVCB/HTTPS ``targetname`` field ends with a trailing
    ``.`` (fully-qualified name).

    Enabled as part of the ``best-practice`` validator set::

      manager:
        enabled:
          - best-practice
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            reasons += _check_target_trailing_dot(
                value.get('targetname'),
                _type,
                'targetname',
                validator_id=self.id,
            )
        return reasons


class SvcbValue(_SvcbValueBase):
    VALIDATORS = [
        values_required_validator,
        SvcbValueValidator('svcb-value-rfc', sets={'legacy', 'strict'}),
        SvcbValueBestPracticeValidator(
            'svcb-value-best-practice', sets={'best-practice'}
        ),
    ]


class SvcbRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc9460',
        'https://datatracker.ietf.org/doc/html/rfc9461',
        'https://datatracker.ietf.org/doc/html/rfc9462',
    )
    _type = 'SVCB'
    _value_type = SvcbValue


Record.register_type(SvcbRecord)
