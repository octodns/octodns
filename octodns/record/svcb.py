#
# This file describes the SVCB records as defined in RFC 9460
# It also supports the 'ech' SvcParam as defined in draft-ietf-tls-svcb-ech-02,
# 'dohpath' as defined in RFC 9461, and 'ohttp' as defined in RFC 9540
#

import re
from base64 import b64decode
from binascii import Error as binascii_error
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
from .chunked import _ChunkedValue, chunked_value_validator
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
    except ValueError:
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
    return chunked_value_validator.validate(
        _ChunkedValue, svcparamvalue, 'SVCB'
    )


def validate_svcparam_iphint(ip_version, svcparamvalue, validator_id=None):
    reasons = validate_list(
        f'ipv{ip_version}hint', svcparamvalue, validator_id=validator_id
    )
    if len(reasons) != 0:
        return reasons
    for address in svcparamvalue:
        try:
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
    for mandatory in svcparamvalue:
        if (
            mandatory not in SUPPORTED_PARAMS.keys()
            and not mandatory.startswith('key')
        ):
            reasons.append(
                ValidationReason(
                    f'unsupported SvcParam "{mandatory}" in mandatory',
                    validator_id=validator_id,
                )
            )
        if mandatory.startswith('key'):
            reasons += validate_svckey_number(
                mandatory, validator_id=validator_id
            )
    return reasons


def validate_svcparam_ech(svcparamvalue, validator_id=None):
    try:
        b64decode(svcparamvalue, validate=True)
    except binascii_error:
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


def _svcparamvalue_list_from_rdata_text(svcparamvalue):
    return unquote(svcparamvalue).split(',')


# ``SUPPORTED_PARAMS`` is the extension point 3rd-parties use to register
# custom svcparams, so the pre-1.22.0 name is retained as an alias throughout
# 1.x. It will be removed in 2.0.
parse_rdata_text_svcparamvalue_list = _svcparamvalue_list_from_rdata_text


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


def svcparamkeysort(svcparamkey):
    if svcparamkey.startswith('key') and svcparamkey[3:].isdecimal():
        return int(svcparamkey[3:])
    # unknown keys are possible with lenient, sort them after all others
    return SUPPORTED_PARAMS.get(svcparamkey, {}).get('key_num', 65536)


# cc https://datatracker.ietf.org/doc/html/rfc9460#keys
SUPPORTED_PARAMS = {
    'no-default-alpn': {'key_num': 2, 'has_arg': False},
    'alpn': {
        'key_num': 1,
        'validate': validate_svcparam_alpn,
        'from_rdata_text': _svcparamvalue_list_from_rdata_text,
    },
    'port': {'key_num': 3, 'validate': validate_svcparam_port},
    'ipv4hint': {
        'key_num': 4,
        'validate': validate_svcparam_ipv4hint,
        'from_rdata_text': _svcparamvalue_list_from_rdata_text,
    },
    'ipv6hint': {
        'key_num': 6,
        'validate': validate_svcparam_ipv6hint,
        'from_rdata_text': _svcparamvalue_list_from_rdata_text,
    },
    'mandatory': {
        'key_num': 0,
        'validate': validate_svcparam_mandatory,
        'from_rdata_text': _svcparamvalue_list_from_rdata_text,
    },
    'ech': {'key_num': 5, 'validate': validate_svcparam_ech},
    'dohpath': {'key_num': 7, 'validate': validate_svcparam_dohpath},
    'ohttp': {'key_num': 8, 'has_arg': False},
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
                for svcparamkey, svcparamvalue in svcparams.items():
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

        :param str value: RDATA in DNS master-file presentation format
        :returns: octoDNS internal-format SVCB/HTTPS field mapping
        :rtype: dict
        :raises octodns.record.rr.RdataParseError: if ``value`` is invalid
        '''
        try:
            svcpriority, targetname, *svcparams = value.split(' ')
        except ValueError:
            raise RdataParseError()
        try:
            svcpriority = int(svcpriority)
        except ValueError:
            pass
        targetname = unquote(targetname)
        params = dict()
        for svcparam in svcparams:
            paramkey, *paramvalue = svcparam.split('=', maxsplit=1)
            if paramkey in params.keys():
                raise RdataParseError(f'{paramkey} is specified twice')
            if len(paramvalue) != 0:
                param_parser = _svcparam_parser(paramkey)
                if param_parser is None:
                    param_parser = unquote
                params[paramkey] = param_parser(paramvalue[0])
            else:
                params[paramkey] = None
        return {
            'svcpriority': svcpriority,
            'targetname': targetname,
            'svcparams': params,
        }

    @classmethod
    def process(cls, values):
        return [cls(v) for v in values]

    def __init__(self, value):
        super().__init__(
            {
                'svcpriority': int(value['svcpriority']),
                'targetname': idna_encode(value['targetname']),
                'svcparams': value.get('svcparams', dict()),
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
        self['svcparams'] = value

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

        :returns: RDATA in DNS master-file presentation format
        :rtype: str
        '''
        params = ''
        sorted_svcparamkeys = sorted(self.svcparams, key=svcparamkeysort)
        for svcparamkey in sorted_svcparamkeys:
            params += f' {svcparamkey}'
            svcparamvalue = self.svcparams.get(svcparamkey, None)
            if svcparamvalue is not None:
                if isinstance(svcparamvalue, list):
                    params += f'={",".join(svcparamvalue)}'
                else:
                    params += f'={svcparamvalue}'
        return f'{self.svcpriority} {self.targetname}{params}'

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
            if svcparamvalue is not None:
                if isinstance(svcparamvalue, list):
                    params.append(f'{svcparamkey}={",".join(svcparamvalue)}')
                else:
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
