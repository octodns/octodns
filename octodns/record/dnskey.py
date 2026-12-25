#
#
#

import re
from base64 import b64decode, b64encode
from binascii import Error as BinasciiError
from hashlib import sha1, sha256, sha384
from struct import pack

import dns.name

from ..equality import EqualityTupleMixin
from .ds import DsValue, DsValueRfcValidator
from .rr import RdataParseError

_DS_INT_FIELDS = (('key_tag', 65535), ('algorithm', 255), ('digest_type', 255))
_HEX_RE = re.compile(r'[0-9a-fA-F]+')
# hex digest lengths of the digest types with a fixed length, shared with DS
# record validation
_DS_DIGEST_LENGTHS = DsValueRfcValidator._digest_type_lengths


def parse_ds(value, strict=True):
    '''
    Parse and validate a DS value describing a DNSSEC key.

    Used for DS records reported by providers, see
    :meth:`octodns.provider.base.BaseProvider.dnssec_keys`, and found at a
    zone's parent.

    In strict mode, the default, the digest must also suit its digest type:
    digest type 0 is reserved and rejected, SHA-1 (1), SHA-256 (2) and
    SHA-384 (4) digests must be 40, 64 and 96 hex characters, and any other
    digest type's digest must have an even number of them. Lenient mode only
    checks the structure, for DS records observed at a zone's parent, where
    one odd record shouldn't be rejected.

    :param value: A :class:`octodns.record.ds.DsValue`, a dict with
                  ``key_tag``, ``algorithm``, ``digest_type`` and ``digest``,
                  or DS RDATA presentation text, e.g. ``2371 13 2 <hex>``.
                  The digest in text may be split on whitespace, as dnspython
                  does with long digests, the parts are joined.
    :type value: octodns.record.ds.DsValue or dict or str
    :param strict: Whether to check the digest against its digest type.
    :type strict: bool

    :return: The DS value, with a lower-case hex digest.
    :rtype: octodns.record.ds.DsValue

    :raises ValueError: If ``value`` is missing a field or a field is
                        invalid.
    '''
    if isinstance(value, str):
        parts = value.split(None, 3)
        if len(parts) != 4:
            raise ValueError(
                f'invalid DS "{value}", expected key_tag algorithm digest_type digest'
            )
        value = {
            'key_tag': parts[0],
            'algorithm': parts[1],
            'digest_type': parts[2],
            'digest': ''.join(parts[3].split()),
        }
    elif not isinstance(value, dict):
        raise ValueError('invalid DS, expected a dict or RDATA text')
    init = {}
    for field, maximum in _DS_INT_FIELDS:
        if field not in value:
            raise ValueError(f'invalid DS, missing {field}')
        try:
            init[field] = int(value[field])
        except (TypeError, ValueError):
            raise ValueError(f'invalid DS {field} "{value[field]}"') from None
        if not 0 <= init[field] <= maximum:
            raise ValueError(
                f'invalid DS {field} "{init[field]}", must be 0-{maximum}'
            )
    if 'digest' not in value:
        raise ValueError('invalid DS, missing digest')
    digest = value['digest']
    if not isinstance(digest, str) or not _HEX_RE.fullmatch(digest):
        raise ValueError(f'invalid DS digest "{digest}", must be hex')
    if strict:
        digest_type = init['digest_type']
        if digest_type == 0:
            raise ValueError('invalid DS digest_type "0", it\'s reserved')
        expected = _DS_DIGEST_LENGTHS.get(digest_type)
        if expected is not None and len(digest) != expected:
            raise ValueError(
                f'invalid DS digest "{digest}", must be {expected} hex characters for digest_type {digest_type}'
            )
        if len(digest) % 2:
            raise ValueError(
                f'invalid DS digest "{digest}", must have an even number of hex characters'
            )
    init['digest'] = digest
    return DsValue(init)


class DnskeyValue(EqualityTupleMixin, dict):
    '''
    A DNSKEY public key, see RFC 4034 section 2.

    Used to describe a provider's DNSSEC signing keys, see
    :meth:`octodns.provider.base.BaseProvider.dnssec_keys`. This is not a
    record type: there is no ``DnskeyRecord`` and DNSKEY isn't registered with
    :class:`octodns.record.base.Record`. A zone's DNSKEY records are published
    by whatever signs it and must never be managed as records by octoDNS.

    Fields:

    - **flags**: int, 257 for a zone key with the SEP bit set (typically a
      KSK or CSK), 256 for a ZSK, see :attr:`ds_eligible`
    - **protocol**: int, must be 3
    - **algorithm**: int, the DNSSEC algorithm number, e.g. 13 for ECDSA P-256
      with SHA-256
    - **public_key**: str, base64 encoded public key with any whitespace
      removed

    :raises ValueError: From the constructor if a field is missing or
                        invalid.
    '''

    # https://www.rfc-editor.org/rfc/rfc4034.html#section-2.1.1
    ZONE_KEY_FLAG = 0x0100
    SEP_FLAG = 0x0001
    # https://www.rfc-editor.org/rfc/rfc5011.html#section-7
    REVOKE_FLAG = 0x0080

    # https://www.rfc-editor.org/rfc/rfc4034.html#section-2.1.2
    PROTOCOL = 3

    # DS digest types ds() can compute, SHA-1 (1) is deliberately not offered,
    # see RFC 8624 section 3.3
    DS_DIGEST_TYPES = {2: 'SHA-256', 4: 'SHA-384'}

    # DS digest types matches_ds() can verify, to their hash, SHA-1 included
    # since a parent may still publish one
    MATCH_DS_DIGEST_TYPES = {1: sha1, 2: sha256, 4: sha384}

    # signing algorithms RFC 9905 says DS records must not be created for,
    # to their mnemonic
    NO_DS_ALGORITHMS = {5: 'RSASHA1', 7: 'RSASHA1-NSEC3-SHA1'}

    _int_fields = (('flags', 65535), ('protocol', 255), ('algorithm', 255))

    @classmethod
    def from_rdata_text(cls, value):
        '''Parse one DNSKEY RDATA presentation string into field data.

        The public key may be split on whitespace, as it often is in
        presentation format, the parts are joined.

        :param str value: DNSKEY RDATA in DNS master-file presentation
                          format, e.g. ``257 3 13 <base64>``
        :returns: DNSKEY field mapping
        :rtype: dict
        :raises octodns.record.rr.RdataParseError: if ``value`` is invalid
        '''
        parts = value.split()
        if len(parts) < 4:
            raise RdataParseError()
        flags, protocol, algorithm = parts[:3]
        try:
            flags = int(flags)
        except ValueError:
            pass
        try:
            protocol = int(protocol)
        except ValueError:
            pass
        try:
            algorithm = int(algorithm)
        except ValueError:
            pass
        return {
            'flags': flags,
            'protocol': protocol,
            'algorithm': algorithm,
            'public_key': ''.join(parts[3:]),
        }

    def __init__(self, value):
        init = {}
        for field, maximum in self._int_fields:
            if field not in value:
                raise ValueError(f'invalid DNSKEY, missing {field}')
            try:
                init[field] = int(value[field])
            except (TypeError, ValueError):
                raise ValueError(
                    f'invalid DNSKEY {field} "{value[field]}"'
                ) from None
            if not 0 <= init[field] <= maximum:
                raise ValueError(
                    f'invalid DNSKEY {field} "{init[field]}", must be 0-{maximum}'
                )
        if init['protocol'] != self.PROTOCOL:
            raise ValueError(
                f'invalid DNSKEY protocol "{init["protocol"]}", must be {self.PROTOCOL}'
            )
        if 'public_key' not in value:
            raise ValueError('invalid DNSKEY, missing public_key')
        public_key = value['public_key']
        if not isinstance(public_key, str):
            raise ValueError('invalid DNSKEY public_key, expected a string')
        public_key = ''.join(public_key.split())
        try:
            decoded = b64decode(public_key, validate=True)
        except BinasciiError:
            raise ValueError(
                'invalid DNSKEY public_key, not valid base64'
            ) from None
        if not decoded:
            raise ValueError('invalid DNSKEY public_key, empty')
        # re-encode so equivalent encodings compare equal
        init['public_key'] = b64encode(decoded).decode('ascii')
        super().__init__(init)

    @property
    def flags(self):
        return self['flags']

    @property
    def protocol(self):
        return self['protocol']

    @property
    def algorithm(self):
        return self['algorithm']

    @property
    def public_key(self):
        return self['public_key']

    @property
    def sep(self):
        '''
        True when the Secure Entry Point flag is set, i.e. the key is meant to
        be referenced by a DS record at the parent.

        :rtype: bool
        '''
        return bool(self.flags & self.SEP_FLAG)

    @property
    def ds_eligible(self):
        '''
        True when a DS record at the parent may refer to this key: the Zone
        Key and SEP flags are set and the REVOKE flag isn't.

        :rtype: bool
        '''
        mask = self.ZONE_KEY_FLAG | self.SEP_FLAG | self.REVOKE_FLAG
        return self.flags & mask == self.ZONE_KEY_FLAG | self.SEP_FLAG

    # Key tags and digests are computed here rather than with dns.dnssec,
    # importing it pulls in the optional cryptography package when that's
    # installed, which nothing here needs
    def _rdata_wire(self):
        # the DNSKEY RDATA wire format, RFC 4034 section 2.1
        return pack(
            '!HBB', self.flags, self.protocol, self.algorithm
        ) + b64decode(self.public_key)

    @property
    def key_tag(self):
        '''
        The key's tag, see RFC 4034 appendix B.

        :rtype: int
        '''
        wire = self._rdata_wire()
        if self.algorithm == 1:
            # RSA/MD5 uses part of the modulus instead, appendix B.1
            return (wire[-3] << 8) + wire[-2]
        total = sum(wire[0::2]) * 256 + sum(wire[1::2])
        total += (total >> 16) & 0xFFFF
        return total & 0xFFFF

    def _digest(self, zone_name, digest):
        # canonical (lower-cased) owner name wire format followed by the
        # DNSKEY RDATA wire format, RFC 4034 section 5.1.4
        data = dns.name.from_text(zone_name).to_digestable()
        return digest(data + self._rdata_wire()).hexdigest()

    def ds(self, zone_name, digest_type=2):
        '''
        Compute the DS record that refers to this key.

        :param zone_name: The key's owner name, the zone's name, e.g.
                          ``example.com.``. A name without a trailing dot is
                          treated as absolute.
        :type zone_name: str
        :param digest_type: The DS digest type, 2 (SHA-256) or 4 (SHA-384).
        :type digest_type: int

        :return: The DS value, with a lower-case hex digest.
        :rtype: octodns.record.ds.DsValue

        :raises ValueError: If ``digest_type`` isn't supported.
        '''
        if digest_type not in self.DS_DIGEST_TYPES:
            supported = ', '.join(
                f'{k} ({v})' for k, v in self.DS_DIGEST_TYPES.items()
            )
            raise ValueError(
                f'unsupported DS digest_type "{digest_type}", supported: {supported}'
            )
        return DsValue(
            {
                'key_tag': self.key_tag,
                'algorithm': self.algorithm,
                'digest_type': digest_type,
                'digest': self._digest(
                    zone_name, self.MATCH_DS_DIGEST_TYPES[digest_type]
                ),
            }
        )

    @classmethod
    def ds_algorithm_warning(cls, key_tag, algorithm):
        '''
        Get the warning for publishing a DS record for a key of a signing
        algorithm RFC 9905 says DS records must not be created for, see
        :attr:`NO_DS_ALGORITHMS`.

        :param key_tag: The key's tag.
        :type key_tag: int
        :param algorithm: The key's DNSSEC algorithm number.
        :type algorithm: int

        :return: The warning text, None for any other algorithm.
        :rtype: str or None
        '''
        name = cls.NO_DS_ALGORITHMS.get(algorithm)
        if name is None:
            return None
        return (
            f'key tag {key_tag} uses {name} (algorithm {algorithm}), which '
            'RFC 9905 says not to publish DS records for; move the zone to a '
            'current algorithm such as 13'
        )

    def matches_ds(self, zone_name, ds):
        '''
        Check whether a DS record refers to this key.

        Compares the key tag and algorithm and verifies the digest, see RFC
        4034 section 5.1.4. The digest types in
        :attr:`MATCH_DS_DIGEST_TYPES`, 1 (SHA-1), 2 (SHA-256) and 4
        (SHA-384), can be verified.

        :param zone_name: The key's owner name, the zone's name, e.g.
                          ``example.com.``. A name without a trailing dot is
                          treated as absolute.
        :type zone_name: str
        :param ds: The DS value to check.
        :type ds: octodns.record.ds.DsValue

        :return: True if it refers to this key, False if it doesn't, None if
                 it has the key's tag and algorithm and its digest type
                 can't be verified.
        :rtype: bool or None
        '''
        if ds.key_tag != self.key_tag or ds.algorithm != self.algorithm:
            return False
        digest = self.MATCH_DS_DIGEST_TYPES.get(ds.digest_type)
        if digest is None:
            return None
        return self._digest(zone_name, digest) == ds.digest.lower()

    def to_rdata_text(self):
        '''Render this DNSKEY value as one RDATA presentation string.

        :returns: DNSKEY RDATA in DNS master-file presentation format
        :rtype: str
        '''
        return (
            f'{self.flags} {self.protocol} {self.algorithm} {self.public_key}'
        )

    def _equality_tuple(self):
        return (self.flags, self.protocol, self.algorithm, self.public_key)

    def __repr__(self):
        return self.to_rdata_text()
