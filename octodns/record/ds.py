#
#
#

import re
from logging import getLogger

from ..deprecation import deprecated
from ..equality import EqualityTupleMixin
from .base import (
    Record,
    ValuesMixin,
    _deprecated_parse_rdata_text,
    _deprecated_rdata_text,
)
from .rr import RdataParseError
from .validator import (
    ValidationReason,
    ValueValidator,
    values_required_validator,
)


class DsValueValidator(ValueValidator):
    '''
    Validates DS rdata. Supports both the current field names
    (``key_tag``, ``algorithm``, ``digest_type``, ``digest``) and the
    deprecated legacy field names (``flags``, ``protocol``,
    ``algorithm``, ``public_key``), which will be removed in 2.0.
    '''

    def validate(self, value_cls, data, _type):
        if not isinstance(data, (list, tuple)):
            data = (data,)
        reasons = []
        for value in data:
            # we need to validate both "old" style field names and new
            # it is safe to assume if public_key or flags are defined then it is "old" style
            # A DS record without public_key doesn't make any sense and shouldn't have validated previously
            if "public_key" in value or "flags" in value:
                deprecated(
                    'DS properties "algorithm", "flags", "public_key", and "protocol" support is DEPRECATED and will be removed in 2.0',
                    stacklevel=99,
                )
                try:
                    int(value['flags'])
                except KeyError:
                    reasons.append(
                        ValidationReason('missing flags', validator_id=self.id)
                    )
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid flags "{value["flags"]}"',
                            validator_id=self.id,
                        )
                    )
                try:
                    int(value['protocol'])
                except KeyError:
                    reasons.append(
                        ValidationReason(
                            'missing protocol', validator_id=self.id
                        )
                    )
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid protocol "{value["protocol"]}"',
                            validator_id=self.id,
                        )
                    )
                try:
                    int(value['algorithm'])
                except KeyError:
                    reasons.append(
                        ValidationReason(
                            'missing algorithm', validator_id=self.id
                        )
                    )
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid algorithm "{value["algorithm"]}"',
                            validator_id=self.id,
                        )
                    )
                if 'public_key' not in value:
                    reasons.append(
                        ValidationReason(
                            'missing public_key', validator_id=self.id
                        )
                    )

            else:
                try:
                    int(value['key_tag'])
                except KeyError:
                    reasons.append(
                        ValidationReason(
                            'missing key_tag', validator_id=self.id
                        )
                    )
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid key_tag "{value["key_tag"]}"',
                            validator_id=self.id,
                        )
                    )
                try:
                    int(value['algorithm'])
                except KeyError:
                    reasons.append(
                        ValidationReason(
                            'missing algorithm', validator_id=self.id
                        )
                    )
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid algorithm "{value["algorithm"]}"',
                            validator_id=self.id,
                        )
                    )
                try:
                    int(value['digest_type'])
                except KeyError:
                    reasons.append(
                        ValidationReason(
                            'missing digest_type', validator_id=self.id
                        )
                    )
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid digest_type "{value["digest_type"]}"',
                            validator_id=self.id,
                        )
                    )
                if 'digest' not in value:
                    reasons.append(
                        ValidationReason('missing digest', validator_id=self.id)
                    )
        return reasons


class DsValueRfcValidator(ValueValidator):
    '''
    Strict DS rdata validator per RFC 4034 §5.1, RFC 4509, and RFC 6605.

    - ``key_tag`` must be in [0, 65535] (uint16).
    - ``algorithm`` must be in [0, 255] (uint8).
    - ``digest_type`` must be in [0, 255] (uint8).
    - ``digest`` must be a valid hexadecimal string.
    - For known digest types, the digest length is enforced:
      type 1 (SHA-1) = 40 hex chars, type 2 (SHA-256) = 64 hex chars,
      type 4 (SHA-384) = 96 hex chars.

    The deprecated legacy field names (``flags``, ``protocol``,
    ``public_key``) are not accepted in strict mode.

    Enabled as part of the ``strict`` validator set::

      manager:
        enabled:
          - strict
    '''

    _hex_re = re.compile(r'^[0-9a-fA-F]+$')
    _digest_type_lengths = {1: 40, 2: 64, 4: 96}

    def validate(self, value_cls, data, _type):
        if not isinstance(data, (list, tuple)):
            data = (data,)
        reasons = []
        for value in data:
            digest_type = None
            for field, max_val in (
                ('key_tag', 65535),
                ('algorithm', 255),
                ('digest_type', 255),
            ):
                if field not in value:
                    reasons.append(
                        ValidationReason(
                            f'missing {field}', validator_id=self.id
                        )
                    )
                else:
                    try:
                        int_val = int(value[field])
                        if not 0 <= int_val <= max_val:
                            reasons.append(
                                ValidationReason(
                                    f'invalid {field} "{int_val}"; must be 0-{max_val}',
                                    validator_id=self.id,
                                )
                            )
                        elif field == 'digest_type':
                            digest_type = int_val
                    except (ValueError, TypeError):
                        reasons.append(
                            ValidationReason(
                                f'invalid {field} "{value[field]}"',
                                validator_id=self.id,
                            )
                        )

            if 'digest' not in value:
                reasons.append(
                    ValidationReason('missing digest', validator_id=self.id)
                )
            else:
                digest = value['digest']
                if not digest or not self._hex_re.match(str(digest)):
                    reasons.append(
                        ValidationReason(
                            f'invalid digest "{digest}"; must be hex',
                            validator_id=self.id,
                        )
                    )
                elif digest_type in self._digest_type_lengths:
                    expected = self._digest_type_lengths[digest_type]
                    if len(str(digest)) != expected:
                        reasons.append(
                            ValidationReason(
                                f'digest must be {expected} hex characters for digest_type {digest_type}',
                                validator_id=self.id,
                            )
                        )
        return reasons


class DsValueBestPracticeValidator(ValueValidator):
    '''
    Checks DS records against deprecated algorithms and digest types per
    RFC 8624.

    - ``digest_type`` 1 (SHA-1) is NOT RECOMMENDED (§3.3); use
      digest_type 2 (SHA-256).
    - Signing ``algorithm`` values 1 (RSA/MD5), 3 (DSA/SHA1),
      5 (RSA/SHA-1), 6 (DSA-NSEC3-SHA1), and 7 (RSASHA1-NSEC3-SHA1)
      are deprecated (§3.1).

    Enabled as part of the ``best-practice`` validator set::

      manager:
        enabled:
          - best-practice
    '''

    _deprecated_algorithms = {
        1: 'RSA/MD5',
        3: 'DSA/SHA1',
        5: 'RSA/SHA-1',
        6: 'DSA-NSEC3-SHA1',
        7: 'RSASHA1-NSEC3-SHA1',
    }

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            if 'public_key' in value or 'flags' in value:
                continue
            try:
                algorithm = int(value['algorithm'])
                if algorithm in self._deprecated_algorithms:
                    name = self._deprecated_algorithms[algorithm]
                    reasons.append(
                        ValidationReason(
                            f'DS algorithm {algorithm} ({name}) is deprecated per RFC 8624',
                            validator_id=self.id,
                        )
                    )
            except (KeyError, ValueError, TypeError):
                pass
            try:
                digest_type = int(value['digest_type'])
                if digest_type == 1:
                    reasons.append(
                        ValidationReason(
                            'DS digest_type 1 (SHA-1) is not recommended per RFC 8624; use digest_type 2 (SHA-256)',
                            validator_id=self.id,
                        )
                    )
            except (KeyError, ValueError, TypeError):
                pass
        return reasons


class DsValue(EqualityTupleMixin, dict):
    # https://www.rfc-editor.org/rfc/rfc4034.html#section-5.1
    log = getLogger('DsValue')

    VALIDATORS = [
        values_required_validator,
        DsValueValidator('ds-value', sets={'legacy'}),
        DsValueRfcValidator('ds-value-rfc', sets={'strict'}),
        DsValueBestPracticeValidator(
            'ds-value-best-practice', sets={'best-practice'}
        ),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'anyOf': [
                {'required': ['key_tag', 'algorithm', 'digest_type', 'digest']},
                # deprecated legacy form kept valid until 2.0
                {'required': ['flags', 'protocol', 'algorithm', 'public_key']},
            ],
            'properties': {
                'key_tag': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'algorithm': {'type': 'integer', 'minimum': 0, 'maximum': 255},
                'digest_type': {
                    'type': 'integer',
                    'minimum': 0,
                    'maximum': 255,
                },
                'digest': {'type': 'string'},
                'flags': {'type': 'integer'},
                'protocol': {'type': 'integer'},
                'public_key': {'type': 'string'},
            },
        }

    @classmethod
    def from_rdata_text(cls, value):
        '''Parse one DS RDATA presentation string into internal field data.

        :param str value: DS RDATA in DNS master-file presentation format
        :returns: octoDNS internal-format DS field mapping
        :rtype: dict
        :raises octodns.record.rr.RdataParseError: if ``value`` is invalid
        '''
        try:
            key_tag, algorithm, digest_type, digest = value.split(None, 3)
        except ValueError:
            raise RdataParseError()
        try:
            key_tag = int(key_tag)
        except ValueError:
            pass
        try:
            algorithm = int(algorithm)
        except ValueError:
            pass
        try:
            digest_type = int(digest_type)
        except ValueError:
            pass
        # whitespace is allowed within the digest, RFC 4034 section 5.3
        digest = ''.join(digest.split())
        return {
            'key_tag': key_tag,
            'algorithm': algorithm,
            'digest_type': digest_type,
            'digest': digest,
        }

    @classmethod
    def process(cls, values):
        return [cls(v) for v in values]

    def __init__(self, value):
        # we need to instantiate both based on "old" style field names and new
        # it is safe to assume if public_key or flags are defined then it is "old" style
        if "public_key" in value or "flags" in value:
            init = {
                'key_tag': int(value['flags']),
                'algorithm': int(value['protocol']),
                'digest_type': int(value['algorithm']),
                'digest': str(value['public_key']).lower(),
            }
        else:
            init = {
                'key_tag': int(value['key_tag']),
                'algorithm': int(value['algorithm']),
                'digest_type': int(value['digest_type']),
                'digest': str(value['digest']).lower(),
            }
        super().__init__(init)

    @property
    def key_tag(self):
        return self['key_tag']

    @key_tag.setter
    def key_tag(self, value):
        self['key_tag'] = value

    @property
    def algorithm(self):
        return self['algorithm']

    @algorithm.setter
    def algorithm(self, value):
        self['algorithm'] = value

    @property
    def digest_type(self):
        return self['digest_type']

    @digest_type.setter
    def digest_type(self, value):
        self['digest_type'] = value

    @property
    def digest(self):
        return self['digest']

    @digest.setter
    def digest(self, value):
        self['digest'] = value

    @property
    def data(self):
        return self

    @classmethod
    def parse_rdata_text(cls, value):
        _deprecated_parse_rdata_text(cls)
        return cls.from_rdata_text(value)

    @property
    def rdata_text(self):
        _deprecated_rdata_text(self)
        return self.to_rdata_text()

    def to_rdata_text(self):
        '''Render this internal DS value as one RDATA presentation string.

        :returns: DS RDATA in DNS master-file presentation format
        :rtype: str
        '''
        return (
            f'{self.key_tag} {self.algorithm} {self.digest_type} {self.digest}'
        )

    def template(self, params):
        if '{' not in self.digest:
            return self
        new = self.__class__(self)
        new.digest = new.digest.format(**params)
        return new

    def _equality_tuple(self):
        return (self.key_tag, self.algorithm, self.digest_type, self.digest)

    def __repr__(self):
        return (
            f'{self.key_tag} {self.algorithm} {self.digest_type} {self.digest}'
        )


class DsRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc4034',
        'https://datatracker.ietf.org/doc/html/rfc4035',
        'https://datatracker.ietf.org/doc/html/rfc4509',
        'https://datatracker.ietf.org/doc/html/rfc6605',
        'https://datatracker.ietf.org/doc/html/rfc6840',
        'https://datatracker.ietf.org/doc/html/rfc8080',
        'https://datatracker.ietf.org/doc/html/rfc8624',
    )
    _type = 'DS'
    _value_type = DsValue


Record.register_type(DsRecord)
