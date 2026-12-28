#
#
#

import re

from ..equality import EqualityTupleMixin
from .base import (
    Record,
    ValuesMixin,
    _deprecated_parse_rdata_text,
    _deprecated_rdata_text,
    unquote,
)
from .rr import RdataParseError
from .validator import (
    ValidationReason,
    ValueValidator,
    values_required_validator,
)


class SshfpValueValidator(ValueValidator):
    '''
    Validates SSHFP rdata: ``algorithm`` and ``fingerprint_type`` are
    from the recognized sets in RFC 4255/6594/7479/8709, and the ``fingerprint``
    hex string's length matches the fingerprint type (SHA-1 = 40,
    SHA-256 = 64).
    '''

    # Expected fingerprint hex-string length per fingerprint_type, from RFC
    # 4255/6594: type 1 = SHA-1 (160 bits, 40 hex chars), type 2 = SHA-256
    # (256 bits, 64 hex chars).
    FINGERPRINT_LENGTHS = {1: 40, 2: 64}

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                algorithm = int(value['algorithm'])
                if algorithm not in value_cls.VALID_ALGORITHMS:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized algorithm "{algorithm}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason('missing algorithm', validator_id=self.id)
                )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid algorithm "{value["algorithm"]}"',
                        validator_id=self.id,
                    )
                )
            # Start unset so the length check below can tell the difference
            # between a known-good fingerprint_type and a missing/invalid one.
            fingerprint_type = None
            try:
                fingerprint_type = int(value['fingerprint_type'])
                if fingerprint_type not in value_cls.VALID_FINGERPRINT_TYPES:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized fingerprint_type "{fingerprint_type}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason(
                        'missing fingerprint_type', validator_id=self.id
                    )
                )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid fingerprint_type "{value["fingerprint_type"]}"',
                        validator_id=self.id,
                    )
                )
            if value.get('fingerprint') is None:
                reasons.append(
                    ValidationReason(
                        'missing fingerprint', validator_id=self.id
                    )
                )
            # Only length-check when we have both a known fingerprint_type and
            # an actual fingerprint; unknown types and missing fingerprints
            # are already reported above and we don't want to stack a
            # confusing secondary error on top of them.
            elif fingerprint_type in self.FINGERPRINT_LENGTHS:
                expected = self.FINGERPRINT_LENGTHS[fingerprint_type]
                actual = len(value['fingerprint'])
                if actual != expected:
                    reasons.append(
                        ValidationReason(
                            f'fingerprint length {actual} does not match fingerprint_type {fingerprint_type} (expected {expected})',
                            validator_id=self.id,
                        )
                    )
        return reasons


class SshfpValueRfcValidator(ValueValidator):
    '''
    Strict SSHFP rdata validator per RFC 4255/6594/7479/8709.

    - ``algorithm`` must be an integer in [0, 255].
    - ``fingerprint_type`` must be an integer in [0, 255].
    - ``fingerprint`` must be a valid lowercase hex string.
    - For ``fingerprint_type`` 1 (SHA-1): fingerprint must be 40 hex chars.
    - For ``fingerprint_type`` 2 (SHA-256): fingerprint must be 64 hex chars.

    Enabled as part of the ``strict`` validator set::

      manager:
        enabled:
          - strict
    '''

    _hex_re = re.compile(r'^[0-9a-fA-F]+$')
    _fingerprint_type_lengths = {1: 40, 2: 64}

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            fingerprint_type = None
            for field, max_val in (
                ('algorithm', 255),
                ('fingerprint_type', 255),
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
                        elif field == 'fingerprint_type':
                            fingerprint_type = int_val
                    except (ValueError, TypeError):
                        reasons.append(
                            ValidationReason(
                                f'invalid {field} "{value[field]}"',
                                validator_id=self.id,
                            )
                        )
            if 'fingerprint' not in value:
                reasons.append(
                    ValidationReason(
                        'missing fingerprint', validator_id=self.id
                    )
                )
            else:
                fp = value['fingerprint']
                if not fp or not self._hex_re.match(str(fp)):
                    reasons.append(
                        ValidationReason(
                            f'invalid fingerprint "{fp}"; must be hex',
                            validator_id=self.id,
                        )
                    )
                elif fingerprint_type in self._fingerprint_type_lengths:
                    expected = self._fingerprint_type_lengths[fingerprint_type]
                    if len(str(fp)) != expected:
                        reasons.append(
                            ValidationReason(
                                f'fingerprint must be {expected} hex characters for fingerprint_type {fingerprint_type}',
                                validator_id=self.id,
                            )
                        )
        return reasons


class SshfpValueBestPracticeValidator(ValueValidator):
    '''
    Checks that SSHFP records use SHA-256 (fingerprint_type 2) rather
    than the deprecated SHA-1 (fingerprint_type 1).

    SHA-1 is cryptographically weak; RFC 8709 formalises Ed25519 support
    and operational guidance consistently recommends SHA-256 fingerprints.

    Enabled as part of the ``best-practice`` validator set::

      manager:
        enabled:
          - best-practice
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                fp_type = int(value['fingerprint_type'])
            except (KeyError, ValueError, TypeError):
                continue
            if fp_type == 1:
                reasons.append(
                    ValidationReason(
                        'SSHFP fingerprint_type 1 (SHA-1) is deprecated; use fingerprint_type 2 (SHA-256)',
                        validator_id=self.id,
                    )
                )
        return reasons


class SshfpValue(EqualityTupleMixin, dict):
    # RSA, DSA, ECDSA, Ed25519, Ed448; 5 is unassigned
    VALID_ALGORITHMS = (1, 2, 3, 4, 6)
    VALID_FINGERPRINT_TYPES = (1, 2)

    VALIDATORS = [
        values_required_validator,
        SshfpValueValidator('sshfp-value', sets={'legacy'}),
        SshfpValueRfcValidator('sshfp-value-rfc', sets={'strict'}),
        SshfpValueBestPracticeValidator(
            'sshfp-value-best-practice', sets={'best-practice'}
        ),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['algorithm', 'fingerprint_type', 'fingerprint'],
            'properties': {
                'algorithm': {'enum': list(cls.VALID_ALGORITHMS)},
                'fingerprint_type': {'enum': list(cls.VALID_FINGERPRINT_TYPES)},
                # fingerprint length-matches-type is enforced by octoDNS at
                # load time, not expressible cleanly in JSON Schema
                'fingerprint': {'type': 'string'},
            },
        }

    @classmethod
    def from_rdata_text(cls, value):
        '''Parse one SSHFP RDATA presentation string into internal field data.

        :param str value: SSHFP RDATA in DNS master-file presentation format
        :returns: octoDNS internal-format SSHFP field mapping
        :rtype: dict
        :raises octodns.record.rr.RdataParseError: if ``value`` is invalid
        '''
        try:
            algorithm, fingerprint_type, fingerprint = value.split(' ')
        except ValueError:
            raise RdataParseError()
        try:
            algorithm = int(algorithm)
        except ValueError:
            pass
        try:
            fingerprint_type = int(fingerprint_type)
        except ValueError:
            pass
        fingerprint = unquote(fingerprint)
        return {
            'algorithm': algorithm,
            'fingerprint_type': fingerprint_type,
            'fingerprint': fingerprint,
        }

    @classmethod
    def process(cls, values):
        return [cls(v) for v in values]

    def __init__(self, value):
        super().__init__(
            {
                'algorithm': int(value['algorithm']),
                'fingerprint_type': int(value['fingerprint_type']),
                'fingerprint': str(value['fingerprint']).lower(),
            }
        )

    @property
    def algorithm(self):
        return self['algorithm']

    @algorithm.setter
    def algorithm(self, value):
        self['algorithm'] = value

    @property
    def fingerprint_type(self):
        return self['fingerprint_type']

    @fingerprint_type.setter
    def fingerprint_type(self, value):
        self['fingerprint_type'] = value

    @property
    def fingerprint(self):
        return self['fingerprint']

    @fingerprint.setter
    def fingerprint(self, value):
        self['fingerprint'] = value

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
        '''Render this internal SSHFP value as one RDATA presentation string.

        :returns: SSHFP RDATA in DNS master-file presentation format
        :rtype: str
        '''
        return f'{self.algorithm} {self.fingerprint_type} {self.fingerprint}'

    def template(self, params):
        if '{' not in self.fingerprint:
            return self
        new = self.__class__(self)
        new.fingerprint = new.fingerprint.format(**params)
        return new

    def _equality_tuple(self):
        return (self.algorithm, self.fingerprint_type, self.fingerprint)

    def __repr__(self):
        return f"'{self.algorithm} {self.fingerprint_type} {self.fingerprint}'"


class SshfpRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc4255',
        'https://datatracker.ietf.org/doc/html/rfc6594',
        'https://datatracker.ietf.org/doc/html/rfc7479',
        'https://datatracker.ietf.org/doc/html/rfc8709',
    )
    _type = 'SSHFP'
    _value_type = SshfpValue


Record.register_type(SshfpRecord)
