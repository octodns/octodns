#
#
#

import re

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
from .target import (
    _check_target_format,
    _check_target_not_ip,
    _check_target_trailing_dot,
)
from .validator import (
    RecordValidator,
    ValidationReason,
    ValueValidator,
    values_required_validator,
)


class SrvNameValidator(RecordValidator):
    '''
    Validates that an SRV record's name matches the
    ``_service._protocol`` pattern required by RFC 2782 (e.g.
    ``_http._tcp``), or is a wildcard.
    '''

    _name_re = re.compile(r'^(\*|_[^\.]+)\.[^\.]+')

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        if not self._name_re.match(name):
            return [
                ValidationReason(
                    'invalid name for SRV record', validator_id=self.id
                )
            ]
        return []


class SrvValueValidator(ValueValidator):
    '''
    Validates SRV rdata: priority, weight, and port are present and
    integer-parsable, and target is a valid FQDN.
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            # TODO: validate algorithm and fingerprint_type values
            try:
                int(value['priority'])
            except KeyError:
                reasons.append(
                    ValidationReason('missing priority', validator_id=self.id)
                )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid priority "{value["priority"]}"',
                        validator_id=self.id,
                    )
                )
            try:
                int(value['weight'])
            except KeyError:
                reasons.append(
                    ValidationReason('missing weight', validator_id=self.id)
                )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid weight "{value["weight"]}"',
                        validator_id=self.id,
                    )
                )
            try:
                int(value['port'])
            except KeyError:
                reasons.append(
                    ValidationReason('missing port', validator_id=self.id)
                )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid port "{value["port"]}"', validator_id=self.id
                    )
                )
            try:
                target = value['target']
                reasons += _check_target_format(
                    target, _type, 'target', validator_id=self.id
                )
            except KeyError:
                reasons.append(
                    ValidationReason('missing target', validator_id=self.id)
                )
        return reasons


class SrvNameRfcValidator(RecordValidator):
    '''
    Strict SRV name validator per RFC 2782 and RFC 6335 §5.1.

    Requires the first two labels of the record name to be
    ``_service._proto`` (``*._proto`` is still accepted for wildcards).
    Both the service and proto label bodies (after the leading ``_``)
    must conform to the RFC 6335 §5.1 service name syntax: 1-15 US-ASCII
    letters, digits, or hyphens, containing at least one letter, not
    starting or ending with a hyphen, and with no consecutive hyphens.

    Enabled as part of the ``rfc`` validator set::

      manager:
        enabled:
          - rfc
    '''

    _service_name_re = re.compile(
        r'[A-Za-z0-9]([A-Za-z0-9-]{0,13}[A-Za-z0-9])?'
    )

    @classmethod
    def _is_valid_service_name(cls, body):
        if not cls._service_name_re.fullmatch(body) or '--' in body:
            return False
        # the regex limits body to US-ASCII, so isalpha is ASCII-only here
        return any(c.isalpha() for c in body)

    def validate(self, record_cls, name, fqdn, data, disabled=None):
        labels = name.split('.') if name else []
        if len(labels) < 2:
            return [
                ValidationReason(
                    'SRV name must have at least two labels (_service._proto)',
                    validator_id=self.id,
                )
            ]

        reasons = []
        service, proto = labels[0], labels[1]
        if service != '*' and not (
            service.startswith('_') and self._is_valid_service_name(service[1:])
        ):
            reasons.append(
                ValidationReason(
                    f'invalid SRV service label "{service}"',
                    validator_id=self.id,
                )
            )
        if not (
            proto.startswith('_') and self._is_valid_service_name(proto[1:])
        ):
            reasons.append(
                ValidationReason(
                    f'invalid SRV proto label "{proto}"', validator_id=self.id
                )
            )
        return reasons


class SrvValueRfcValidator(ValueValidator):
    '''
    Strict SRV rdata validator per RFC 2782.

    - ``priority``, ``weight``, and ``port`` must each be present, an
      integer, and in the 0-65535 range.
    - ``target`` must be present and either ``"."`` or a valid FQDN.
    - When ``target`` is ``"."``, ``priority``, ``weight``, and
      ``port`` must all be ``0`` (RFC 2782 "service not available"
      convention).
    - When ``target`` is not ``"."``, ``port`` must be greater than
      0 (port 0 is IANA-reserved).

    Replaces ``SrvValueValidator``. Enabled as part of the ``strict``
    validator set::

      manager:
        enabled:
          - strict
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            # fields that are missing or aren't integers are left out, there's
            # nothing further to check about them
            fields = {}
            for name in ('priority', 'weight', 'port'):
                if name not in value:
                    reasons.append(
                        ValidationReason(
                            f'missing {name}', validator_id=self.id
                        )
                    )
                    continue
                try:
                    v = fields[name] = int(value[name])
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid {name} "{value[name]}"',
                            validator_id=self.id,
                        )
                    )
                    continue
                if not 0 <= v <= 65535:
                    reasons.append(
                        ValidationReason(
                            f'{name} "{v}" out of range 0-65535',
                            validator_id=self.id,
                        )
                    )
            target = value.get('target')
            reasons += _check_target_format(
                target, _type, 'target', validator_id=self.id
            )
            if target == '.':
                for name, v in fields.items():
                    if v != 0:
                        reasons.append(
                            ValidationReason(
                                f'{name} must be 0 when target is "."',
                                validator_id=self.id,
                            )
                        )
            elif target and fields.get('port') == 0:
                reasons.append(
                    ValidationReason(
                        'port 0 is reserved; must be > 0 when target is not "."',
                        validator_id=self.id,
                    )
                )
        return reasons


class SrvValueBestPracticeValidator(ValueValidator):
    '''
    Checks that the SRV ``target`` field ends with a trailing ``.``
    (fully-qualified name).

    Enabled as part of the ``best-practice`` validator set::

      manager:
        enabled:
          - best-practice
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            target = value.get('target')
            if target:
                reasons += _check_target_trailing_dot(
                    target, _type, 'target', validator_id=self.id
                )
        return reasons


class SrvValueNotIpValidator(ValueValidator):
    '''
    Checks that the SRV ``target`` field is not an IP address.
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            target = value.get('target')
            if target:
                reasons += _check_target_not_ip(
                    target, _type, 'target', validator_id=self.id
                )
        return reasons


class SrvValue(EqualityTupleMixin, dict):
    VALIDATORS = [
        values_required_validator,
        SrvValueValidator('srv-value', sets={'legacy'}),
        SrvValueRfcValidator('srv-value-rfc', sets={'strict'}),
        SrvValueNotIpValidator(
            'srv-value-not-ip', sets={'strict', 'best-practice'}
        ),
        SrvValueBestPracticeValidator(
            'srv-value-best-practice', sets={'best-practice'}
        ),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['priority', 'weight', 'port', 'target'],
            'properties': {
                'priority': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'weight': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'port': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'target': {'type': 'string'},
            },
        }

    @classmethod
    def from_rdata_text(cls, value):
        '''Parse one SRV RDATA presentation string into internal field data.

        :param str value: SRV RDATA in DNS master-file presentation format
        :returns: octoDNS internal-format SRV field mapping
        :rtype: dict
        :raises octodns.record.rr.RdataParseError: if ``value`` is invalid
        '''
        try:
            priority, weight, port, target = value.split(' ')
        except ValueError:
            raise RdataParseError()
        try:
            priority = int(priority)
        except ValueError:
            pass
        try:
            weight = int(weight)
        except ValueError:
            pass
        try:
            port = int(port)
        except ValueError:
            pass
        target = unquote(target)
        return {
            'priority': priority,
            'weight': weight,
            'port': port,
            'target': target,
        }

    @classmethod
    def process(cls, values):
        return [cls(v) for v in values]

    def __init__(self, value):
        super().__init__(
            {
                'priority': int(value['priority']),
                'weight': int(value['weight']),
                'port': int(value['port']),
                'target': idna_encode(value['target']),
            }
        )

    @property
    def priority(self):
        return self['priority']

    @priority.setter
    def priority(self, value):
        self['priority'] = value

    @property
    def weight(self):
        return self['weight']

    @weight.setter
    def weight(self, value):
        self['weight'] = value

    @property
    def port(self):
        return self['port']

    @port.setter
    def port(self, value):
        self['port'] = value

    @property
    def target(self):
        return self['target']

    @target.setter
    def target(self, value):
        self['target'] = value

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
        '''Render this internal SRV value as one RDATA presentation string.

        :returns: SRV RDATA in DNS master-file presentation format
        :rtype: str
        '''
        return f"{self.priority} {self.weight} {self.port} {self.target}"

    def template(self, params):
        if '{' not in self.target:
            return self
        new = self.__class__(self)
        new.target = new.target.format(**params)
        return new

    def _equality_tuple(self):
        return (self.priority, self.weight, self.port, self.target)

    def __repr__(self):
        return f"'{self.priority} {self.weight} {self.port} {self.target}'"


class SrvRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc2782',
        'https://datatracker.ietf.org/doc/html/rfc6335',
    )
    _type = 'SRV'
    _value_type = SrvValue
    VALIDATORS = [
        SrvNameValidator('srv-name', sets={'legacy'}),
        SrvNameRfcValidator('srv-name-rfc', sets={'strict'}),
    ]


Record.register_type(SrvRecord)
