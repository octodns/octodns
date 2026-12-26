#
#
#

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
    ValidationReason,
    ValueValidator,
    values_required_validator,
)


class MxValueValidator(ValueValidator):
    '''
    Validates MX rdata: an integer-parsable ``preference`` (or legacy
    ``priority`` alias) and a valid ``exchange`` FQDN (or legacy
    ``value`` alias).
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            if 'preference' in value or 'priority' in value:
                raw = value.get('preference', value.get('priority'))
                try:
                    int(raw)
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid preference "{raw}"', validator_id=self.id
                        )
                    )
            else:
                reasons.append(
                    ValidationReason('missing preference', validator_id=self.id)
                )
            exchange = None
            try:
                exchange = value.get('exchange') or value['value']
                reasons += _check_target_format(
                    exchange, _type, 'exchange', validator_id=self.id
                )
            except KeyError:
                reasons.append(
                    ValidationReason('missing exchange', validator_id=self.id)
                )
        return reasons


class MxValueRfcValidator(ValueValidator):
    '''
    Strict MX rdata validator per RFC 5321 and RFC 7505.

    - ``preference`` must be in [0, 65535].
    - When ``exchange`` is ``"."``, ``preference`` must be 0 (null MX
      per RFC 7505 §3).
    - When ``exchange`` is not ``"."``, it must be a valid FQDN.

    Enabled as part of the ``strict`` validator set::

      manager:
        enabled:
          - strict
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            preference = None
            if 'preference' in value or 'priority' in value:
                raw = value.get('preference', value.get('priority'))
                try:
                    preference = int(raw)
                    if not 0 <= preference <= 65535:
                        reasons.append(
                            ValidationReason(
                                f'preference "{preference}" out of range 0-65535',
                                validator_id=self.id,
                            )
                        )
                except (ValueError, TypeError):
                    reasons.append(
                        ValidationReason(
                            f'invalid preference "{raw}"', validator_id=self.id
                        )
                    )
            else:
                reasons.append(
                    ValidationReason('missing preference', validator_id=self.id)
                )

            exchange = value.get('exchange') or value.get('value')
            if not exchange:
                reasons.append(
                    ValidationReason('missing exchange', validator_id=self.id)
                )
            elif exchange == '.':
                if preference is not None and preference != 0:
                    reasons.append(
                        ValidationReason(
                            'preference must be 0 for null MX (exchange ".")',
                            validator_id=self.id,
                        )
                    )
            else:
                reasons += _check_target_format(
                    exchange, _type, 'exchange', validator_id=self.id
                )
        return reasons


class MxValueBestPracticeValidator(ValueValidator):
    '''
    Checks that the MX ``exchange`` field ends with a trailing ``.``
    (fully-qualified name).  Without the trailing dot resolvers may
    append the host search domain, causing extra lookups.

    Enabled as part of the ``best-practice`` validator set::

      manager:
        enabled:
          - best-practice
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            exchange = value.get('exchange') or value.get('value')
            if exchange:
                reasons += _check_target_trailing_dot(
                    exchange, _type, 'exchange', validator_id=self.id
                )
        return reasons


class MxValueNotIpValidator(ValueValidator):
    '''
    Checks that the MX ``exchange`` field is not an IP address.
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            exchange = value.get('exchange') or value.get('value')
            if exchange:
                reasons += _check_target_not_ip(
                    exchange, _type, 'exchange', validator_id=self.id
                )
        return reasons


class MxValue(EqualityTupleMixin, dict):
    VALIDATORS = [
        values_required_validator,
        MxValueValidator('mx-value', sets={'legacy'}),
        MxValueRfcValidator('mx-value-rfc', sets={'strict'}),
        MxValueNotIpValidator(
            'mx-value-not-ip', sets={'strict', 'best-practice'}
        ),
        MxValueBestPracticeValidator(
            'mx-value-best-practice', sets={'best-practice'}
        ),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'properties': {
                'preference': {
                    'type': 'integer',
                    'minimum': 0,
                    'maximum': 65535,
                },
                # legacy alias for preference
                'priority': {'type': 'integer', 'minimum': 0, 'maximum': 65535},
                'exchange': {'type': 'string'},
                # legacy alias for exchange
                'value': {'type': 'string'},
            },
            'allOf': [
                {
                    'anyOf': [
                        {'required': ['preference']},
                        {'required': ['priority']},
                    ]
                },
                {
                    'anyOf': [
                        {'required': ['exchange']},
                        {'required': ['value']},
                    ]
                },
            ],
        }

    @classmethod
    def from_rdata_text(cls, value):
        '''Parse one MX RDATA presentation string into internal field data.

        :param str value: MX RDATA in DNS master-file presentation format
        :returns: octoDNS internal-format MX field mapping
        :rtype: dict
        :raises octodns.record.rr.RdataParseError: if ``value`` is invalid
        '''
        try:
            preference, exchange = value.split(' ')
        except ValueError:
            raise RdataParseError()
        try:
            preference = int(preference)
        except ValueError:
            pass
        exchange = unquote(exchange)
        return {'preference': preference, 'exchange': exchange}

    @classmethod
    def process(cls, values):
        return [cls(v) for v in values]

    def __init__(self, value):
        # RFC1035 says preference, half the providers use priority
        try:
            preference = value['preference']
        except KeyError:
            preference = value['priority']
        # UNTIL 1.0 remove value fallback
        try:
            exchange = value['exchange']
        except KeyError:
            exchange = value['value']
        super().__init__(
            {'preference': int(preference), 'exchange': idna_encode(exchange)}
        )

    @property
    def preference(self):
        return self['preference']

    @preference.setter
    def preference(self, value):
        self['preference'] = value

    @property
    def exchange(self):
        return self['exchange']

    @exchange.setter
    def exchange(self, value):
        self['exchange'] = value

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
        '''Render this internal MX value as one RDATA presentation string.

        :returns: MX RDATA in DNS master-file presentation format
        :rtype: str
        '''
        return f'{self.preference} {self.exchange}'

    def template(self, params):
        if '{' not in self.exchange:
            return self
        new = self.__class__(self)
        new.exchange = new.exchange.format(**params)
        return new

    def _equality_tuple(self):
        return (self.preference, self.exchange)

    def __repr__(self):
        return f"'{self.preference} {self.exchange}'"


class MxRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc1035',
        'https://datatracker.ietf.org/doc/html/rfc5321',
        'https://datatracker.ietf.org/doc/html/rfc7505',
    )
    _type = 'MX'
    _value_type = MxValue


Record.register_type(MxRecord)
