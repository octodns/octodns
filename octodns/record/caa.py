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


class CaaValueValidator(ValueValidator):
    '''
    Validates CAA rdata: ``flags`` is an integer in [0, 255], and
    ``tag`` and ``value`` are present.
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                flags = int(value.get('flags', 0))
                if flags < 0 or flags > 255:
                    reasons.append(
                        ValidationReason(
                            f'invalid flags "{flags}"', validator_id=self.id
                        )
                    )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid flags "{value["flags"]}"',
                        validator_id=self.id,
                    )
                )

            if 'tag' not in value:
                reasons.append(
                    ValidationReason('missing tag', validator_id=self.id)
                )
            if 'value' not in value:
                reasons.append(
                    ValidationReason('missing value', validator_id=self.id)
                )
        return reasons


class CaaValueRfcValidator(ValueValidator):
    '''
    Strict CAA rdata validator per RFC 8659 §4.1.

    - ``flags`` must be 0 or 128 — only bit 0 (Issuer Critical) is
      defined; all other bits are reserved and must be zero.
    - ``tag`` must match ``[a-zA-Z0-9]+``.

    Enabled as part of the ``strict`` validator set::

      manager:
        enabled:
          - strict
    '''

    _tag_re = re.compile(r'^[a-zA-Z0-9]+$')

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                flags = int(value.get('flags', 0))
                if flags not in (0, 128):
                    reasons.append(
                        ValidationReason(
                            f'flags "{flags}" is not valid; must be 0 or 128',
                            validator_id=self.id,
                        )
                    )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid flags "{value["flags"]}"',
                        validator_id=self.id,
                    )
                )

            tag = value.get('tag')
            if not tag:
                reasons.append(
                    ValidationReason('missing tag', validator_id=self.id)
                )
            elif not self._tag_re.match(tag):
                reasons.append(
                    ValidationReason(
                        f'invalid tag "{tag}"', validator_id=self.id
                    )
                )

            if 'value' not in value:
                reasons.append(
                    ValidationReason('missing value', validator_id=self.id)
                )
        return reasons


class CaaValueBestPracticeValidator(ValueValidator):
    '''
    Checks that CAA records include an explicit ``issuewild`` property
    whenever an ``issue`` property is present.

    Per RFC 8659 §4.2, wildcard certificate issuance falls back to
    ``issue`` policy when no ``issuewild`` record exists; omitting
    ``issuewild`` makes the wildcard-issuance policy implicit rather
    than explicit.

    .. note::
       No longer part of the ``best-practice`` set. This check is about the
       assembled CAA RRset, but value validators run per-source-record,
       before same-name/type records from separate sources have had a
       chance to be combined by a configured merger (see
       :mod:`octodns.merge`) — a record contributing only ``issue`` would
       fail here even when another source supplies ``issuewild`` for the
       same name. :class:`~octodns.zone.caa.CaaZoneValidator`
       (``caa-best-practices``) performs the identical check once the zone
       is fully assembled and mergers have run, and remains part of
       ``best-practice``. This validator stays registered (with an empty
       ``sets``) so it can still be named explicitly in
       ``manager.validators.record.validators`` and so a pre-existing
       ``disable_validators``/``disabled_record_validators`` entry naming
       ``caa-value-best-practice`` keeps working; it is just never
       auto-enabled by a named set any more.

    Previously enabled as part of the ``best-practice`` validator set::

      manager:
        enabled:
          - best-practice
    '''

    def validate(self, value_cls, data, _type):
        tags = {v.get('tag') for v in data}
        if 'issue' in tags and 'issuewild' not in tags:
            return [
                ValidationReason(
                    'CAA issue tag is present without issuewild; add an explicit issuewild to clarify wildcard certificate policy',
                    validator_id=self.id,
                )
            ]
        return []


class CaaValue(EqualityTupleMixin, dict):
    # https://tools.ietf.org/html/rfc8659

    VALIDATORS = [
        values_required_validator,
        CaaValueValidator('caa-value', sets={'legacy'}),
        CaaValueRfcValidator('caa-value-rfc', sets={'strict'}),
        # empty `sets` means never auto-enabled by a named set (`None` would
        # mean the opposite — always on); see the validator's docstring.
        CaaValueBestPracticeValidator('caa-value-best-practice', sets=set()),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['tag', 'value'],
            'properties': {
                'flags': {'type': 'integer', 'minimum': 0, 'maximum': 255},
                'tag': {'type': 'string'},
                'value': {'type': 'string'},
            },
        }

    @classmethod
    def from_rdata_text(cls, value):
        '''Parse one CAA RDATA presentation string into internal field data.

        :param str value: CAA RDATA in DNS master-file presentation format
        :returns: octoDNS internal-format CAA field mapping
        :rtype: dict
        :raises octodns.record.rr.RdataParseError: if ``value`` is invalid
        '''
        try:
            # value may contain whitepsace
            flags, tag, value = value.split(' ', 2)
        except ValueError:
            raise RdataParseError()
        try:
            flags = int(flags)
        except ValueError:
            pass
        tag = unquote(tag)
        value = unquote(value)
        return {'flags': flags, 'tag': tag, 'value': value}

    @classmethod
    def process(cls, values):
        return [cls(v) for v in values]

    def __init__(self, value):
        super().__init__(
            {
                'flags': int(value.get('flags', 0)),
                'tag': value['tag'],
                'value': value['value'],
            }
        )

    @property
    def flags(self):
        return self['flags']

    @flags.setter
    def flags(self, value):
        self['flags'] = value

    @property
    def tag(self):
        return self['tag']

    @tag.setter
    def tag(self, value):
        self['tag'] = value

    @property
    def value(self):
        return self['value']

    @value.setter
    def value(self, value):
        self['value'] = value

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
        '''Render this internal CAA value as one RDATA presentation string.

        :returns: CAA RDATA in DNS master-file presentation format
        :rtype: str
        '''
        # RFC 8659 §4.1.1 requires value to be a quoted character-string
        return f'{self.flags} {self.tag} "{self.value}"'

    def template(self, params):
        if '{' not in self.value:
            return self
        new = self.__class__(self)
        new.value = new.value.format(**params)
        return new

    def _equality_tuple(self):
        return (self.flags, self.tag, self.value)

    def __repr__(self):
        return f'{self.flags} {self.tag} "{self.value}"'


class CaaRecord(ValuesMixin, Record):
    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc8657',
        'https://datatracker.ietf.org/doc/html/rfc8659',
        'https://datatracker.ietf.org/doc/html/rfc9495',
    )
    _type = 'CAA'
    _value_type = CaaValue


Record.register_type(CaaRecord)
