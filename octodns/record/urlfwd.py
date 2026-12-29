#
#
#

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


class UrlfwdValueValidator(ValueValidator):
    '''
    Validates URLFWD rdata: ``code`` is a valid HTTP redirect code,
    ``masking`` and ``query`` are in the recognized enum sets, and
    ``path`` and ``target`` are present.
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            try:
                code = int(value['code'])
                if code not in value_cls.VALID_CODES:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized return code "{code}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason('missing code', validator_id=self.id)
                )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid return code "{value["code"]}"',
                        validator_id=self.id,
                    )
                )
            try:
                masking = int(value['masking'])
                if masking not in value_cls.VALID_MASKS:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized masking setting "{masking}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason('missing masking', validator_id=self.id)
                )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid masking setting "{value["masking"]}"',
                        validator_id=self.id,
                    )
                )
            try:
                query = int(value['query'])
                if query not in value_cls.VALID_QUERY:
                    reasons.append(
                        ValidationReason(
                            f'unrecognized query setting "{query}"',
                            validator_id=self.id,
                        )
                    )
            except KeyError:
                reasons.append(
                    ValidationReason('missing query', validator_id=self.id)
                )
            except (ValueError, TypeError):
                reasons.append(
                    ValidationReason(
                        f'invalid query setting "{value["query"]}"',
                        validator_id=self.id,
                    )
                )
            for k in ('path', 'target'):
                if k not in value:
                    reasons.append(
                        ValidationReason(f'missing {k}', validator_id=self.id)
                    )
        return reasons


class UrlfwdValueNonEmptyValidator(ValueValidator):
    '''
    Rejects URLFWD records with an empty or null ``path`` or ``target``.

    Enabled as part of the ``strict`` validator set::

      manager:
        enabled:
          - strict
    '''

    def validate(self, value_cls, data, _type):
        reasons = []
        for value in data:
            if not isinstance(value, dict):
                continue
            for k in ('path', 'target'):
                # Absent keys are already reported by UrlfwdValueValidator.
                if k in value and not value[k]:
                    reasons.append(
                        ValidationReason(f'missing {k}', validator_id=self.id)
                    )
        return reasons


class UrlfwdValue(EqualityTupleMixin, dict):
    VALID_CODES = (301, 302)
    VALID_MASKS = (0, 1, 2)
    VALID_QUERY = (0, 1)

    VALIDATORS = [
        values_required_validator,
        UrlfwdValueValidator('urlfwd-value', sets={'legacy', 'strict'}),
        UrlfwdValueNonEmptyValidator(
            'urlfwd-value-non-empty', sets={'strict'}
        ),
    ]

    @classmethod
    def _schema(cls):
        return {
            'type': 'object',
            'required': ['path', 'target', 'code', 'masking', 'query'],
            'properties': {
                'path': {'type': 'string'},
                'target': {'type': 'string'},
                'code': {'type': 'integer', 'enum': list(cls.VALID_CODES)},
                'masking': {'type': 'integer', 'enum': list(cls.VALID_MASKS)},
                'query': {'type': 'integer', 'enum': list(cls.VALID_QUERY)},
            },
        }

    @classmethod
    def from_rdata_text(cls, value):
        '''Parse URLFWD RDATA presentation text into internal field data.

        :param str value: URLFWD RDATA in DNS master-file presentation format
        :returns: octoDNS internal-format URLFWD field mapping
        :rtype: dict
        :raises octodns.record.rr.RdataParseError: if ``value`` is invalid
        '''
        try:
            path, target, code, masking, query = value.split(' ')
        except ValueError:
            raise RdataParseError()
        try:
            code = int(code)
        except ValueError:
            pass
        try:
            masking = int(masking)
        except ValueError:
            pass
        try:
            query = int(query)
        except ValueError:
            pass
        path = unquote(path)
        target = unquote(target)
        return {
            'path': path,
            'target': target,
            'code': code,
            'masking': masking,
            'query': query,
        }

    @classmethod
    def process(cls, values):
        return [cls(v) for v in values]

    def __init__(self, value):
        super().__init__(
            {
                'path': value['path'],
                'target': value['target'],
                'code': int(value['code']),
                'masking': int(value['masking']),
                'query': int(value['query']),
            }
        )

    @property
    def path(self):
        return self['path']

    @path.setter
    def path(self, value):
        self['path'] = value

    @property
    def target(self):
        return self['target']

    @target.setter
    def target(self, value):
        self['target'] = value

    @property
    def code(self):
        return self['code']

    @code.setter
    def code(self, value):
        self['code'] = value

    @property
    def masking(self):
        return self['masking']

    @masking.setter
    def masking(self, value):
        self['masking'] = value

    @property
    def query(self):
        return self['query']

    @query.setter
    def query(self, value):
        self['query'] = value

    @classmethod
    def parse_rdata_text(cls, value):
        _deprecated_parse_rdata_text(cls)
        return cls.from_rdata_text(value)

    @property
    def rdata_text(self):
        _deprecated_rdata_text(self)
        return self.to_rdata_text()

    def to_rdata_text(self):
        '''Render this internal URLFWD value as RDATA presentation text.

        :returns: URLFWD RDATA in DNS master-file presentation format
        :rtype: str
        '''
        return f'"{self.path}" "{self.target}" {self.code} {self.masking} {self.query}'

    def template(self, params):
        if '{' not in self.path and '{' not in self.target:
            return self
        new = self.__class__(self)
        new.path = new.path.format(**params)
        new.target = new.target.format(**params)
        return new

    def _equality_tuple(self):
        return (self.path, self.target, self.code, self.masking, self.query)

    def __repr__(self):
        return f'"{self.path}" "{self.target}" {self.code} {self.masking} {self.query}'


class UrlfwdRecord(ValuesMixin, Record):
    REFERENCES = ()
    _type = 'URLFWD'
    _value_type = UrlfwdValue


Record.register_type(UrlfwdRecord)
