#
#
#

from logging import getLogger

from ..record.validator import ValidationReason
from .exception import ZoneException

# back-compat re-export, ValidationReason lived here before moving to
# octodns.record.validator. No __all__ here (on purpose) so autodoc documents
# it once, at its new home, rather than duplicating it on this module's page
# too.
ValidationReason


def target_exists(zone, hostname, record):
    '''
    Whether the target of ``record`` has records in ``zone``, either its own or
    those of the wildcard that covers it. The only wildcard that can cover a
    name is the one immediately below its closest existing ancestor, and a name
    with records below it exists, so no wildcard covers it. ``record`` doesn't
    count when it is at that wildcard, otherwise it would cover its own missing
    target.

    Reference: https://datatracker.ietf.org/doc/html/rfc4592#section-3.3.1

    :param zone: The Zone to search.
    :param hostname: Target name relative to the zone (``''`` for the apex).
    :param record: The record that points to the target.
    :returns: bool
    '''
    if zone.get(hostname):
        return True

    names = {r.name for r in zone.records}
    while hostname and not any(
        n == hostname or n.endswith(f'.{hostname}') for n in names
    ):
        hostname = hostname.partition('.')[2]
        wildcard = f'*.{hostname}' if hostname else '*'
        if zone.get(wildcard) - {record}:
            return True
    return False


class ZoneValidatorRegistry:
    log = getLogger('Zone')

    def __init__(self):
        self.available = {}
        self.active = {}
        self.configured = False

    def register(self, validator, replace=False):
        if not isinstance(validator, ZoneValidator):
            raise ZoneException(
                f'{validator.__class__.__name__} must be a ZoneValidator instance'
            )
        if validator.id in self.available:
            if not replace:
                raise ZoneException(
                    f'ZoneValidator id "{validator.id}" already registered'
                )
            self.log.info(
                'register: overriding built-in zone validator id "%s"',
                validator.id,
            )
        self.available[validator.id] = validator

    def enable_sets(self, sets):
        self.configured = True
        self.active.clear()
        sets = set(sets)
        for validator in self.available.values():
            if validator.sets is None or sets & validator.sets:
                self.active[validator.id] = validator

    def enable(self, id):
        if id not in self.available:
            raise ZoneException(f'Unknown zone validator id "{id}"')
        self.active[id] = self.available[id]

    def disable(self, validator_id):
        if validator_id.startswith('_'):
            raise ZoneException(
                f'Cannot disable bridge zone validator "{validator_id}"'
            )
        return self.active.pop(validator_id, None) is not None

    def reset_active(self):
        self.active.clear()

    def registered(self):
        return list(self.active.values())

    def available_validators(self):
        return list(self.available.values())

    def process_zone(self, zone, partial=False):
        if not self.configured:
            self.log.warning(
                'process_zone: no zone validators configured, automatically enabling legacy set'
            )
            self.enable_sets({'legacy'})

        disabled = zone.disabled_zone_validators
        reasons = []
        for validator in self.active.values():
            if validator.id in disabled and not validator.id.startswith('_'):
                continue
            if partial and validator.requires_complete_zone:
                self.log.debug(
                    'process_zone: skipping "%s", zone %s is only partially populated',
                    validator.id,
                    zone.decoded_name,
                )
                continue
            reasons.extend(validator.validate(zone))

        return reasons


class ZoneValidator:
    '''
    Base class for zone-level validators.

    Subclasses override ``validate`` to return a list of ValidationReason
    objects describing any validation failures. An empty list indicates the
    zone is valid. The zone validator receives the fully assembled desired
    Zone and may examine any records within it. Because zone validators see
    the whole zone at once, they are suited for cross-record checks (e.g.
    requiring at least two MX values at the apex) that per-record validators
    cannot perform.

    Every zone validator instance has a non-empty ``id`` — a short, stable,
    kebab-case identifier (e.g. ``'multi-value-mx'``). Config-registered
    validators receive their config key as ``id`` automatically.

    When creating ``ValidationReason`` instances, pass ``validator_id=self.id``
    so that error output can attribute each reason to its source validator.

    A config-registered validator whose id matches a built-in's replaces
    that built-in in the registry — e.g. defining a ``validators:`` entry
    named after a built-in mail zone validator swaps it out for a custom
    instance with different parameters (such as enforcing mail/no-mail).

    Validators that report records that are *absent* (e.g. a missing NS
    delegation) may set the class attribute ``requires_complete_zone = True``.
    They are skipped when a zone is only partially populated, as happens in
    ``octodns-validate`` for zones with sources other than ``YamlProvider``,
    since the missing record may simply not have been loaded yet.
    '''

    requires_complete_zone = False

    def __init__(self, id, sets=None):
        '''
        :param id: Non-empty identifier for this validator instance.
        :param sets: Iterable of set names, or ``None`` to always activate.
        '''
        if not id:
            raise ValueError(
                f'{self.__class__.__name__} requires a non-empty id'
            )
        self.id = id
        self.sets = set(sets) if sets is not None else None

    def validate(self, zone):
        '''
        Validate a fully populated zone.

        :param zone: The Zone to validate.
        :returns: list[ValidationReason] of reason objects; empty when valid.
        '''
        return []
