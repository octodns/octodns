#
#
#

import re
from collections import defaultdict
from copy import deepcopy
from logging import getLogger

from ..deprecation import deprecated
from ..idna import idna_decode, idna_encode, idna_lower
from ..record import Create, Delete
from .exception import ValidationError, ZoneException
from .validator import ZoneValidatorRegistry


class SubzoneRecordException(Exception):
    '''
    Exception raised when a record belongs in a sub-zone but is added to the parent.

    This exception is raised when attempting to add a record to a zone that
    should actually be managed in a configured sub-zone. Only NS and DS records
    are allowed at the sub-zone boundary.

    :param record: The record that caused the exception.
    :type record: octodns.record.base.Record
    '''

    def __init__(self, msg, record):
        self.record = record

        if record.context:
            msg += f', {record.context}'

        super().__init__(msg)


class DuplicateRecordException(Exception):
    '''
    Exception raised when attempting to add a duplicate record to a zone.

    A duplicate is defined as a record with the same name and type as an
    existing record in the zone. The exception includes references to both
    the existing and new records for debugging.

    :param existing: The existing record in the zone.
    :type existing: octodns.record.base.Record
    :param new: The new record being added.
    :type new: octodns.record.base.Record
    '''

    def __init__(self, msg, existing, new):
        self.existing = existing
        self.new = new

        if existing.context:
            if new.context:
                # both have context
                msg += f'\n  existing: {existing.context}\n  new:      {new.context}'
            else:
                # only existing has context
                msg += (
                    f'\n  existing: {existing.context}\n  new:      [UNKNOWN]'
                )
        elif new.context:
            # only new has context
            msg += f'\n  existing: [UNKNOWN]\n  new:      {new.context}'
        # else no one has context

        super().__init__(msg)


class InvalidNameError(Exception):
    '''
    Exception raised when a zone name is invalid.

    Zone names must:
    - End with a dot (.)
    - Not contain double dots (..)
    - Not contain whitespace
    '''

    pass


class Zone(object):
    '''
    Container for DNS records belonging to a single DNS zone.

    A Zone represents a DNS zone and manages all the records within it. It
    provides methods for adding, removing, and querying records, as well as
    computing changes between zones and applying those changes.

    Zones support copy-on-write semantics via the :meth:`copy` method, which
    creates shallow copies that are hydrated on first modification. This allows
    for efficient processing of zones through multiple stages without
    unnecessary copying.

    Key features:

    - **Record management**: Add, remove, and query DNS records
    - **Validation**: Enforce DNS standards (CNAME restrictions, sub-zone rules)
    - **IDNA support**: Handle internationalized domain names
    - **Sub-zone awareness**: Respect configured sub-zone boundaries
    - **Change tracking**: Compute differences between desired and existing state
    - **Copy-on-write**: Efficient shallow copying with lazy hydration

    Example usage::

      from octodns.zone import Zone
      from octodns.record import Record

      zone = Zone('example.com.', [])
      record = Record.new(zone, 'www', {'type': 'A', 'ttl': 300, 'value': '1.2.3.4'})
      zone.add_record(record)
      zone.validate()

      # Create a shallow copy
      copy = zone.copy()
      # Modifications to copy don't affect the original until hydrated

    See Also:
        - :doc:`/zone_lifecycle` for details on zone processing workflow
        - :class:`octodns.record.base.Record`
        - :class:`octodns.provider.base.BaseProvider`
    '''

    log = getLogger('Zone')
    validators = ZoneValidatorRegistry()

    REFERENCES = (
        'https://datatracker.ietf.org/doc/html/rfc1034',
        'https://datatracker.ietf.org/doc/html/rfc1035',
        'https://datatracker.ietf.org/doc/html/rfc2181',
        'https://datatracker.ietf.org/doc/html/rfc4592',
    )

    def __init__(
        self,
        name,
        sub_zones,
        update_pcent_threshold=None,
        delete_pcent_threshold=None,
        ignore_subzone_adds=False,
        context=None,
        validators=None,
        mergers=None,
        dnssec=None,
    ):
        '''
        Initialize a DNS zone.

        :param name: The zone name (must end with a dot). Internationalized
                     domain names (IDN) are automatically encoded to IDNA format.
        :type name: str
        :param sub_zones: List of sub-zone names managed separately. Records
                          belonging to sub-zones will be rejected (except NS/DS
                          at the boundary, and A/AAAA glue for names listed
                          by the sub-zone's NS record in this zone). Glue is
                          evaluated once the zone is read, so it may be added
                          before or after the NS record.
        :type sub_zones: list[str]
        :param update_pcent_threshold: Override for maximum update percentage
                                       threshold. If None, uses provider default.
        :type update_pcent_threshold: float or None
        :param delete_pcent_threshold: Override for maximum delete percentage
                                       threshold. If None, uses provider default.
        :type delete_pcent_threshold: float or None
        :param ignore_subzone_adds: If True, silently drop records that belong
                                    under a configured sub-zone instead of
                                    raising. Useful when a source returns
                                    records that overlap a configured
                                    sub-zone. Records explicitly marked
                                    ``lenient=True`` keep their existing
                                    warn-and-add behavior.
        :type ignore_subzone_adds: bool
        :param context: The context in which the zone was defined (e.g. the
                        filename and line number it was found at).
        :type context: str or None
        :param validators: Per-zone validator configuration, additive to any
                    globally-disabled validators. Mirrors the shape of the
                    global ``manager.validators`` config::

                      {
                          'record': {'disable_validators': {'MX': ['mx-value']}},
                          'zone': {'disable_validators': ['dname-coexistence']},
                      }

                    Only ``disable_validators`` is currently honored (record
                    ids cover both record and value validators for the
                    type); other keys are accepted but ignored so config can
                    stay forward-compatible as more per-zone validator
                    controls are added. Framework bridge validators (ids
                    starting with ``_``) cannot be disabled and raise
                    ``ZoneException`` if listed.
        :type validators: dict or None
        :param mergers: Optional list of merger instances (subclasses of
                    ``octodns.merge.base.BaseMerger``) that combine records
                    sharing a name and type instead of raising
                    ``DuplicateRecordException``. The list is folded left:
                    each merger sees the accumulated record as its first arg
                    and the incoming record as its second; the first merger
                    that produces a merged record feeds the next. When no
                    merger produces a merge the normal duplicate error is
                    raised. Passing an empty list or ``None`` disables merging
                    (the default behavior).
        :type mergers: list or None
        :param dnssec: Optional per-zone DNSSEC configuration, e.g.
                    ``{'enabled': True}``. ``enabled`` is tri-state: absent
                    leaves the provider's current signing setting untouched,
                    ``True`` ensures signing is on, and ``False`` ensures it
                    is off. A deep copy is stored so callers can't mutate
                    the zone's config after the fact, nested values such as
                    the ``targets`` list included; ``None`` is stored as an
                    empty dict.
        :type dnssec: dict or None

        :raises InvalidNameError: If the zone name is invalid (missing trailing
                                  dot, contains double dots, or has whitespace).
        :raises ZoneException: If ``validators`` lists a bridge validator id
                               (starting with ``_``) to disable.

        .. important::
           - Zone names must end with a dot (.)
           - Zone names are automatically encoded to IDNA format internally
           - Sub-zones prevent records from being added to the parent zone
        '''
        if not name[-1] == '.':
            raise InvalidNameError(
                f'Invalid zone name {name}, missing ending dot'
            )
        elif '..' in name:
            raise InvalidNameError(
                f'Invalid zone name {name}, double dot not allowed'
            )
        elif ' ' in name or '\t' in name:
            raise InvalidNameError(
                f'Invalid zone name {name}, whitespace not allowed'
            )

        # internally everything is idna
        self.name = idna_encode(str(name)) if name else name
        # we'll keep a decoded version around for logs and errors
        self.decoded_name = idna_decode(self.name)
        self.sub_zones = sub_zones
        # We're grouping by node, it allows us to efficiently search for
        # duplicates and detect when CNAMEs co-exist with other records. Also
        # node that we always store things with Record.name which will be idna
        # encoded thus we don't have to deal with idna/utf8 collisions
        self._records = defaultdict(set)
        self._pending_glue = []
        self._root_ns = None
        # optional leading . to match empty hostname
        # optional trailing . b/c some sources don't have it on their fqdn
        self._utf8_name_re = re.compile(fr'\.?{idna_decode(name)}?$')
        self._idna_name_re = re.compile(fr'\.?{self.name}?$')

        self.update_pcent_threshold = update_pcent_threshold
        self.delete_pcent_threshold = delete_pcent_threshold
        self.ignore_subzone_adds = ignore_subzone_adds
        self.context = context

        # Kept raw (not named `validators` to avoid shadowing the
        # class-level `validators` registry, see below) so `copy()` can
        # forward it unchanged and any future per-zone validator knobs only
        # need to be understood here, not by every caller that constructs a
        # Zone.
        self.validators_config = validators or {}
        self.disabled_record_validators, self.disabled_zone_validators = (
            self._parse_validators_config(self.validators_config)
        )

        # Optional mergers combined left-to-right in add_record when a
        # duplicate is detected. Forwarded unchanged by copy().
        self.mergers = mergers or []

        # Per-zone DNSSEC config. Always a dict, deep-copied, nested lists
        # included, so a target can adjust its own copy without affecting
        # the caller's or other targets'. Forwarded by copy(), which copies
        # it again through here.
        self.dnssec = deepcopy(dnssec) if dnssec else {}

        # Copy-on-write semantics support, when `not None` this property will
        # point to a location with records for this `Zone`. Once `hydrated`
        # this property will be set to None
        self._origin = None

        self.log.debug('__init__: zone=%s, sub_zones=%s', self, sub_zones)

    def _parse_validators_config(self, validators_config):
        record_config = validators_config.get('record') or {}
        disabled_record_validators = {}
        for record_type, ids in (
            record_config.get('disable_validators') or {}
        ).items():
            ids = set(ids)
            for validator_id in ids:
                if validator_id.startswith('_'):
                    raise ZoneException(
                        f'Cannot disable bridge validator "{validator_id}" in zone {self.decoded_name}'
                    )
            disabled_record_validators[record_type] = frozenset(ids)

        zone_config = validators_config.get('zone') or {}
        disabled_zone_validators = set()
        for validator_id in zone_config.get('disable_validators') or []:
            if validator_id.startswith('_'):
                raise ZoneException(
                    f'Cannot disable bridge zone validator "{validator_id}" in zone {self.decoded_name}'
                )
            disabled_zone_validators.add(validator_id)

        return disabled_record_validators, frozenset(disabled_zone_validators)

    @property
    def records(self):
        '''
        Get all records in this zone.

        Returns a set of all DNS records in the zone. If this is a shallow copy
        (not yet hydrated), returns records from the origin zone.

        :return: Set of all records in the zone.
        :rtype: set[octodns.record.base.Record]
        '''
        if self._origin:
            return self._origin.records
        self._resolve_glue()
        return set([r for _, node in self._records.items() for r in node])

    @property
    def root_ns(self):
        '''
        Get the root NS record for this zone.

        The root NS record is the NS record at the zone apex (empty hostname).
        Returns None if no root NS record exists.

        :return: The root NS record, or None if not present.
        :rtype: octodns.record.ns.NsRecord or None
        '''
        if self._origin:
            return self._origin.root_ns
        return self._root_ns

    @classmethod
    def register_zone_validator(cls, validator, replace=False):
        cls.validators.register(validator, replace=replace)

    @classmethod
    def enable_zone_validators(cls, sets):
        cls.validators.enable_sets(sets)

    @classmethod
    def enable_zone_validator(cls, id):
        cls.validators.enable(id)

    @classmethod
    def disable_zone_validator(cls, validator_id):
        return cls.validators.disable(validator_id)

    @classmethod
    def registered_zone_validators(cls):
        return cls.validators.registered()

    @classmethod
    def available_zone_validators(cls):
        return cls.validators.available_validators()

    def validate(self, lenient=False, partial=False):
        reasons = self.validators.process_zone(self, partial=partial)
        if not reasons:
            return

        reasons_to_raise = []
        reasons_to_warn = []
        for reason in reasons:
            if lenient or reason.lenient:
                reasons_to_warn.append(reason)
            else:
                reasons_to_raise.append(reason)

        if reasons_to_warn:
            self.log.warning(
                ValidationError.build_message(
                    self.decoded_name, reasons_to_warn, context=self.context
                )
            )

        if reasons_to_raise:
            raise ValidationError(
                self.decoded_name, reasons_to_raise, context=self.context
            )

    def get(self, name, type=None):
        '''
        Return records at the given name, optionally filtered by type.

        :param name: Record name relative to the zone (``''`` for the apex).
        :type name: str
        :param type: DNS record type to filter on (e.g. ``'MX'``), or ``None``
                     to return all types at that name.
        :type type: str or None
        :return: Set of matching records; empty set when none are found.
        :rtype: set[octodns.record.base.Record]
        '''
        if self._origin:
            return self._origin.get(name, type=type)
        self._resolve_glue()
        records = self._records.get(name, ())
        if type is None:
            return set(records)
        return {r for r in records if r._type == type}

    def get_type(self, name, type):
        '''
        Return record of the specified type at the given name.

        :param name: Record name relative to the zone (``''`` for the apex).
        :type name: str
        :param type: DNS record type (e.g. ``'MX'``)
        :type type: str
        :return: Matching records; None when no matching record is found.
        :rtype: octodns.record.base.Record or None
        '''
        try:
            return next(iter(self.get(name, type=type)))
        except StopIteration:
            return None

    def hostname_from_fqdn(self, fqdn):
        '''
        Extract the hostname portion from a fully qualified domain name.

        Strips the zone name from the FQDN to get just the hostname portion.
        Handles both IDNA-encoded and UTF-8 domain names correctly.

        :param fqdn: Fully qualified domain name.
        :type fqdn: str

        :return: The hostname portion (without the zone name).
        :rtype: str

        Example::

          zone = Zone('example.com.', [])
          zone.hostname_from_fqdn('www.example.com.')  # Returns 'www'
          zone.hostname_from_fqdn('example.com.')      # Returns ''
        '''
        try:
            fqdn.encode('ascii')
            # it's non-idna or idna encoded
            return self._idna_name_re.sub('', idna_encode(fqdn))
        except UnicodeEncodeError:
            # it has utf8 chars
            return self._utf8_name_re.sub('', idna_lower(fqdn))

    def owns(self, _type, fqdn):
        '''
        Determine if this zone owns a given FQDN for a specific record type.

        Checks whether a record with the given FQDN and type should be managed
        by this zone, taking into account sub-zone boundaries. Records under
        sub-zones are not owned by the parent (except NS records at the exact
        sub-zone boundary).

        :param _type: The DNS record type (e.g., 'A', 'CNAME', 'NS').
        :type _type: str
        :param fqdn: Fully qualified domain name to check.
        :type fqdn: str

        :return: True if this zone owns the FQDN for this type, False otherwise.
        :rtype: bool

        .. important::
           - NS records at sub-zone boundaries are owned by the parent zone
           - All other records under sub-zones are not owned by the parent
           - FQDNs are automatically normalized (lowercased, trailing dot added
             if missing)
        '''
        # names are case-insensitive, ours is always lowercase
        fqdn = idna_lower(fqdn)
        if fqdn[-1] != '.':
            fqdn = f'{fqdn}.'

        # if we exactly match the zone name we own it
        if fqdn == self.name:
            return True

        # if we don't end with the zone's name on a boundary we aren't owned
        if not fqdn.endswith(f'.{self.name}'):
            return False

        hostname = self.hostname_from_fqdn(fqdn)
        if hostname in self.sub_zones:
            # if our hostname matches a sub-zone exactly we have to be a NS
            # record
            return _type == 'NS'

        for sub_zone in self.sub_zones:
            if hostname.endswith(f'.{sub_zone}'):
                # this belongs under a sub-zone
                return False

        # otherwise we own it
        return True

    def _enclosing_sub_zones(self, name):
        labels = name.split('.')
        return [
            suffix
            for suffix in ('.'.join(labels[i:]) for i in range(1, len(labels)))
            if suffix in self.sub_zones
        ]

    def _is_glue(self, enclosing, record):
        if record._type not in ('A', 'AAAA'):
            return False
        fqdn = record.fqdn.lower()
        return any(
            fqdn == str(value).lower()
            for sub_zone in enclosing
            for ns in self._records.get(sub_zone, ())
            if ns._type == 'NS'
            for value in ns.values
        )

    def _flush_glue(self):
        pending = []
        for record, replace, lenient in self._pending_glue:
            enclosing = self._enclosing_sub_zones(record.name)
            if self._is_glue(enclosing, record):
                self._insert(record, replace)
            else:
                pending.append((record, replace, lenient))
        self._pending_glue = pending

    def _resolve_glue(self):
        while self._pending_glue and not self._origin:
            record, replace, lenient = self._pending_glue.pop(0)
            if self._under_sub_zone_ok(record, lenient, final=True):
                self._insert(record, replace)

    def _under_sub_zone_ok(self, record, lenient, final):
        enclosing = self._enclosing_sub_zones(record.name)
        if not enclosing or self._is_glue(enclosing, record):
            return True
        if not final and record._type in ('A', 'AAAA'):
            return None
        msg = f'Record {record.fqdn} is under a managed subzone'
        if lenient or record.lenient:
            self.log.warning(msg)
            return True
        elif self.ignore_subzone_adds:
            self.log.debug(f'{msg}, ignore.')
            return False
        raise SubzoneRecordException(msg, record)

    def add_record(self, record, replace=False, lenient=False):
        '''
        Add a DNS record to this zone.

        Adds the provided record to the zone with validation. If this is a
        shallow copy (has an origin), it will be hydrated before adding.

        :param record: The DNS record to add to the zone.
        :type record: octodns.record.base.Record
        :param replace: If True, replace any existing record with the same name
                        and type. If False, raise an exception if a duplicate
                        exists.
        :type replace: bool
        :param lenient: If True, skip some validation checks (sub-zone checks,
                        CNAME coexistence checks). Useful when loading existing
                        data that may not be standards-compliant.
        :type lenient: bool

        :raises SubzoneRecordException: If the record belongs in a configured
                                        sub-zone (unless it's an NS/DS record
                                        at the boundary, or A/AAAA glue for a
                                        name the sub-zone's NS record lists).
                                        A/AAAA records under a sub-zone are
                                        held until the zone is next read
                                        (e.g. ``records``, ``get``), so the
                                        exception is raised then rather than
                                        from this call.
        :raises DuplicateRecordException: If a record with the same name and type
                                          already exists and ``replace=False``.

        .. important::
           - Automatically hydrates shallow copies on first modification
           - NS/DS records are allowed at sub-zone boundaries
           - CNAME records cannot coexist with other records at the same node
           - Use ``replace=True`` to update existing records
           - Use ``lenient=True`` when loading potentially non-compliant data
        '''
        if self._origin:
            self.hydrate()

        name = record.name
        new_lenient = record.lenient

        if name in self.sub_zones:
            # It's an exact match for a sub-zone
            if record._type not in ('NS', 'DS'):
                # and not a NS or DS record, this should be in the sub
                msg = f'Record {record.fqdn} is a managed sub-zone and not of type NS or DS'
                if lenient or new_lenient:
                    self.log.warning(msg)
                elif self.ignore_subzone_adds:
                    self.log.debug(f'{msg}, ignore.')
                    return
                else:
                    raise SubzoneRecordException(msg, record)
        else:
            ok = self._under_sub_zone_ok(record, lenient, final=False)
            if ok is None:
                self._pending_glue.append((record, replace, lenient))
                return
            elif not ok:
                return

        self._flush_glue()
        self._insert(record, replace)

    def _insert(self, record, replace):
        name = record.name
        if replace:
            # will remove it if it exists
            self._records[name].discard(record)

        node = self._records[name]
        if record in node:
            # We already have a record at this node of this type
            existing = [c for c in node if c == record][0]
            merged = existing
            produced = False
            for merger in self.mergers:
                result = merger.merge(merged, record)
                if result is not None:
                    merged = result
                    produced = True
            merged = merged if produced else None
            if merged is None:
                raise DuplicateRecordException(
                    f'Duplicate record {record.fqdn}, type {record._type}',
                    existing,
                    record,
                )
            # a merger combined the two records; the merged record is equal to
            # `existing` under set semantics (same name & type), so discard the
            # old one before adding the merged result, then fall through to the
            # root-NS handling and node.add below
            node.discard(existing)
            record = merged

        if record._type == 'NS' and record.name == '':
            self._root_ns = record

        node.add(record)

    def remove_record(self, record):
        '''
        Remove a DNS record from this zone.

        Removes the provided record from the zone. If this is a shallow copy
        (has an origin), it will be hydrated before removing.

        :param record: The DNS record to remove from the zone.
        :type record: octodns.record.base.Record

        .. important::
           - Automatically hydrates shallow copies on first modification
           - Clearing the root NS record (empty name) also clears the cached
             ``root_ns`` property
           - Silently succeeds if the record doesn't exist in the zone
        '''
        if self._origin:
            self.hydrate()

        if record._type == 'NS' and record.name == '':
            self._root_ns = None

        self._resolve_glue()
        self._records[record.name].discard(record)

    # TODO: delete this at v2.0.0rc0
    def _remove_record(self, record):
        deprecated(
            '_remove_record has been deprecated, used remove_record instead.  Will be removed in 2.0',
            stacklevel=3,
        )
        return self.remove_record(record)

    def changes(self, desired, target):
        '''
        Compute the changes needed to transform this zone into the desired state.

        Compares this zone (existing state) with the desired zone and returns
        a list of changes (Creates, Updates, Deletes) required to make this
        zone match the desired state. Respects record-level include/exclude
        filtering and provider support.

        :param desired: The desired zone state to compare against.
        :type desired: Zone
        :param target: The target provider that will apply these changes. Used
                       to check record support and apply include/exclude rules.
        :type target: octodns.provider.base.BaseProvider

        :return: List of changes needed to transform this zone to the desired state.
        :rtype: list[octodns.record.change.Change]

        .. important::
           - Skips records marked as ``ignored``
           - Respects record-level ``included`` and ``excluded`` lists
           - Only includes changes for record types the target supports
           - Returns Creates, Updates (via record.changes), and Deletes
        '''
        self.log.debug('changes: zone=%s, target=%s', self, target)

        # Build up a hash of the desired records, thanks to our special
        # __hash__ and __cmp__ on Record we'll be able to look up records that
        # match name and _type with it
        desired_records = {r: r for r in desired.records}

        changes = []

        # Find diffs & removes
        for record in self.records:
            if record.ignored:
                self.log.debug(
                    'changes:  skipping record=%s %s - ignored',
                    record.fqdn,
                    record._type,
                )
                continue
            elif len(record.included) > 0 and target.id not in record.included:
                self.log.debug(
                    'changes:  skipping record=%s %s - %s not included ',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue
            elif target.id in record.excluded:
                self.log.debug(
                    'changes:  skipping record=%s %s - %s excluded ',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue
            try:
                desired_record = desired_records[record]
                if desired_record.ignored:
                    self.log.debug(
                        'changes:  skipping record=%s %s - ignored',
                        record.fqdn,
                        record._type,
                    )
                    continue
                elif (
                    len(desired_record.included) > 0
                    and target.id not in desired_record.included
                ):
                    self.log.debug(
                        'changes:  skipping record=%s %s - %s not included',
                        record.fqdn,
                        record._type,
                        target.id,
                    )
                    continue
                elif target.id in desired_record.excluded:
                    continue
            except KeyError:
                if not target.supports(record):
                    self.log.debug(
                        'changes:  skipping record=%s %s - %s does not support it',
                        record.fqdn,
                        record._type,
                        target.id,
                    )
                    continue
                # record has been removed
                self.log.debug(
                    'changes: zone=%s, removed record=%s', self, record
                )
                changes.append(Delete(record))
            else:
                change = record.changes(desired_record, target)
                if change:
                    self.log.debug(
                        'changes: zone=%s, modified\n    existing=%s,\n     desired=%s',
                        self,
                        record,
                        desired_record,
                    )
                    changes.append(change)
                else:
                    self.log.debug(
                        'changes: zone=%s, n.c. record=%s', self, record
                    )

        # Find additions, things that are in desired, but missing in ourselves.
        # This uses set math and our special __hash__ and __cmp__ functions as
        # well
        for record in desired.records - self.records:
            if record.ignored:
                self.log.debug(
                    'changes:  skipping record=%s %s - ignored',
                    record.fqdn,
                    record._type,
                )
                continue
            elif len(record.included) > 0 and target.id not in record.included:
                self.log.debug(
                    'changes:  skipping record=%s %s - %s not included ',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue
            elif target.id in record.excluded:
                self.log.debug(
                    'changes:  skipping record=%s %s - %s excluded ',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue

            if not target.supports(record):
                self.log.debug(
                    'changes:  skipping record=%s %s - %s does not support it',
                    record.fqdn,
                    record._type,
                    target.id,
                )
                continue
            self.log.debug('changes: zone=%s, create record=%s', self, record)
            changes.append(Create(record))

        return changes

    def apply(self, changes):
        '''
        Apply a list of changes to this zone.

        Applies the provided changes by adding new/updated records and removing
        deleted records. Uses ``replace=True`` and ``lenient=True`` to handle
        updates and non-standard records gracefully.

        :param changes: List of changes to apply to the zone.
        :type changes: list[octodns.record.change.Change]

        .. important::
           - Delete changes remove the existing record
           - Create and Update changes add the new record with ``replace=True``
           - All adds use ``lenient=True`` to skip validation
           - Changes are applied in the order provided
        '''
        for change in changes:
            if isinstance(change, Delete):
                self.remove_record(change.existing)
            else:
                self.add_record(change.new, replace=True, lenient=True)

    def hydrate(self):
        '''
        Convert a shallow copy into a hydrated copy with its own record references.

        Hydration copies all records from the origin zone into this zone,
        making it independent. The records themselves are still the original
        objects and should not be modified directly. Use :meth:`add_record`
        with ``replace=True`` or :meth:`remove_record` to make changes.

        :return: True if hydration occurred, False if already hydrated.
        :rtype: bool

        .. note::
           This method is automatically called by :meth:`add_record` and
           :meth:`remove_record` when needed, so manual calls are rarely necessary.

        .. important::
           - Only hydrates if this is a shallow copy (has an ``_origin``)
           - Clears the ``_origin`` reference after hydration
           - Uses ``lenient=True`` when adding records from origin
           - Records are still shared with the origin (not deep copied)
        '''
        origin = self._origin
        if origin is None:
            return False
        # Need to clear this before the copy to prevent recursion
        self._origin = None
        for record in origin.records:
            # Use lenient as we're copying origin and should take its records
            # regardless
            self.add_record(record, lenient=True)
        return True

    def copy(self):
        '''
        Create a shallow copy of this zone using copy-on-write semantics.

        Creates a new zone that shares records with this zone until the copy
        is modified. When :meth:`add_record` or :meth:`remove_record` is called
        on the copy, it will be automatically hydrated with its own record
        references.

        :return: A shallow copy of this zone.
        :rtype: Zone

        .. important::
           - The copy shares records with the original until hydrated
           - Hydration happens automatically on first modification
           - Records in the hydrated copy are still the same objects (not deep copied)
           - Modifying records directly affects both zones; use ``record.copy()``
             and ``add_record(..., replace=True)`` instead

        Example::

          original = Zone('example.com.', [])
          # ... add records to original ...

          copy = original.copy()  # Shallow copy, shares records
          # No copying has occurred yet

          copy.add_record(new_record)  # Triggers hydration, copies record refs
          # Now copy has its own record references
        '''
        copy = Zone(
            self.name,
            self.sub_zones,
            self.update_pcent_threshold,
            self.delete_pcent_threshold,
            ignore_subzone_adds=self.ignore_subzone_adds,
            context=self.context,
            validators=self.validators_config,
            mergers=self.mergers,
            dnssec=self.dnssec,
        )
        copy._origin = self
        return copy

    def __repr__(self):
        '''
        Return a string representation of this zone.

        :return: String in the format ``Zone<zone_name>`` using the decoded name.
        :rtype: str
        '''
        return f'Zone<{self.decoded_name}>'
