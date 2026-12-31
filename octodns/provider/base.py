#
#
#

from enum import Enum

from ..deprecation import deprecated
from ..record.dnskey import DnskeyValue, parse_ds
from ..record.rr import RdataParseError
from ..source.base import BaseSource
from ..zone import Zone
from . import ProviderException, SupportsException
from .plan import Plan


# TODO: switch DnssecOperation and DnssecKeyState to enum.StrEnum once Python
# 3.11 is the minimum supported version, it isn't available in 3.10. __str__
# can go then, StrEnum provides it. __repr__ has to stay, pformat uses it and
# plan output shows the plain value.
class DnssecOperation(str, Enum):
    '''
    A DNSSEC operation planned in ``plan.meta['dnssec']['operations']``.
    Providers read them in ``_apply`` from :attr:`Plan.dnssec_meta
    <octodns.provider.plan.Plan.dnssec_meta>`, see :meth:`_plan_dnssec_meta`.

    Chosen by :meth:`BaseProvider._dnssec_operations`. Members are ``str``
    subclasses that compare, hash, print and serialize as their plain string
    values, so providers may compare them with, or return, plain strings.

    - ``ENABLE``: Enable DNSSEC signing for the zone. Also covers cancelling a
      pending DS withdrawal.
    - ``WITHDRAW_DS``: Ask the provider to withdraw the zone's DS record(s)
      from the parent ahead of stopping signing.
    - ``STOP_SIGNING``: Stop signing the zone.
    '''

    ENABLE = 'enable'
    WITHDRAW_DS = 'withdraw_ds'
    STOP_SIGNING = 'stop_signing'

    def __str__(self):
        return self.value

    def __repr__(self):
        return repr(self.value)


# TODO: switch to enum.StrEnum, see the TODO above DnssecOperation.
class DnssecKeyState(str, Enum):
    '''
    The state of a key in :meth:`BaseProvider._dnssec_keys`'s ``state``.

    Members are ``str`` subclasses that compare, hash, print and serialize as
    their plain string values, so providers may use, or return, plain strings.

    - ``ACTIVE``: In the zone's DNSKEY RRset and used for signing.
    - ``PUBLISHED``: In the DNSKEY RRset but not (yet) used for signing, e.g.
      pre-published for a rollover or a standby key.
    - ``RETIRED``: No longer used for signing and on its way out, whether or
      not it's still in the DNSKEY RRset.
    - ``UNPUBLISHED``: Held by the provider but not in the zone's DNSKEY
      RRset, whether or not it's used for signing.

    A missing state, or None, means the key is in the RRset and the provider
    can't tell more, its DS is treated as one to publish.
    '''

    ACTIVE = 'active'
    PUBLISHED = 'published'
    RETIRED = 'retired'
    UNPUBLISHED = 'unpublished'

    def __str__(self):
        return self.value

    def __repr__(self):
        return repr(self.value)


class BaseProvider(BaseSource):
    '''
    Base class for all octoDNS providers.

    Providers extend :class:`octodns.source.base.BaseSource` to add the ability
    to apply DNS changes to a target system. While sources only need to
    implement ``populate()`` to read DNS data, providers also implement
    ``plan()`` and ``apply()`` to manage the complete sync workflow.

    The provider workflow:

    1. **Populate**: Load current state from the provider via ``populate()``
    2. **Process**: Modify zones through ``_process_desired_zone()`` and
       ``_process_existing_zone()`` to handle provider-specific limitations
    3. **Plan**: Compute changes between desired and existing state via ``plan()``
    4. **Apply**: Submit approved changes to the provider via ``apply()``

    Subclasses must implement:

    - **_apply(plan)**: Actually submit changes to the provider's API/backend

    Subclasses should override as needed:

    - **_process_desired_zone(desired)**: Modify desired state before planning
    - **_process_existing_zone(existing, desired)**: Modify existing state before planning
    - **_include_change(change)**: Filter out false positive changes
    - **_extra_changes(existing, desired, changes)**: Add provider-specific changes
    - **_plan_meta(existing, desired, changes)**: Add metadata to the plan
    - **_dnssec_state(zone)**: Report a zone's observed DNSSEC state;
      required when ``SUPPORTS_DNSSEC`` is True
    - **_dnssec_operations(zone, state, enabled)**: Choose the DNSSEC operations
      to plan
    - **_dnssec_keys(zone)**: Report the zone's DNSSEC signing keys held by
      the provider; required when ``SUPPORTS_DNSSEC`` is True

    Example provider configuration::

      providers:
        route53:
          class: octodns_route53.Route53Provider
          access_key_id: env/AWS_ACCESS_KEY_ID
          secret_access_key: env/AWS_SECRET_ACCESS_KEY

    Environment variables support default values that are used when the
    variable is not set::

      providers:
        example:
          class: whatever.ExampleProvider
          region: env/AWS_REGION/us-east-1

      zones:
        example.com.:
          sources:
            - config
          targets:
            - route53

    See Also:
        - :class:`octodns.source.base.BaseSource`
        - :class:`octodns.provider.plan.Plan`
        - :class:`octodns.provider.yaml.YamlProvider`
        - :doc:`/zone_lifecycle`
    '''

    # Optional _dnssec_state keys and their defaults, signing is required
    DNSSEC_STATE_DEFAULTS = {
        'ds_withdrawal_requested': False,
        'parent_ds_seen': None,
        'in_progress': False,
        'can_stop_signing': True,
        'provider_state': None,
    }

    # Allowed _dnssec_keys role values, see _dnssec_keys, states are
    # DnssecKeyState.
    DNSSEC_KEY_ROLES = ('ksk', 'zsk', 'csk')

    def __init__(
        self,
        id,
        apply_disabled=False,
        update_pcent_threshold=Plan.MAX_SAFE_UPDATE_PCENT,
        delete_pcent_threshold=Plan.MAX_SAFE_DELETE_PCENT,
        strict_supports=True,
        root_ns_warnings=True,
    ):
        '''
        Initialize the provider.

        :param id: Unique identifier for this provider instance.
        :type id: str
        :param apply_disabled: If True, the provider will plan changes but not
                               apply them. Useful for read-only/validation mode.
        :type apply_disabled: bool
        :param update_pcent_threshold: Maximum percentage of existing records
                                       that can be updated in one sync before
                                       requiring ``--force``. Default: 0.3 (30%).
        :type update_pcent_threshold: float
        :param delete_pcent_threshold: Maximum percentage of existing records
                                       that can be deleted in one sync before
                                       requiring ``--force``. Default: 0.3 (30%).
        :type delete_pcent_threshold: float
        :param strict_supports: If True, raise exceptions when unsupported
                                features are encountered. If False, log warnings
                                and attempt to work around limitations.
        :type strict_supports: bool
        :param root_ns_warnings: If True, log warnings about root NS record
                                 handling. If False, silently handle root NS.
        :type root_ns_warnings: bool
        '''
        super().__init__(id)
        self.log.debug(
            '__init__: id=%s, apply_disabled=%s, update_pcent_threshold=%.2f, delete_pcent_threshold=%.2f, strict_supports=%s, root_ns_warnings=%s',
            id,
            apply_disabled,
            update_pcent_threshold,
            delete_pcent_threshold,
            strict_supports,
            root_ns_warnings,
        )
        self.apply_disabled = apply_disabled
        self.update_pcent_threshold = update_pcent_threshold
        self.delete_pcent_threshold = delete_pcent_threshold
        self.strict_supports = strict_supports
        self.root_ns_warnings = root_ns_warnings

    def _process_desired_zone(self, desired):
        '''
        Process the desired zone before planning.

        Called during the planning phase to modify the desired zone records
        before changes are computed. This is where providers handle their
        limitations by removing or modifying records that aren't supported. The
        parent method will deal with "standard" unsupported cases like types,
        dynamic, and root NS handling. The ``desired`` zone is a shallow copy
        (see :meth:`octodns.zone.Zone.copy`).

        :param desired: The desired zone state to be processed. This is a shallow
                        copy that can be modified.
        :type desired: octodns.zone.Zone

        :return: The processed desired zone, typically the same object passed in.
        :rtype: octodns.zone.Zone

        .. important::
           - Must call ``super()`` at an appropriate point, generally as the
             final step of the method, returning the result of the super call.
           - May modify ``desired`` directly.
           - Must not modify records directly; ``record.copy()`` should be called,
             the results of which can be modified, and then ``Zone.add_record()``
             may be used with ``replace=True`` and ``lenient=True``. Without
             ``lenient`` the zone's sub-zone checks may reject the replacement
             or, with ``ignore_subzone_adds``, silently keep the original, even
             though the zone has already accepted that record.
           - May call ``Zone.remove_record()`` to remove records from ``desired``.
           - Must call :meth:`supports_warn_or_except` with information about any
             changes that are made to have them logged or throw errors depending
             on the provider configuration.
           - ``desired`` includes records this target doesn't manage, those that
             are ``ignored``, ``excluded``, or not ``included`` for it, so that
             checks comparing records see the whole zone. Pass ``record`` to
             :meth:`supports_warn_or_except` so that such a record gets the
             fallback without an error or a warning, whatever
             ``strict_supports`` is. That leaves ``desired`` in the form the
             rest of the provider expects.
           - Must not remove a record this target doesn't manage, see
             :meth:`octodns.record.base.Record.managed_by`, when the provider
             may have a live copy of it, :meth:`plan` would delete that copy.
             Leave the record in ``desired`` instead. The same goes for a
             check that has no fallback, skip it for such records.
        '''

        # replacements are added with lenient=True since the zone has already
        # accepted the original, see above
        for record in desired.records:
            if not self.supports(record):
                msg = f'{record._type} records not supported for {record.fqdn}'
                fallback = 'omitting record'
                self.supports_warn_or_except(msg, fallback, record=record)
                desired.remove_record(record)
            elif getattr(record, 'dynamic', False):
                if self.SUPPORTS_DYNAMIC:
                    if not self.SUPPORTS_POOL_VALUE_STATUS:
                        # drop unsupported status flag
                        unsupported_pools = []
                        for _id, pool in record.dynamic.pools.items():
                            for value in pool.data['values']:
                                if value['status'] != 'obey':
                                    unsupported_pools.append(_id)
                        if unsupported_pools:
                            unsupported_pools = ','.join(unsupported_pools)
                            msg = f'"status" flag used in pools {unsupported_pools} in {record.fqdn} is not supported'
                            fallback = (
                                'will ignore it and respect the healthcheck'
                            )
                            self.supports_warn_or_except(
                                msg, fallback, record=record
                            )
                            record = record.copy()
                            for pool in record.dynamic.pools.values():
                                for value in pool.data['values']:
                                    value['status'] = 'obey'
                            desired.add_record(
                                record, replace=True, lenient=True
                            )

                    if not self.SUPPORTS_DYNAMIC_SUBNETS:
                        subnet_rules = []
                        for i, rule in enumerate(record.dynamic.rules):
                            rule = rule.data
                            if not rule.get('subnets'):
                                continue

                            msg = f'rule {i + 1} contains unsupported subnet matching in {record.fqdn}'
                            if rule.get('geos'):
                                fallback = 'using geos only'
                                self.supports_warn_or_except(
                                    msg, fallback, record=record
                                )
                            else:
                                fallback = 'skipping the rule'
                                self.supports_warn_or_except(
                                    msg, fallback, record=record
                                )

                            subnet_rules.append(i)

                        if subnet_rules:
                            record = record.copy()
                            rules = record.dynamic.rules

                            # drop subnet rules in reverse order so indices don't shift during rule deletion
                            for i in sorted(subnet_rules, reverse=True):
                                rule = rules[i].data
                                if rule.get('geos'):
                                    del rule['subnets']
                                else:
                                    del rules[i]

                            # drop any pools rendered unused
                            pools = record.dynamic.pools
                            pools_seen = set()
                            for rule in record.dynamic.rules:
                                pool = rule.data['pool']
                                while pool:
                                    pools_seen.add(pool)
                                    pool = pools[pool].data.get('fallback')
                            pools_unseen = set(pools.keys()) - pools_seen
                            for pool in pools_unseen:
                                if record.managed_by(self.id):
                                    self.log.warning(
                                        '%s: skipping pool %s which is rendered unused due to lack of support for subnet targeting',
                                        record.fqdn,
                                        pool,
                                    )
                                del pools[pool]

                            desired.add_record(
                                record, replace=True, lenient=True
                            )
                else:
                    msg = f'dynamic records not supported for {record.fqdn}'
                    fallback = 'falling back to simple record'
                    self.supports_warn_or_except(msg, fallback, record=record)
                    record = record.copy()
                    record.dynamic = None
                    desired.add_record(record, replace=True, lenient=True)
            elif (
                record._type == 'PTR'
                and len(record.values) > 1
                and not self.SUPPORTS_MULTIVALUE_PTR
            ):
                # replace with a single-value copy
                msg = f'multi-value PTR records not supported for {record.fqdn}'
                fallback = f'falling back to single value, {record.value}'
                self.supports_warn_or_except(msg, fallback, record=record)
                record = record.copy()
                record.values = [record.value]
                desired.add_record(record, replace=True, lenient=True)

        record = desired.root_ns
        if self.SUPPORTS_ROOT_NS:
            if not record and self.root_ns_warnings:
                self.log.warning(
                    'root NS record supported, but no record is configured for %s',
                    desired.decoded_name,
                )
        else:
            if record:
                # we can't manage root NS records, get rid of it
                if record.managed_by(self.id):
                    msg = f'root NS record not supported for {record.fqdn}'
                    fallback = 'ignoring it'
                    if self.strict_supports:
                        raise SupportsException(f'{self.id}: {msg}')
                    if self.root_ns_warnings:
                        self.log.warning('%s; %s', msg, fallback)
                desired.remove_record(record)

        # enabled: False (or unset) on a provider without DNSSEC support is a
        # no-op, there's nothing to turn off. dnssec.targets scoping already
        # happened in plan.
        if desired.dnssec.get('enabled') is True and not self.SUPPORTS_DNSSEC:
            msg = f'DNSSEC not supported for {desired.decoded_name}'
            fallback = 'ignoring dnssec config'
            self.supports_warn_or_except(msg, fallback)
            # desired is this target's own copy (see plan), clearing it here
            # doesn't affect the source zone or other targets
            desired.dnssec = {}

        return desired

    def _process_existing_zone(self, existing, desired, lenient=False):
        '''
        Process the existing zone before planning.

        Called during the planning phase to modify the existing zone records
        before changes are computed. This allows providers to normalize or filter
        the current state from the provider. The ``existing`` zone is a shallow
        copy (see :meth:`octodns.zone.Zone.copy`).

        :param existing: The existing zone state from the provider. This is a
                         shallow copy that can be modified.
        :type existing: octodns.zone.Zone
        :param desired: The desired zone state. This is for reference only and
                        must not be modified.
        :type desired: octodns.zone.Zone
        :param lenient: When True, relaxed validation rules should be applied
                        when modifying zone records (e.g. passed to
                        ``Zone.add_record()``).
        :type lenient: bool

        :return: The processed existing zone, typically the same object passed in.
        :rtype: octodns.zone.Zone

        .. important::
           - ``desired`` must not be modified in any way; it is only for reference.
           - Must call ``super()`` at an appropriate point, generally as the
             final step of the method, returning the result of the super call.
           - May modify ``existing`` directly.
           - Must not modify records directly; ``record.copy()`` should be called,
             the results of which can be modified, and then ``Zone.add_record()``
             may be used with ``replace=True`` and ``lenient=lenient``.
           - May call ``Zone.remove_record()`` to remove records from ``existing``.
           - Must call :meth:`supports_warn_or_except` with information about any
             changes that are made to have them logged or throw errors depending
             on the provider configuration.
        '''

        existing_root_ns = existing.root_ns
        if existing_root_ns and (
            not self.SUPPORTS_ROOT_NS or not desired.root_ns
        ):
            if self.root_ns_warnings:
                self.log.info(
                    'root NS record in existing, but not supported or not configured; ignoring it'
                )
            existing.remove_record(existing_root_ns)

        return existing

    def _include_change(self, change):
        '''
        Filter out false positive changes.

        Called during planning to allow providers to filter out changes that
        are false positives due to peculiarities in their implementation (e.g.,
        providers that enforce minimum TTLs).

        :param change: A change being considered for inclusion in the plan.
        :type change: octodns.record.change.Change

        :return: True if the change should be included in the plan, False to
                 filter it out.
        :rtype: bool
        '''
        return True

    def _extra_changes(self, existing, desired, changes):
        '''
        Add provider-specific extra changes to the plan.

        Called during planning to allow providers to add extra changes that are
        necessary to update ancillary record data or configure the zone (e.g.,
        base NS records that must be managed separately).

        :param existing: The existing zone state.
        :type existing: octodns.zone.Zone
        :param desired: The desired zone state.
        :type desired: octodns.zone.Zone
        :param changes: The list of changes already computed.
        :type changes: list[octodns.record.change.Change]

        :return: A list of additional changes to add to the plan. Return an
                 empty list if no extra changes are needed.
        :rtype: list[octodns.record.change.Change]

        .. important::
           - ``desired`` includes records this provider doesn't manage, those
             that are ``ignored``, ``excluded``, or not ``included`` for it.
             Must not return a change for one of them, check
             ``record.managed_by(self.id)``, see
             :meth:`octodns.record.base.Record.managed_by`.
           - Should only return changes for records that are in ``desired``.
        '''
        return []

    def _plan_meta(self, existing, desired, changes):
        '''
        Indicate provider-specific metadata changes to the zone.

        Called during planning to allow providers to indicate they have "meta"
        changes to the zone which are unrelated to records. Examples may include
        service plan changes, replication settings, and notes.

        :param existing: The existing zone state.
        :type existing: octodns.zone.Zone
        :param desired: The desired zone state.
        :type desired: octodns.zone.Zone
        :param changes: The list of changes computed for this plan.
        :type changes: list[octodns.record.change.Change]

        :return: Arbitrary metadata about zone-level changes. The only
                 requirement is that ``pprint.pformat`` can display it. A dict
                 is recommended. Return None if no meta changes.
        :rtype: dict or None

        The base implementation returns the result of
        :meth:`_plan_dnssec_meta`, so providers with ``SUPPORTS_DNSSEC`` get
        DNSSEC signing state changes reported without overriding this method.

        .. important::
           - Providers that override this method for their own metadata and
             also support DNSSEC must merge the result of
             ``self._plan_dnssec_meta(desired)`` into what they return
             themselves.
        '''
        return self._plan_dnssec_meta(desired)

    def _dnssec_state(self, zone):
        '''
        Report the observed DNSSEC state of a zone at the provider.

        During planning it's only called when the provider has
        ``SUPPORTS_DNSSEC`` set and the zone's ``dnssec.enabled`` is
        configured, so it costs one extra lookup per zone per plan only when
        DNSSEC is configured. It isn't called for providers left out of the
        zone's ``dnssec.targets``. It's also called when the zone's
        DNSSEC details are reported, see
        :meth:`octodns.manager.Manager.dnssec_details`.

        The returned dict holds observed facts only, it must never depend on
        the zone's desired ``dnssec`` config. Supported keys, all but
        ``signing`` are optional and default as noted:

        - **signing**: True if the zone is signed, False if it isn't, None if
          the provider can't tell, e.g. a failed provider operation. A zone
          that doesn't exist yet is False. Required. While it's None core
          plans the configured operation again on every sync, so it suits a
          transient failure state. It isn't a way to say "leave this zone
          alone".
        - **ds_withdrawal_requested**: True if the provider has asked the
          parent to withdraw the zone's DS records but is still signing
          (default: False)
        - **parent_ds_seen**: The provider's own view of whether the parent
          publishes DS records for the zone, True, False, or None if it
          doesn't know (default: None). While it's True the default
          :meth:`_dnssec_operations` holds a disable before it stops signing,
          logging a warning each sync. The hold ends only when the provider
          stops reporting True here, or reports ``signing`` False, which
          takes the DS being removed at the parent. Nothing in octoDNS
          overrides it, so only report True from data the provider trusts,
          a stale True holds the disable for as long as it's reported.
        - **in_progress**: True if a DNSSEC operation is still running at the
          provider (default: False). Map the provider's real pending
          operations onto it. Nothing is planned for the zone while it's set,
          not even a disable, so make sure a real operation can't leave it
          True forever. An unrecognized status, see below, is the one
          deliberate exception.
        - **can_stop_signing**: False only when the zone is signed, or will
          be signed when it's created, and the provider can't turn signing
          off. True, or leave it out, for an existing zone that isn't signed
          (default: True).
        - **provider_state**: The provider's raw status string, for display
          (default: None)

        .. important::
           - A zone the provider can never manage, e.g. an alias or linked
             zone type or a private zone, should report ``signing`` False
             rather than raise. Refuse ``enabled: true`` for it in
             :meth:`_process_desired_zone` with
             :meth:`supports_warn_or_except` and clear ``desired.dnssec``, so
             ``enabled: false`` and ``octodns-dnssec`` keep working.
           - An unrecognized provider status should hold rather than raise:
             log a warning that names the status and report ``signing`` None
             with ``in_progress`` True. Nothing is planned for that zone,
             until the status changes or the provider learns it, and other
             zones carry on.

        :param zone: The zone to check.
        :type zone: octodns.zone.Zone

        :return: The observed state, see above.
        :rtype: dict

        :raises NotImplementedError: This base class method must be overridden
                                     by subclasses that set
                                     ``SUPPORTS_DNSSEC``.
        '''
        raise NotImplementedError(
            'Abstract base class, _dnssec_state method missing'
        )

    def _dnssec_normalize_state(self, zone, state):
        '''
        Validate a :meth:`_dnssec_state` result and fill in defaults for the
        optional keys.

        :param zone: The zone the state is for, used in error messages.
        :type zone: octodns.zone.Zone
        :param state: The state returned by :meth:`_dnssec_state`.
        :type state: dict

        :return: A new dict with every supported key set.
        :rtype: dict

        :raises ProviderException: If the state isn't a dict, ``signing`` is
                                   missing, there are unknown keys, or a
                                   value has the wrong type.
        '''
        if not isinstance(state, dict):
            raise ProviderException(
                f'{self.id}: invalid DNSSEC state for {zone.decoded_name}, must be a dict'
            )
        unknown = sorted(
            set(state) - set(self.DNSSEC_STATE_DEFAULTS) - {'signing'}
        )
        if unknown:
            raise ProviderException(
                f'{self.id}: invalid DNSSEC state for {zone.decoded_name}, unknown keys: {", ".join(unknown)}'
            )
        if 'signing' not in state:
            raise ProviderException(
                f'{self.id}: invalid DNSSEC state for {zone.decoded_name}, missing signing'
            )
        normalized = {'signing': state['signing']}
        for key, default in self.DNSSEC_STATE_DEFAULTS.items():
            normalized[key] = state.get(key, default)
        for key, value in normalized.items():
            if key == 'provider_state':
                # free-form, for display
                continue
            # signing and parent_ds_seen may be unknown, the rest are flags
            tri_state = key in ('signing', 'parent_ds_seen')
            if not (isinstance(value, bool) or (tri_state and value is None)):
                allowed = (
                    'True, False or None' if tri_state else 'True or False'
                )
                raise ProviderException(
                    f'{self.id}: invalid DNSSEC state for {zone.decoded_name}, {key} must be {allowed}'
                )
        return normalized

    def _dnssec_operations(self, zone, state, enabled):
        '''
        Choose the DNSSEC operations to plan for a zone.

        The default plans at most one step per sync:

        - Nothing while a provider-side operation is ``in_progress``.
        - Enabling: :attr:`DnssecOperation.ENABLE <octodns.provider.base.DnssecOperation.ENABLE>` unless the zone is already signed
          without a pending DS withdrawal. This also covers unknown signing
          state and cancelling a withdrawal.
        - Disabling: nothing if the provider can't stop signing (see
          :meth:`supports_warn_or_except`), whatever the zone's current
          signing state, since a provider that always signs will sign a zone
          that doesn't exist yet when it's created. Otherwise, for a zone that
          is, or may be, signed, :attr:`DnssecOperation.WITHDRAW_DS <octodns.provider.base.DnssecOperation.WITHDRAW_DS>` first when the provider
          supports DS withdrawal and hasn't requested it yet, and
          :attr:`DnssecOperation.STOP_SIGNING <octodns.provider.base.DnssecOperation.STOP_SIGNING>` after that. The two are never
          planned together.
        - Nothing, with a warning, in place of
          :attr:`DnssecOperation.STOP_SIGNING <octodns.provider.base.DnssecOperation.STOP_SIGNING>` while ``parent_ds_seen`` is True.
          Signing stops in a later sync, once the provider no longer sees a
          DS for the zone at its parent. :attr:`DnssecOperation.WITHDRAW_DS <octodns.provider.base.DnssecOperation.WITHDRAW_DS>` is
          still planned while it's True. ``--dnssec-force-disable`` doesn't
          override this hold, the provider itself reports the DS.

        Providers may override this to plan their own sequence. A
        provider-side precondition for enabling, e.g. a server capability or
        a key reference missing from its config, belongs in an override that
        calls ``super()._dnssec_operations(...)`` and raises
        :class:`ProviderException` when :attr:`DnssecOperation.ENABLE <octodns.provider.base.DnssecOperation.ENABLE>` is in the
        result, rather than re-deriving this logic elsewhere.

        :param zone: The zone being planned.
        :type zone: octodns.zone.Zone
        :param state: The normalized observed state, see
                      :meth:`_dnssec_state`.
        :type state: dict
        :param enabled: The desired ``dnssec.enabled`` value.
        :type enabled: bool

        :return: The operations to apply, in order. Empty if there is nothing
                 to do.
        :rtype: list[DnssecOperation]
        '''
        if state['in_progress']:
            self.log.warning(
                'DNSSEC operation in progress at the provider for %s, no DNSSEC change planned',
                zone.decoded_name,
            )
            return []
        if enabled:
            if (
                state['signing'] is True
                and not state['ds_withdrawal_requested']
            ):
                return []
            return [DnssecOperation.ENABLE]
        # Checked before the signing state, a provider that always signs will
        # sign a zone that doesn't exist yet as soon as it's created
        if not state['can_stop_signing']:
            # only claim it's signed when the provider says it is
            fallback = (
                'leaving it signed'
                if state['signing'] is True
                else 'leaving signing as is'
            )
            self.supports_warn_or_except(
                f'DNSSEC can not be disabled for {zone.decoded_name}', fallback
            )
            return []
        if state['signing'] is False:
            return []
        if (
            self.SUPPORTS_DNSSEC_DS_WITHDRAWAL
            and not state['ds_withdrawal_requested']
        ):
            return [DnssecOperation.WITHDRAW_DS]
        if state['parent_ds_seen'] is True:
            # stopping signing while the parent still publishes a DS breaks
            # resolution, hold until the provider no longer sees it
            self.log.warning(
                'Not stopping DNSSEC signing for %s, the provider still sees a DS for the zone at its parent; signing will stop in a later sync once the DS is removed there and the provider no longer sees it, nothing in octoDNS overrides this',
                zone.decoded_name,
            )
            return []
        return [DnssecOperation.STOP_SIGNING]

    def _plan_dnssec_meta(self, desired):
        '''
        Compute the plan metadata for DNSSEC signing operations.

        DNSSEC signing state is a zone-level setting, not a record, so changes
        to it are reported through :meth:`_plan_meta` rather than as record
        changes. In :meth:`_apply`, providers read the operations from
        :attr:`Plan.dnssec_meta <octodns.provider.plan.Plan.dnssec_meta>`,
        e.g. ``dnssec_meta = getattr(plan, 'dnssec_meta', None)``, and when it
        isn't None act on ``dnssec_meta['dnssec']['operations']``, in order.
        The ``getattr`` keeps the provider working on octoDNS releases without
        the property, which never plan DNSSEC. ``dnssec_meta`` is None unless
        the desired zone has a boolean ``dnssec.enabled`` and there are
        operations, so the provider acts on exactly what the rest of core
        sees. Apply the record changes, and any provider side effects that go
        with them such as notifying secondaries, before the DNSSEC
        operations, since a failed operation leaves the record changes
        applied. An operation the provider declines at apply time may be
        skipped with a warning, the next sync plans it again.

        :param desired: The desired zone state.
        :type desired: octodns.zone.Zone

        :return: None if the provider doesn't support DNSSEC, the zone doesn't
                 configure ``dnssec.enabled``, or there are no operations to
                 plan. Otherwise ``{'dnssec': {'state': dict, 'enabled': bool,
                 'operations': list[str]}}`` where ``state`` is the normalized
                 result of :meth:`_dnssec_state` and ``operations`` comes from
                 :meth:`_dnssec_operations`.
        :rtype: dict or None
        '''
        if not self.SUPPORTS_DNSSEC:
            return None
        enabled = desired.dnssec.get('enabled')
        if enabled is None:
            return None
        state = self._dnssec_normalize_state(
            desired, self._dnssec_state(desired)
        )
        operations = self._dnssec_operations(desired, state, enabled)
        if not operations:
            return None
        return {
            'dnssec': {
                'state': state,
                'enabled': enabled,
                'operations': operations,
            }
        }

    def _dnssec_keys(self, zone):
        '''
        Report the DNSSEC signing keys the provider holds for a zone.

        Only the provider's own keys that it signs with or publishes are
        reported, not DNSKEYs imported from other signers and not DS records
        that merely exist at the registry. A zone that isn't signing has no
        keys to report. Use :meth:`dnssec_keys` to get the validated result
        with key tags and DS records.

        Each entry in the returned list is a dict with:

        - **dnskey**: The public key, a
          :class:`octodns.record.dnskey.DnskeyValue`, a dict with ``flags``,
          ``protocol``, ``algorithm`` and ``public_key``, or DNSKEY RDATA
          presentation text, e.g. ``257 3 13 <base64>``.
        - **ds**: The DS records that refer to the key, a non-empty list whose
          items are each a :class:`octodns.record.ds.DsValue`, a dict with
          ``key_tag``, ``algorithm``, ``digest_type`` and ``digest``, or DS
          RDATA presentation text, e.g. ``55648 13 2 <hex>``.
        - **role**: One of :attr:`DNSSEC_KEY_ROLES`, ``ksk``, ``zsk`` or
          ``csk``. Optional, inferred when missing, see :meth:`dnssec_keys`.
        - **state**: A :class:`DnssecKeyState` or its plain string value. Optional. None, or
          leaving it out, means the key is in the zone's DNSKEY RRset and the
          provider can't tell more, its DS is treated as one to publish. The
          states are:

          - ``active``: In the zone's DNSKEY RRset and used for signing.
          - ``published``: In the DNSKEY RRset but not (yet) used for
            signing, e.g. pre-published for a rollover or a standby key.
          - ``retired``: No longer used for signing and on its way out,
            whether or not it's still in the DNSKEY RRset.
          - ``unpublished``: Held by the provider but not in the zone's
            DNSKEY RRset, whether or not it's used for signing.

          Set it whenever the provider's API can tell. Leave it out, or
          None, only when every key reported is in the zone's DNSKEY RRset.
          A key that isn't, or that the provider can't say is, must not be
          reported without a state: use ``unpublished``, or don't report
          the key, or its DS will be reported for publishing.
          When the API only says a key is inactive and can't tell a
          pre-published key from a leftover one, use ``retired``.

        At least one of ``dnskey`` and ``ds`` is required. Supply ``dnskey``
        whenever the provider's API has it, :meth:`dnssec_keys` computes the
        key tag and DS from it. Supply ``ds`` when the API has no DNSKEY for
        the key, and optionally alongside a DNSKEY so core can check its own
        computation against the provider's: each DS whose digest type
        :meth:`octodns.record.dnskey.DnskeyValue.matches_ds` can verify must
        refer to the DNSKEY, others are ignored.

        A key reported with only ``ds`` can't be checked for the zone key,
        SEP and revoke flags, so its DS is taken as one to publish. Leave out
        such keys when they shouldn't be referenced by a DS at the parent,
        e.g. a revoked key. ``role`` is the only other signal core has for
        such a key, so one with ``role`` ``zsk`` is rejected, a DS doesn't
        refer to a ZSK.

        Each provider DS's digest must suit its digest type, see
        :func:`octodns.record.dnskey.parse_ds`. DS records with a digest type
        other than SHA-256 or SHA-384, see
        :attr:`octodns.record.dnskey.DnskeyValue.DS_DIGEST_TYPES`, are
        accepted, but ``octodns-dnssec`` says not to publish them, RFC 8624
        section 3.3 says SHA-1 and GOST must not be used for delegation.

        No other keys are allowed. In particular providers don't supply key
        tags, :meth:`dnssec_keys` takes them from the DNSKEY or DS.

        A key whose public key or DS isn't available yet, e.g. one the
        provider is still generating, must be left out of the list.

        The DS to publish at the parent is that of an ``active``, or
        unknown-state, DS-eligible key. A ``published`` key's DS is only
        wanted when deliberately pre-publishing it for a rollover, and a
        ``retired`` or ``unpublished`` key's DS must not be published: a DS
        that refers to no key in the DNSKEY RRset can't validate it.

        :param zone: The zone to report keys for.
        :type zone: octodns.zone.Zone

        :return: One entry per key, empty if the zone has no keys, e.g.
                 because it isn't signing or signing hasn't finished setting
                 up.
        :rtype: list[dict]

        :raises NotImplementedError: This base class method must be overridden
                                     by subclasses that set
                                     ``SUPPORTS_DNSSEC``.
        '''
        raise NotImplementedError(
            'Abstract base class, _dnssec_keys method missing'
        )

    def dnssec_keys(self, zone):
        '''
        Get the DNSSEC signing keys the provider holds for a zone, with their
        key tags and DS records.

        Calls :meth:`_dnssec_keys` and validates and normalizes the result.
        Each entry in the returned list is a dict with exactly:

        - **dnskey**: The public key, a
          :class:`octodns.record.dnskey.DnskeyValue`, None when the provider
          only supplied DS records for the key.
        - **key_tag**: The key's tag, an int, computed from ``dnskey``, or
          when there's none, from the provider's DS records.
        - **algorithm**: The key's DNSSEC algorithm number, an int, from
          ``dnskey`` or the provider's DS records.
        - **role**: ``ksk``, ``zsk`` or ``csk``, the provider's value, or when
          it didn't supply one: ``ksk`` if the key is DS-eligible (see
          :attr:`octodns.record.dnskey.DnskeyValue.ds_eligible`) and ``zsk``
          otherwise, ``ksk`` for a key without a ``dnskey``.
        - **state**: ``active``, ``published``, ``retired``, ``unpublished``,
          or None for a key in the DNSKEY RRset the provider can't tell
          more about, see :meth:`_dnssec_keys`.
        - **ds**: A list of :class:`octodns.record.ds.DsValue`. With a
          ``dnskey``, one SHA-256 DS computed from it for a DS-eligible key,
          i.e. a zone key with the SEP flag set that isn't revoked, empty for
          any other, the provider's DS records are only checked against it.
          Without one, the provider's DS records, ordered by digest type and
          de-duplicated.

        KSKs and CSKs come before ZSKs, then keys are ordered by key tag and
        algorithm.

        :param zone: The zone to get keys for.
        :type zone: octodns.zone.Zone

        :return: The normalized keys, see above.
        :rtype: list[dict]

        :raises ProviderException: If the :meth:`_dnssec_keys` result is
                                   invalid.
        '''
        keys = self._dnssec_keys(zone)
        prefix = f'{self.id}: invalid DNSSEC key for {zone.decoded_name}'
        if not isinstance(keys, list):
            raise ProviderException(f'{prefix}, expected a list')
        normalized = []
        for key in keys:
            if not isinstance(key, dict):
                raise ProviderException(f'{prefix}, expected a dict')
            # This is an allow-list on purpose, some provider APIs return
            # private key material along with the public key and passing it
            # through would risk it ending up in output or logs
            unknown = sorted(
                str(k) for k in set(key) - {'dnskey', 'ds', 'role', 'state'}
            )
            if unknown:
                raise ProviderException(
                    f'{prefix}, unknown keys: {", ".join(unknown)}'
                )
            if 'dnskey' not in key and 'ds' not in key:
                raise ProviderException(f'{prefix}, missing dnskey or ds')
            dnskey = None
            if 'dnskey' in key:
                dnskey = key['dnskey']
                try:
                    if isinstance(dnskey, str):
                        dnskey = DnskeyValue.from_rdata_text(dnskey)
                    dnskey = DnskeyValue(dnskey)
                except (RdataParseError, TypeError, ValueError) as e:
                    raise ProviderException(
                        f'{prefix}, invalid dnskey: {e}'
                    ) from e
            provider_ds = None
            if 'ds' in key:
                provider_ds = key['ds']
                if not isinstance(provider_ds, list) or not provider_ds:
                    raise ProviderException(
                        f'{prefix}, invalid ds: expected a non-empty list'
                    )
                try:
                    provider_ds = [parse_ds(ds) for ds in provider_ds]
                except ValueError as e:
                    raise ProviderException(f'{prefix}, invalid ds: {e}') from e
            role = key.get('role')
            if role is not None and role not in self.DNSSEC_KEY_ROLES:
                raise ProviderException(f'{prefix}, invalid role "{role}"')
            state = key.get('state')
            if state is not None:
                try:
                    state = DnssecKeyState(state)
                except ValueError:
                    raise ProviderException(
                        f'{prefix}, invalid state "{state}"'
                    ) from None
            if dnskey is None:
                if role == 'zsk':
                    raise ProviderException(
                        f"{prefix}, a key reported only by its ds can't have role zsk, a DS doesn't refer to a ZSK"
                    )
                # DS only, all we know about the key comes from its DS
                # records, which must agree on what they refer to
                if len({(ds.key_tag, ds.algorithm) for ds in provider_ds}) != 1:
                    raise ProviderException(
                        f'{prefix}, ds records disagree on key tag or algorithm'
                    )
                dss = []
                for ds in sorted(
                    provider_ds, key=lambda d: (d.digest_type, d.digest)
                ):
                    if ds not in dss:
                        dss.append(ds)
                key_tag = dss[0].key_tag
                algorithm = dss[0].algorithm
                if role is None:
                    role = 'ksk'
            else:
                # check the provider's DS records, if any, against the key,
                # the ones whose digest type can't be verified are skipped
                for ds in provider_ds or []:
                    if (
                        ds.digest_type in DnskeyValue.MATCH_DS_DIGEST_TYPES
                        and dnskey.matches_ds(zone.name, ds) is False
                    ):
                        raise ProviderException(
                            f"{prefix}, provider ds {ds.to_rdata_text()} doesn't match its dnskey"
                        )
                key_tag = dnskey.key_tag
                algorithm = dnskey.algorithm
                if role is None:
                    role = 'ksk' if dnskey.ds_eligible else 'zsk'
                dss = [dnskey.ds(zone.name)] if dnskey.ds_eligible else []
            normalized.append(
                {
                    'dnskey': dnskey,
                    'key_tag': key_tag,
                    'algorithm': algorithm,
                    'role': role,
                    'state': state,
                    'ds': dss,
                }
            )
        normalized.sort(
            key=lambda k: (
                k['role'] == 'zsk',
                k['key_tag'],
                k['algorithm'],
                # then something stable, keys with a DNSKEY first
                k['dnskey'] is None,
                '' if k['dnskey'] is None else k['dnskey'].public_key,
                [ds.to_rdata_text() for ds in k['ds']],
            )
        )
        return normalized

    @staticmethod
    def dnssec_ds_blocker(state):
        '''
        Why a zone's DS records can't be published at its parent, judged from
        the zone's DNSSEC state at the provider alone: the zone has to be
        signing, with no DNSSEC operation in progress and no DS withdrawal
        requested.

        :param state: The zone's normalized state, see
                      :meth:`_dnssec_normalize_state`.
        :type state: dict

        :return: The reason, None when the state doesn't stand in the way.
        :rtype: str or None
        '''
        if state['signing'] is False:
            return 'the target isn\'t signing'
        if state['signing'] is None:
            return 'the target\'s signing state is unknown'
        if state['in_progress']:
            return 'a DNSSEC operation is in progress'
        if state['ds_withdrawal_requested']:
            return 'DS withdrawal requested'
        return None

    def supports_warn_or_except(self, msg, fallback, record=None):
        '''
        Handle unsupported features based on strict_supports setting.

        If ``strict_supports`` is True, raises a :class:`SupportsException`.
        Otherwise, logs a warning with the message and fallback behavior.

        When ``record`` is given and this provider doesn't manage it, see
        :meth:`octodns.record.base.Record.managed_by`, neither happens. The
        message is logged at debug level and the caller applies the fallback.

        :param msg: Description of the unsupported feature or limitation.
        :type msg: str
        :param fallback: Description of the fallback behavior being used.
        :type fallback: str
        :param record: The record the unsupported feature belongs to, if any.
        :type record: octodns.record.base.Record

        :raises SupportsException: If ``strict_supports`` is True, unless
                                   ``record`` isn't managed by this provider.
        '''
        if record is not None and not record.managed_by(self.id):
            self.log.debug('%s; %s, not managed by this target', msg, fallback)
            return
        if self.strict_supports:
            raise SupportsException(f'{self.id}: {msg}')
        self.log.warning('%s; %s', msg, fallback)

    def plan(self, desired, processors=[], lenient=False):
        '''
        Compute a plan of changes needed to sync the desired state to this provider.

        This is the main planning method that orchestrates the entire planning
        workflow. It populates the current state, processes both desired and
        existing zones, runs processors, computes changes, and returns a
        :class:`Plan` object.

        The planning workflow:

        1. Populate existing state from the provider via :meth:`populate`
        2. Process desired zone via :meth:`_process_desired_zone`, after
           clearing its ``dnssec`` config when the zone's ``dnssec.targets``
           doesn't list this provider
        3. Process existing zone via :meth:`_process_existing_zone`
        4. Run target zone processors
        5. Run source and target zone processors
        6. Compute changes between existing and desired
        7. Filter changes via :meth:`_include_change`
        8. Add extra changes via :meth:`_extra_changes`
        9. Add metadata, including DNSSEC signing state changes, via
           :meth:`_plan_meta`
        10. Create and return a Plan (or None if no changes)

        :param desired: The desired zone state to sync to this provider.
        :type desired: octodns.zone.Zone
        :param processors: List of processors to run during planning.
        :type processors: list[octodns.processor.base.BaseProcessor]
        :param lenient: When True, relaxed validation rules should be applied
                        by processors when modifying zone records.
        :type lenient: bool

        :return: A Plan containing the computed changes, or None if no changes
                 are needed.
        :rtype: octodns.provider.plan.Plan or None

        See Also:
            - :doc:`/zone_lifecycle` for details on the complete sync workflow
        '''
        self.log.info('plan: desired=%s', desired.decoded_name)

        existing = Zone(
            desired.name,
            desired.sub_zones,
            update_pcent_threshold=desired.update_pcent_threshold,
            delete_pcent_threshold=desired.delete_pcent_threshold,
            validators=desired.validators_config,
        )
        exists = self.populate(existing, target=True, lenient=True)
        if exists is None:
            # If your code gets this warning see Source.populate for more
            # information
            self.log.warning(
                'Provider %s used in target mode did not return exists', self.id
            )

        # Make a (shallow) copy of the desired state so that everything from
        # now on (in this target) can modify it as they see fit without
        # worrying about impacting other targets.
        desired = desired.copy()

        # The zone's dnssec setting may be scoped to other targets, this one
        # is then left alone, records only, whatever it supports or is doing.
        # Done before _process_desired_zone so that subclasses only ever see
        # this target's setting.
        dnssec_targets = desired.dnssec.get('targets')
        if dnssec_targets is not None and self.id not in dnssec_targets:
            desired.dnssec = {}

        desired = self._process_desired_zone(desired)

        existing = self._process_existing_zone(
            existing, desired, lenient=lenient
        )

        ignored_target_records = []
        for processor in processors:
            preserve = getattr(
                processor, '_preserves_ignored_target_records', False
            )
            previous = existing.records if preserve else set()
            try:
                existing = processor.process_target_zone(
                    existing, target=self, lenient=lenient
                )
            except TypeError as e:
                if "unexpected keyword argument 'lenient'" not in str(e):
                    raise
                deprecated(
                    f'`process_target_zone` method does not support the `lenient` param, fallback is DEPRECATED. Will be removed in 2.0. Class {processor.__class__.__name__}',
                    stacklevel=99,
                )
                existing = processor.process_target_zone(existing, target=self)
            if preserve:
                ignored_target_records.extend(previous - existing.records)

        for processor in processors:
            try:
                desired, existing = processor.process_source_and_target_zones(
                    desired, existing, self, lenient=lenient
                )
            except TypeError as e:
                if "unexpected keyword argument 'lenient'" not in str(e):
                    raise
                deprecated(
                    f'`process_source_and_target_zones` method does not support the `lenient` param, fallback is DEPRECATED. Will be removed in 2.0. Class {processor.__class__.__name__}',
                    stacklevel=99,
                )
                desired, existing = processor.process_source_and_target_zones(
                    desired, existing, self
                )

        if ignored_target_records:
            # Keep this on the zone because some processors rebuild the Plan.
            existing._ignored_target_records = ignored_target_records

        # compute the changes at the zone/record level
        changes = existing.changes(desired, self)

        # allow the provider to filter out false positives
        before = len(changes)
        changes = [c for c in changes if self._include_change(c)]
        after = len(changes)
        if before != after:
            self.log.info('plan:   filtered out %s changes', before - after)

        # allow the provider to add extra changes it needs
        extra = self._extra_changes(
            existing=existing, desired=desired, changes=changes
        )
        if extra:
            self.log.info(
                'plan:   extra changes\n  %s',
                '\n  '.join([str(c) for c in extra]),
            )
            changes += extra

        meta = self._plan_meta(
            existing=existing, desired=desired, changes=changes
        )

        if changes or meta:
            plan = Plan(
                existing,
                desired,
                changes,
                exists,
                update_pcent_threshold=self.update_pcent_threshold,
                delete_pcent_threshold=self.delete_pcent_threshold,
                meta=meta,
            )
            self.log.info('plan:   %s', plan)
            return plan
        self.log.info('plan:   No changes')
        return None

    def apply(self, plan):
        '''
        Apply the planned changes to the provider.

        This is the main apply method that submits the approved plan to the
        provider's backend. If ``apply_disabled`` is True, this method does
        nothing and returns 0.

        When the plan's DNSSEC operations, see
        :attr:`Plan.dnssec_meta <octodns.provider.plan.Plan.dnssec_meta>`,
        include :attr:`DnssecOperation.ENABLE <octodns.provider.base.DnssecOperation.ENABLE>` and :meth:`_apply` returns
        without raising, it logs one INFO line pointing at
        ``octodns-dnssec --output-format records`` for the DS records to
        publish at the parent. Providers don't log DS records themselves.

        :param plan: The plan containing changes to apply.
        :type plan: octodns.provider.plan.Plan

        :return: The number of changes that were applied.
        :rtype: int

        See Also:
            - :meth:`_apply` for the provider-specific implementation
            - :doc:`/zone_lifecycle` for details on the complete sync workflow
        '''
        if self.apply_disabled:
            self.log.info('apply: disabled')
            return 0

        zone_name = plan.desired.decoded_name
        num_changes = len(plan.changes)
        self.log.info('apply: making %d changes to %s', num_changes, zone_name)
        self._apply(plan)
        dnssec_meta = plan.dnssec_meta
        if (
            self.SUPPORTS_DNSSEC
            and dnssec_meta
            and DnssecOperation.ENABLE in dnssec_meta['dnssec']['operations']
        ):
            self.log.info(
                "apply: applied a DNSSEC enable for %s, once it's signing run "
                'octodns-dnssec --output-format records for the DS records to '
                "publish at the parent, only once %s's nameservers are the "
                "only ones in the zone's delegation",
                zone_name,
                self.id,
            )
        return len(plan.changes)

    def _apply(self, plan):
        '''
        Actually submit the changes to the provider's backend.

        This is an abstract method that must be implemented by all provider
        subclasses. It should take the changes in the plan and apply them to
        the provider's API or backend system.

        :param plan: The plan containing changes to apply.
        :type plan: octodns.provider.plan.Plan

        :raises NotImplementedError: This base class method must be overridden
                                     by subclasses.

        .. important::
           - Must implement the actual logic to submit changes to the provider.
           - Should handle errors appropriately (log, raise exceptions, etc.).
           - May apply changes in any order that makes sense for the provider
             with as much safety as possible given the API methods available.
             Often the order of changes should apply deletes before adds to
             avoid comflicts during type changes, specidically **CNAME** <->
             other types. If the provider's API supports batching or atomic
             changes they should be used.
           - Should be idempotent where possible.
           - Should work from ``plan.changes``. ``plan.desired`` includes
             records this provider doesn't manage, those that are ``ignored``,
             ``excluded``, or not ``included`` for it. A provider that writes
             from ``plan.desired`` must leave such records as they are in the
             backend, check ``record.managed_by(self.id)``, see
             :meth:`octodns.record.base.Record.managed_by`. One that replaces
             the whole zone can't just skip them, that would delete their
             live copies, it has to write those back.
           - ``plan.existing`` has been through :meth:`_process_existing_zone`.
             It lacks a live root NS record when the provider doesn't support
             root NS records or none is desired, so a provider that writes
             ``plan.existing`` with the changes applied drops that record.
        '''
        raise NotImplementedError('Abstract base class, _apply method missing')
