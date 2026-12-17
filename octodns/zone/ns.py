#
#
#

from ..idna import idna_decode
from .base import Zone
from .validator import ValidationReason, ZoneValidator


class GlueForInZoneNsZoneValidator(ZoneValidator):
    '''
    Checks that NS records pointing to targets within the same zone have
    corresponding A or AAAA "glue" records. Without these address records,
    resolvers cannot follow the delegation because they would need to resolve
    the name server's address using the very name servers they are trying to
    locate.

    Example:
      - Zone ``example.com.`` has ``NS ns1.example.com.``
      - This validator ensures an ``A`` or ``AAAA`` record exists for
        ``ns1.example.com.`` within the ``example.com.`` zone.

    Reference: https://datatracker.ietf.org/doc/html/rfc1033 (Operations)

    Because it reports missing records it requires a complete zone and is
    skipped when the zone is only partially populated, e.g. by
    ``octodns-validate`` for zones with non-YAML sources.
    '''

    requires_complete_zone = True

    def validate(self, zone):
        reasons = []
        for record in zone.records:
            if record._type == 'NS':
                for target in record.values:
                    # Is target in zone?
                    if zone.owns('A', target):
                        # Check if address records exist at this target
                        hostname = zone.hostname_from_fqdn(target)
                        # We need at least one A or AAAA
                        addresses = zone.get(hostname, type='A') | zone.get(
                            hostname, type='AAAA'
                        )
                        if not addresses:
                            reasons.append(
                                ValidationReason(
                                    f'NS record "{record.fqdn}" points to in-zone target "{target}" without glue records (A/AAAA)',
                                    [record],
                                    validator_id=self.id,
                                )
                            )
        return reasons


class NsTargetNotCnameZoneValidator(ZoneValidator):
    '''
    Checks that NS records do not point to targets that are CNAMEs within the
    same zone. A CNAME target for NS is invalid because resolvers need the
    actual A/AAAA records to follow the delegation.
    '''

    def validate(self, zone):
        reasons = []
        for record in zone.records:
            if record._type == 'NS':
                for target in record.values:
                    if zone.owns('CNAME', target):
                        hostname = zone.hostname_from_fqdn(target)
                        cnames = zone.get(hostname, type='CNAME')
                        if cnames:
                            reasons.append(
                                ValidationReason(
                                    f'NS record "{record.fqdn}" points to target "{target}" which is a CNAME',
                                    [record],
                                    validator_id=self.id,
                                )
                            )
        return reasons


class NsDelegationOcclusionZoneValidator(ZoneValidator):
    '''
    Checks that no records are hidden below an NS delegation. An NS record at
    a non-apex name is a zone cut; the parent zone is not authoritative for
    anything at or below it, so resolvers are referred to the child's name
    servers and never see those records.

    Flagged are:

      - any record strictly below a delegation point, and
      - any record at a delegation point other than NS or DS.

    A/AAAA records whose name is the target of an NS record in the zone are
    glue and are exempt. Records under nested delegations are reported once,
    against the closest enclosing delegation point.

    References:
      - https://datatracker.ietf.org/doc/html/rfc1034#section-4.2.1
      - https://datatracker.ietf.org/doc/html/rfc2181#section-6
    '''

    def validate(self, zone):
        delegations = set()
        ns_targets = set()
        for record in zone.records:
            if record._type == 'NS':
                if record.name != '':
                    delegations.add(record.name)
                ns_targets.update(v.lower() for v in record.values)

        reasons = []
        if not delegations:
            return reasons

        for record in sorted(zone.records, key=lambda r: (r.name, r._type)):
            name = record.name
            if name == '':
                continue

            # closest (longest) enclosing delegation, if any
            enclosing = None
            for delegation in delegations:
                if name.endswith(f'.{delegation}') and (
                    enclosing is None or len(delegation) > len(enclosing)
                ):
                    enclosing = delegation
            if enclosing is None:
                if name not in delegations or record._type in ('NS', 'DS'):
                    continue
                enclosing = name

            if record._type in ('A', 'AAAA') and (
                record.fqdn.lower() in ns_targets
            ):
                # glue
                continue

            delegation_fqdn = f'{enclosing}.{zone.name}'
            reasons.append(
                ValidationReason(
                    f'Record "{record.decoded_fqdn}" is occluded by NS delegation at "{idna_decode(delegation_fqdn)}"',
                    [record],
                    validator_id=self.id,
                )
            )
        return reasons


class DsAtDelegationZoneValidator(ZoneValidator):
    '''
    Checks that DS records only exist at delegation points. A DS record
    authenticates a child zone's DNSKEY and lives in the parent zone at the
    name of the delegation, alongside the NS records. A DS at the apex of a
    zone belongs in that zone's parent, and a DS at a name with no NS record
    does not refer to any child zone.

    Because it reports a missing NS record it requires a complete zone and is
    skipped when the zone is only partially populated, e.g. by
    ``octodns-validate`` for zones with non-YAML sources.

    References:
      - https://datatracker.ietf.org/doc/html/rfc4034#section-5
      - https://datatracker.ietf.org/doc/html/rfc4035#section-2.4
    '''

    requires_complete_zone = True

    def validate(self, zone):
        reasons = []
        for record in sorted(zone.records, key=lambda r: (r.name, r._type)):
            if record._type != 'DS':
                continue
            if record.name == '':
                reasons.append(
                    ValidationReason(
                        f'DS record "{record.decoded_fqdn}" is at the zone apex; DS records belong in the parent zone',
                        [record],
                        validator_id=self.id,
                    )
                )
            elif not zone.get(record.name, type='NS'):
                reasons.append(
                    ValidationReason(
                        f'DS record "{record.decoded_fqdn}" has no NS record at the same name; DS records are only valid at delegation points',
                        [record],
                        validator_id=self.id,
                    )
                )
        return reasons


class MultiValueNsZoneValidator(ZoneValidator):
    '''
    Checks that all ``NS`` records have at least two values. Having multiple
    name servers is a fundamental best practice for DNS redundancy and
    availability, both at the apex and for sub-delegations.
    '''

    def validate(self, zone):
        reasons = []
        for record in zone.records:
            if record._type == 'NS':
                if len(record.values) < 2:
                    reasons.append(
                        ValidationReason(
                            f'NS record "{record.fqdn}" has only {len(record.values)} value; at least 2 are recommended for redundancy',
                            [record],
                            validator_id=self.id,
                        )
                    )
        return reasons


class SubZoneDelegationZoneValidator(ZoneValidator):
    '''
    Checks that every sub-zone configured under this zone is delegated to by
    an NS record in this zone. Without the NS record, resolvers are never
    referred to the sub-zone's name servers and it is unreachable.

    ``zone.sub_zones`` includes all configured descendants, so a sub-zone that
    is itself below another configured sub-zone (e.g. ``b.a`` when ``a`` is
    also configured) is skipped; its delegation belongs in the intermediate
    sub-zone, not here.

    The reasons carry no records since the NS record that is missing does not
    exist to attach.

    Because it reports a missing NS record it requires a complete zone and is
    skipped when the zone is only partially populated, e.g. by
    ``octodns-validate`` for zones with non-YAML sources.
    '''

    requires_complete_zone = True

    def validate(self, zone):
        sub_zones = set(zone.sub_zones)
        reasons = []
        for sub_zone in sorted(sub_zones):
            if any(sub_zone.endswith(f'.{other}') for other in sub_zones):
                # delegated from the intermediate sub-zone
                continue
            if not zone.get(sub_zone, type='NS'):
                fqdn = idna_decode(f'{sub_zone}.{zone.name}')
                reasons.append(
                    ValidationReason(
                        f'Sub-zone "{fqdn}" is configured but "{zone.decoded_name}" has no NS record delegating to it',
                        [],
                        validator_id=self.id,
                    )
                )
        return reasons


Zone.register_zone_validator(
    GlueForInZoneNsZoneValidator('glue-for-in-zone-ns', sets={'strict'})
)
Zone.register_zone_validator(
    MultiValueNsZoneValidator('multi-value-ns', sets={'best-practice'})
)
Zone.register_zone_validator(
    NsTargetNotCnameZoneValidator('ns-target-not-cname', sets={'strict'})
)
Zone.register_zone_validator(
    NsDelegationOcclusionZoneValidator(
        'ns-delegation-occlusion', sets={'strict'}
    )
)
Zone.register_zone_validator(
    DsAtDelegationZoneValidator('ds-at-delegation', sets={'strict'})
)
Zone.register_zone_validator(
    SubZoneDelegationZoneValidator(
        'sub-zone-delegation', sets={'best-practice'}
    )
)
