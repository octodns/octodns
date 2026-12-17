#
#
#

from unittest import TestCase

from octodns.record import Record
from octodns.zone import Zone
from octodns.zone.ns import (
    DsAtDelegationZoneValidator,
    GlueForInZoneNsZoneValidator,
    MultiValueNsZoneValidator,
    NsDelegationOcclusionZoneValidator,
    NsTargetNotCnameZoneValidator,
    SubZoneDelegationZoneValidator,
)


def _make_zone(name='unit.tests.'):
    return Zone(name, [])


def _add_record(zone, name, data, lenient=True):
    if 'ttl' not in data:
        data['ttl'] = 300
    return Record.new(zone, name, data, lenient=lenient)


class TestGlueForInZoneNsZoneValidator(TestCase):
    def test_glue_for_in_zone_ns(self):
        v = GlueForInZoneNsZoneValidator('test')
        zone = _make_zone('unit.tests.')

        # Out-of-zone target
        ns = _add_record(
            zone, '', {'ttl': 300, 'type': 'NS', 'values': ['ns1.other.tests.']}
        )
        zone.add_record(ns)
        self.assertEqual([], v.validate(zone))

        # In-zone target with A record
        ns = _add_record(
            zone,
            'sub',
            {'ttl': 300, 'type': 'NS', 'values': ['ns1.unit.tests.']},
        )
        zone.add_record(ns)
        a = _add_record(
            zone, 'ns1', {'ttl': 300, 'type': 'A', 'values': ['1.2.3.4']}
        )
        zone.add_record(a)
        self.assertEqual([], v.validate(zone))

        # In-zone target with AAAA record
        ns = _add_record(
            zone,
            'sub2',
            {'ttl': 300, 'type': 'NS', 'values': ['ns2.unit.tests.']},
        )
        zone.add_record(ns)
        aaaa = _add_record(
            zone, 'ns2', {'ttl': 300, 'type': 'AAAA', 'values': ['::1']}
        )
        zone.add_record(aaaa)
        self.assertEqual([], v.validate(zone))

        # In-zone target with missing A/AAAA
        ns_bad = _add_record(
            zone,
            'bad',
            {'ttl': 300, 'type': 'NS', 'values': ['ns3.unit.tests.']},
        )
        zone.add_record(ns_bad)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('without glue records', str(reasons[0]))
        self.assertEqual({ns_bad}, reasons[0].records)


class TestMultiValueNsZoneValidator(TestCase):
    def test_multi_value_ns(self):
        v = MultiValueNsZoneValidator('test')
        zone = _make_zone('unit.tests.')

        # No NS at apex (not this validator's job to care if it's missing entirely)
        self.assertEqual([], v.validate(zone))

        # 2 NS values at apex
        ns = _add_record(
            zone,
            '',
            {'ttl': 300, 'type': 'NS', 'values': ['ns1.com.', 'ns2.com.']},
        )
        zone.add_record(ns)
        # Add a non-NS record to cover the branch in validate
        a = _add_record(
            zone, 'www', {'ttl': 300, 'type': 'A', 'values': ['1.2.3.4']}
        )
        zone.add_record(a)
        self.assertEqual([], v.validate(zone))

        # 1 NS value at apex
        ns2 = _add_record(
            zone, '', {'ttl': 300, 'type': 'NS', 'values': ['ns1.com.']}
        )
        zone.add_record(ns2, replace=True)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('at least 2 are recommended', str(reasons[0]))
        self.assertEqual({ns2}, reasons[0].records)

        # 1 NS value for sub-delegation
        ns_sub = _add_record(
            zone, 'sub', {'ttl': 300, 'type': 'NS', 'values': ['ns3.com.']}
        )
        zone.add_record(ns_sub)
        reasons = sorted(
            v.validate(zone), key=lambda r: list(r.records)[0].fqdn
        )
        self.assertEqual(2, len(reasons))
        self.assertIn('sub.unit.tests.', str(reasons[0]))
        self.assertIn('unit.tests.', str(reasons[1]))
        self.assertEqual({ns_sub}, reasons[0].records)


class TestNsTargetNotCnameZoneValidator(TestCase):
    def test_empty_zone(self):
        v = NsTargetNotCnameZoneValidator('test')
        zone = _make_zone()
        self.assertEqual([], v.validate(zone))

    def test_out_of_zone_target(self):
        v = NsTargetNotCnameZoneValidator('test')
        zone = _make_zone()
        ns = _add_record(
            zone, '', {'type': 'NS', 'values': ['ns1.other.tests.']}
        )
        zone.add_record(ns)
        self.assertEqual([], v.validate(zone))

    def test_in_zone_target_no_cname(self):
        v = NsTargetNotCnameZoneValidator('test')
        zone = _make_zone()
        ns = _add_record(
            zone, 'sub', {'type': 'NS', 'values': ['ns1.unit.tests.']}
        )
        zone.add_record(ns)
        a = _add_record(zone, 'ns1', {'type': 'A', 'values': ['1.2.3.4']})
        zone.add_record(a)
        self.assertEqual([], v.validate(zone))

    def test_in_zone_target_is_cname(self):
        v = NsTargetNotCnameZoneValidator('test')
        zone = _make_zone()
        ns = _add_record(
            zone, 'sub', {'type': 'NS', 'values': ['ns1.unit.tests.']}
        )
        zone.add_record(ns)
        cname = _add_record(
            zone, 'ns1', {'type': 'CNAME', 'value': 'real.unit.tests.'}
        )
        zone.add_record(cname)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('NS record "sub.unit.tests."', str(reasons[0]))
        self.assertIn('ns1.unit.tests.', str(reasons[0]))
        self.assertIn('is a CNAME', str(reasons[0]))
        self.assertEqual({ns}, reasons[0].records)

    def test_multiple_targets_mixed(self):
        v = NsTargetNotCnameZoneValidator('test')
        zone = _make_zone()
        ns = _add_record(
            zone,
            'sub',
            {'type': 'NS', 'values': ['ns1.unit.tests.', 'ns2.unit.tests.']},
        )
        zone.add_record(ns)
        cname = _add_record(
            zone, 'ns1', {'type': 'CNAME', 'value': 'real.unit.tests.'}
        )
        zone.add_record(cname)
        a = _add_record(zone, 'ns2', {'type': 'A', 'values': ['1.2.3.4']})
        zone.add_record(a)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('ns1.unit.tests.', str(reasons[0]))

    def test_builtin_registration(self):
        ids = [v.id for v in Zone.validators.available_validators()]
        self.assertIn('ns-target-not-cname', ids)

    def test_builtins_in_strict_set(self):
        Zone.enable_zone_validators({'strict'})
        active_ids = [v.id for v in Zone.validators.registered()]
        self.assertIn('ns-target-not-cname', active_ids)


def _add(zone, name, _type, value):
    key = 'values' if _type in ('A', 'AAAA', 'NS', 'TXT') else 'value'
    if key == 'values':
        value = [value]
    record = _add_record(zone, name, {'type': _type, key: value})
    zone.add_record(record)
    return record


DS_VALUE = {'key_tag': 1, 'algorithm': 8, 'digest_type': 2, 'digest': 'aa' * 32}


class TestNsDelegationOcclusionZoneValidator(TestCase):
    def test_clean(self):
        v = NsDelegationOcclusionZoneValidator('test')
        zone = _make_zone()
        # no delegations at all
        _add(zone, 'www', 'A', '1.2.3.4')
        self.assertEqual([], v.validate(zone))

        # apex records and a delegation with only NS/DS, plus a name that
        # merely shares a suffix string
        _add(zone, '', 'NS', 'ns1.other.tests.')
        _add(zone, 'sub', 'NS', 'ns1.other.tests.')
        _add(zone, 'sub', 'DS', DS_VALUE)
        _add(zone, 'foosub', 'A', '1.2.3.4')
        _add(zone, 'x.foosub', 'A', '1.2.3.4')
        self.assertEqual([], v.validate(zone))

    def test_below_and_at_delegation(self):
        v = NsDelegationOcclusionZoneValidator('test')
        zone = _make_zone()
        _add(zone, 'sub', 'NS', 'ns1.other.tests.')
        below = _add(zone, 'www.sub', 'A', '1.2.3.4')
        at = _add(zone, 'sub', 'TXT', 'hello')
        reasons = v.validate(zone)
        self.assertEqual(2, len(reasons))
        by_record = {next(iter(r.records)): r for r in reasons}
        self.assertEqual(
            'Record "www.sub.unit.tests." is occluded by NS delegation at '
            '"sub.unit.tests."',
            str(by_record[below].reason),
        )
        self.assertEqual(
            'Record "sub.unit.tests." is occluded by NS delegation at '
            '"sub.unit.tests."',
            str(by_record[at].reason),
        )
        self.assertEqual('test', reasons[0].validator_id)

    def test_glue_exemption(self):
        v = NsDelegationOcclusionZoneValidator('test')
        zone = _make_zone()
        # glue for the delegation's own NS
        _add(zone, 'sub', 'NS', 'ns1.sub.unit.tests.')
        _add(zone, 'ns1.sub', 'A', '1.2.3.4')
        _add(zone, 'ns1.sub', 'AAAA', '::1')
        # glue for an apex NS that lives under a delegation
        _add(zone, '', 'NS', 'ns2.sub.unit.tests.')
        _add(zone, 'ns2.sub', 'A', '1.2.3.5')
        self.assertEqual([], v.validate(zone))

        # a non-glue A, and a non-address record at a glue name, are flagged
        a = _add(zone, 'www.sub', 'A', '1.2.3.6')
        txt = _add(zone, 'ns1.sub', 'TXT', 'hi')
        reasons = v.validate(zone)
        self.assertEqual({a, txt}, {next(iter(r.records)) for r in reasons})

    def test_nested(self):
        v = NsDelegationOcclusionZoneValidator('test')
        zone = _make_zone()
        _add(zone, 'a', 'NS', 'ns1.other.tests.')
        _add(zone, 'b.a', 'NS', 'ns1.other.tests.')
        _add(zone, 'c.a', 'NS', 'ns1.other.tests.')
        deep = _add(zone, 'www.b.a', 'A', '1.2.3.4')
        reasons = v.validate(zone)
        # the nested NS records are themselves below "a" and are reported,
        # as is the deep record, each exactly once
        self.assertEqual(3, len(reasons))
        deep_reason = next(r for r in reasons if r.records == {deep})
        self.assertIn('NS delegation at "b.a.unit.tests."', str(deep_reason))

    def test_registration(self):
        ids = [v.id for v in Zone.validators.available_validators()]
        self.assertIn('ns-delegation-occlusion', ids)
        Zone.enable_zone_validators({'strict'})
        active_ids = [v.id for v in Zone.validators.registered()]
        self.assertIn('ns-delegation-occlusion', active_ids)


class TestDsAtDelegationZoneValidator(TestCase):
    def test_clean(self):
        v = DsAtDelegationZoneValidator('test')
        zone = _make_zone()
        _add(zone, 'sub', 'NS', 'ns1.other.tests.')
        _add(zone, 'sub', 'DS', DS_VALUE)
        _add(zone, 'www', 'A', '1.2.3.4')
        self.assertEqual([], v.validate(zone))

    def test_apex(self):
        v = DsAtDelegationZoneValidator('test')
        zone = _make_zone()
        ds = _add(zone, '', 'DS', DS_VALUE)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn(
            'DS record "unit.tests." is at the zone apex', str(reasons[0])
        )
        self.assertEqual({ds}, reasons[0].records)

    def test_no_ns(self):
        v = DsAtDelegationZoneValidator('test')
        zone = _make_zone()
        ds = _add(zone, 'sub', 'DS', DS_VALUE)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn(
            'DS record "sub.unit.tests." has no NS record at the same name',
            str(reasons[0]),
        )
        self.assertEqual({ds}, reasons[0].records)

    def test_registration(self):
        ids = [v.id for v in Zone.validators.available_validators()]
        self.assertIn('ds-at-delegation', ids)
        Zone.enable_zone_validators({'strict'})
        active_ids = [v.id for v in Zone.validators.registered()]
        self.assertIn('ds-at-delegation', active_ids)


class TestSubZoneDelegationZoneValidator(TestCase):
    def test_no_sub_zones(self):
        v = SubZoneDelegationZoneValidator('test')
        self.assertEqual([], v.validate(Zone('unit.tests.', [])))

    def test_delegated(self):
        v = SubZoneDelegationZoneValidator('test')
        zone = Zone('unit.tests.', ['a', 'b'])
        _add(zone, 'a', 'NS', 'ns1.other.tests.')
        _add(zone, 'b', 'NS', 'ns1.other.tests.')
        self.assertEqual([], v.validate(zone))

    def test_missing(self):
        v = SubZoneDelegationZoneValidator('test')
        zone = Zone('unit.tests.', ['z', 'a', 'm'])
        _add(zone, 'm', 'NS', 'ns1.other.tests.')
        reasons = v.validate(zone)
        # sorted, and only the undelegated ones
        self.assertEqual(
            [
                'Sub-zone "a.unit.tests." is configured but "unit.tests." has '
                'no NS record delegating to it',
                'Sub-zone "z.unit.tests." is configured but "unit.tests." has '
                'no NS record delegating to it',
            ],
            [r.reason for r in reasons],
        )
        self.assertEqual(set(), reasons[0].records)
        self.assertEqual('test', reasons[0].validator_id)

    def test_grandchildren(self):
        v = SubZoneDelegationZoneValidator('test')
        # b.a is below the configured sub-zone a so its delegation lives in
        # a, not here
        zone = Zone('unit.tests.', ['a', 'b.a'])
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('"a.unit.tests."', reasons[0])

        _add(zone, 'a', 'NS', 'ns1.other.tests.')
        self.assertEqual([], v.validate(zone))

        # a deeper sub-zone with no intermediate sub-zone is still required
        zone = Zone('unit.tests.', ['b.a'])
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('"b.a.unit.tests."', reasons[0])

    def test_registration(self):
        ids = [v.id for v in Zone.validators.available_validators()]
        self.assertIn('sub-zone-delegation', ids)
        Zone.enable_zone_validators({'best-practice'})
        active_ids = [v.id for v in Zone.validators.registered()]
        self.assertIn('sub-zone-delegation', active_ids)


class TestRequiresCompleteZoneGlueForInZoneNsZoneValidator(TestCase):
    def test_requires_complete_zone(self):
        self.assertTrue(GlueForInZoneNsZoneValidator.requires_complete_zone)
