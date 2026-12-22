#
#
#

from unittest import TestCase

from octodns.record import Record
from octodns.zone import Zone
from octodns.zone.cname import (
    CnameCoexistenceValidator,
    CnameTargetNotCnameZoneValidator,
    CnameTargetResolvableInZoneZoneValidator,
    NoCnameLoopZoneValidator,
    RootCnameZoneValidator,
)


def _make_zone(name='unit.tests.'):
    return Zone(name, [])


def _add_record(zone, name, data, lenient=True):
    if 'ttl' not in data:
        data['ttl'] = 300
    return Record.new(zone, name, data, lenient=lenient)


class TestNoCnameLoopZoneValidator(TestCase):
    def test_passes(self):
        zone = _make_zone()
        cname = _add_record(
            zone, 'www', {'type': 'CNAME', 'value': 'lb.unit.tests.'}
        )
        zone.add_record(cname)
        v = NoCnameLoopZoneValidator('test')
        self.assertEqual([], v.validate(zone))

    def test_fails_direct(self):
        zone = _make_zone()
        cname = _add_record(
            zone, 'loop', {'type': 'CNAME', 'value': 'loop.unit.tests.'}
        )
        zone.add_record(cname)
        v = NoCnameLoopZoneValidator('test')
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('Loop detected', str(reasons[0]))
        self.assertIn('loop.unit.tests. -> loop.unit.tests.', str(reasons[0]))
        self.assertIn(cname, reasons[0].records)

    def test_fails_indirect(self):
        zone = _make_zone()
        c1 = _add_record(zone, 'a', {'type': 'CNAME', 'value': 'b.unit.tests.'})
        c2 = _add_record(zone, 'b', {'type': 'CNAME', 'value': 'c.unit.tests.'})
        c3 = _add_record(zone, 'c', {'type': 'CNAME', 'value': 'a.unit.tests.'})
        zone.add_record(c1)
        zone.add_record(c2)
        zone.add_record(c3)
        v = NoCnameLoopZoneValidator('test')
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        msg = str(reasons[0])
        self.assertIn('Loop detected', msg)
        self.assertIn('a.unit.tests.', msg)
        self.assertIn('b.unit.tests.', msg)
        self.assertIn('c.unit.tests.', msg)
        self.assertEqual({c1, c2, c3}, reasons[0].records)

    def test_with_alias(self):
        # apex ALIAS -> b, b CNAME -> apex
        zone = _make_zone()
        a1 = _add_record(zone, '', {'type': 'ALIAS', 'value': 'b.unit.tests.'})
        c2 = _add_record(zone, 'b', {'type': 'CNAME', 'value': 'unit.tests.'})
        zone.add_record(a1)
        zone.add_record(c2)
        v = NoCnameLoopZoneValidator('test')
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        msg = str(reasons[0])
        self.assertIn('Loop detected', msg)
        self.assertIn('unit.tests.', msg)
        self.assertIn('b.unit.tests.', msg)

    def test_merging_chains(self):
        # x -> z, y -> z, z -> end (no loop; exercises overall_visited break)
        zone = _make_zone()
        c1 = _add_record(zone, 'x', {'type': 'CNAME', 'value': 'z.unit.tests.'})
        c2 = _add_record(zone, 'y', {'type': 'CNAME', 'value': 'z.unit.tests.'})
        c3 = _add_record(
            zone, 'z', {'type': 'CNAME', 'value': 'end.unit.tests.'}
        )
        zone.add_record(c1)
        zone.add_record(c2)
        zone.add_record(c3)
        v = NoCnameLoopZoneValidator('test')
        self.assertEqual([], v.validate(zone))


class TestCnameCoexistenceValidator(TestCase):
    def test_no_conflict(self):
        v = CnameCoexistenceValidator('test')
        zone = _make_zone()

        # Empty zone
        self.assertEqual([], v.validate(zone))

        # Single record, no CNAME
        a = _add_record(zone, 'www', {'type': 'A', 'value': '1.2.3.4'})
        zone.add_record(a)
        self.assertEqual([], v.validate(zone))

        # CNAME alone at a node
        cname = _add_record(
            zone, 'alias', {'type': 'CNAME', 'value': 'www.unit.tests.'}
        )
        zone.add_record(cname)
        self.assertEqual([], v.validate(zone))

    def test_cname_coexistence(self):
        v = CnameCoexistenceValidator('test')
        zone = _make_zone()

        a = _add_record(zone, 'www', {'type': 'A', 'value': '1.2.3.4'})
        cname = _add_record(
            zone, 'www', {'type': 'CNAME', 'value': 'other.unit.tests.'}
        )
        zone.add_record(a)
        zone.add_record(cname)

        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('cannot coexist', str(reasons[0]))
        node = zone._records['www']
        self.assertEqual(node, reasons[0].records)

    def test_lenient_coexistence(self):
        v = CnameCoexistenceValidator('test')
        zone = _make_zone()

        a = _add_record(
            zone,
            'www',
            {'type': 'A', 'value': '1.2.3.4', 'octodns': {'lenient': True}},
            lenient=True,
        )
        cname = _add_record(
            zone,
            'www',
            {
                'type': 'CNAME',
                'value': 'other.unit.tests.',
                'octodns': {'lenient': True},
            },
            lenient=True,
        )
        zone.add_record(a)
        zone.add_record(cname)

        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertTrue(reasons[0].lenient)

    def test_alias_coexistence(self):
        v = CnameCoexistenceValidator('test')
        zone = _make_zone()

        # ALIAS and TXT (should pass)
        alias1 = _add_record(
            zone, '', {'type': 'ALIAS', 'value': 'target.unit.tests.'}
        )
        txt1 = _add_record(zone, '', {'type': 'TXT', 'value': 'some txt'})
        zone.add_record(alias1)
        zone.add_record(txt1)
        self.assertEqual([], v.validate(zone))

        # ALIAS and A (should fail)
        a2 = _add_record(zone, 'www', {'type': 'A', 'value': '1.2.3.4'})
        alias2 = _add_record(
            zone, 'www', {'type': 'ALIAS', 'value': 'target.unit.tests.'}
        )
        zone.add_record(a2)
        zone.add_record(alias2)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn(
            'ALIAS at www.unit.tests. cannot coexist with A or AAAA records',
            str(reasons[0]),
        )

        # ALIAS and AAAA (should fail)
        zone2 = _make_zone()
        aaaa3 = _add_record(zone2, '', {'type': 'AAAA', 'value': '::1'})
        alias3 = _add_record(
            zone2, '', {'type': 'ALIAS', 'value': 'target.unit.tests.'}
        )
        zone2.add_record(aaaa3)
        zone2.add_record(alias3)
        reasons2 = v.validate(zone2)
        self.assertEqual(1, len(reasons2))
        self.assertIn(
            'ALIAS at unit.tests. cannot coexist with A or AAAA records',
            str(reasons2[0]),
        )


class TestRootCnameZoneValidator(TestCase):
    def test_root_cname(self):
        v = RootCnameZoneValidator('test')
        zone = _make_zone()

        # No records
        self.assertEqual([], v.validate(zone))

        # CNAME not at root
        cname1 = _add_record(
            zone, 'www', {'type': 'CNAME', 'value': 'target.unit.tests.'}
        )
        zone.add_record(cname1)
        self.assertEqual([], v.validate(zone))

        # CNAME at root
        cname2 = _add_record(
            zone, '', {'type': 'CNAME', 'value': 'target.unit.tests.'}
        )
        zone.add_record(cname2)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn(
            'CNAME record at zone apex "unit.tests." is not allowed',
            str(reasons[0]),
        )


class TestCnameTargetNotCnameZoneValidator(TestCase):
    def test_cname_target_not_cname(self):
        v = CnameTargetNotCnameZoneValidator('test')
        zone = _make_zone()

        # Target is A record
        cname1 = _add_record(
            zone, 'www', {'type': 'CNAME', 'value': 'target.unit.tests.'}
        )
        a1 = _add_record(zone, 'target', {'type': 'A', 'value': '1.2.3.4'})
        zone.add_record(cname1)
        zone.add_record(a1)
        self.assertEqual([], v.validate(zone))

        # Target is out of zone
        cname2 = _add_record(
            zone, 'api', {'type': 'CNAME', 'value': 'out.of.zone.'}
        )
        zone.add_record(cname2)
        self.assertEqual([], v.validate(zone))

        # Target is CNAME
        cname3 = _add_record(
            zone, 'alias', {'type': 'CNAME', 'value': 'www.unit.tests.'}
        )
        zone.add_record(cname3)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn(
            'CNAME record "alias.unit.tests." points to target "www.unit.tests." which is also a CNAME',
            str(reasons[0]),
        )


class TestCnameTargetResolvableInZoneZoneValidator(TestCase):
    def test_cname_target_resolvable_in_zone(self):
        v = CnameTargetResolvableInZoneZoneValidator('test')
        zone = _make_zone('unit.tests.')

        # Out-of-zone target (should pass - not checked)
        cname = _add_record(
            zone,
            'www',
            {'ttl': 300, 'type': 'CNAME', 'value': 'lb.other.tests.'},
        )
        zone.add_record(cname)
        self.assertEqual([], v.validate(zone))

        # In-zone target with record (should pass)
        cname_good = _add_record(
            zone,
            'app',
            {'ttl': 300, 'type': 'CNAME', 'value': 'lb.unit.tests.'},
        )
        zone.add_record(cname_good)
        a = _add_record(
            zone, 'lb', {'ttl': 300, 'type': 'A', 'values': ['1.2.3.4']}
        )
        zone.add_record(a)
        self.assertEqual([], v.validate(zone))

        # In-zone target with AAAA record (should pass)
        cname_good2 = _add_record(
            zone,
            'api',
            {'ttl': 300, 'type': 'CNAME', 'value': 'lb6.unit.tests.'},
        )
        zone.add_record(cname_good2)
        aaaa = _add_record(
            zone, 'lb6', {'ttl': 300, 'type': 'AAAA', 'values': ['::1']}
        )
        zone.add_record(aaaa)
        self.assertEqual([], v.validate(zone))

        # In-zone target with missing record (should fail)
        cname_bad = _add_record(
            zone,
            'old',
            {'ttl': 300, 'type': 'CNAME', 'value': 'missing.unit.tests.'},
        )
        zone.add_record(cname_bad)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('points to in-zone target', str(reasons[0]))
        self.assertIn('that does not exist', str(reasons[0]))
        self.assertEqual({cname_bad}, reasons[0].records)

    def test_cname_target_resolvable_multiple_targets(self):
        v = CnameTargetResolvableInZoneZoneValidator('test')
        zone = _make_zone('unit.tests.')

        # Two CNAME records, both missing targets (should report both)
        cname1 = _add_record(
            zone,
            'old1',
            {'ttl': 300, 'type': 'CNAME', 'value': 'missing1.unit.tests.'},
        )
        zone.add_record(cname1)
        cname2 = _add_record(
            zone,
            'old2',
            {'ttl': 300, 'type': 'CNAME', 'value': 'missing2.unit.tests.'},
        )
        zone.add_record(cname2)
        reasons = v.validate(zone)
        self.assertEqual(2, len(reasons))
        records_found = {r for reason in reasons for r in reason.records}
        self.assertEqual({cname1, cname2}, records_found)

    def test_alias_target_resolvable_in_zone(self):
        v = CnameTargetResolvableInZoneZoneValidator('test')
        zone = _make_zone('unit.tests.')

        # Out-of-zone ALIAS target (should pass - not checked)
        alias = _add_record(
            zone,
            'www',
            {'ttl': 300, 'type': 'ALIAS', 'value': 'lb.other.tests.'},
        )
        zone.add_record(alias)
        self.assertEqual([], v.validate(zone))

        # In-zone target with record (should pass)
        alias_good = _add_record(
            zone,
            'app',
            {'ttl': 300, 'type': 'ALIAS', 'value': 'lb.unit.tests.'},
        )
        zone.add_record(alias_good)
        a = _add_record(
            zone, 'lb', {'ttl': 300, 'type': 'A', 'values': ['1.2.3.4']}
        )
        zone.add_record(a)
        self.assertEqual([], v.validate(zone))

        # In-zone target with missing record (should fail)
        alias_bad = _add_record(
            zone,
            'old',
            {'ttl': 300, 'type': 'ALIAS', 'value': 'missing.unit.tests.'},
        )
        zone.add_record(alias_bad)
        reasons = v.validate(zone)
        self.assertEqual(1, len(reasons))
        self.assertIn('ALIAS record', str(reasons[0]))
        self.assertIn('points to in-zone target', str(reasons[0]))
        self.assertIn('that does not exist', str(reasons[0]))
        self.assertEqual({alias_bad}, reasons[0].records)

    def test_target_covered_by_wildcard(self):
        v = CnameTargetResolvableInZoneZoneValidator('test')

        def missing(target, *names):
            zone = _make_zone('unit.tests.')
            for name in names:
                zone.add_record(
                    _add_record(zone, name, {'type': 'A', 'value': '1.2.3.4'})
                )
            cname = _add_record(
                zone, 'www', {'type': 'CNAME', 'value': f'{target}.unit.tests.'}
            )
            zone.add_record(cname)
            return len(v.validate(zone))

        # covered by the wildcard at the apex, at any depth
        self.assertEqual(0, missing('app', '*'))
        self.assertEqual(0, missing('app.eu', '*'))
        # covered by a wildcard further down
        self.assertEqual(0, missing('app.eu', '*.eu'))
        # that wildcard covers neither its parent nor other names
        self.assertEqual(1, missing('eu', '*.eu'))
        self.assertEqual(1, missing('app.us', '*.eu'))
        # eu exists, so the wildcard at the apex doesn't cover names below it
        self.assertEqual(1, missing('app.eu', '*', 'eu'))
        # app exists since it has a name below it, so it isn't covered
        self.assertEqual(1, missing('app', '*', 'db.app'))

    def test_wildcard_does_not_cover_its_own_target(self):
        v = CnameTargetResolvableInZoneZoneValidator('test')
        for name, target in (('*', 'app'), ('*.eu', 'app.eu')):
            zone = _make_zone('unit.tests.')
            cname = _add_record(
                zone, name, {'type': 'CNAME', 'value': f'{target}.unit.tests.'}
            )
            zone.add_record(cname)
            # the target would resolve to the wildcard, and so to itself
            self.assertEqual(1, len(v.validate(zone)))

    def test_mixed_cname_alias(self):
        v = CnameTargetResolvableInZoneZoneValidator('test')
        zone = _make_zone('unit.tests.')

        # Mix of CNAME and ALIAS, both missing targets
        cname_bad = _add_record(
            zone,
            'old',
            {'ttl': 300, 'type': 'CNAME', 'value': 'missing.unit.tests.'},
        )
        zone.add_record(cname_bad)
        alias_bad = _add_record(
            zone,
            'legacy',
            {'ttl': 300, 'type': 'ALIAS', 'value': 'also-missing.unit.tests.'},
        )
        zone.add_record(alias_bad)
        reasons = v.validate(zone)
        self.assertEqual(2, len(reasons))
        records_found = {r for reason in reasons for r in reason.records}
        self.assertEqual({cname_bad, alias_bad}, records_found)


class TestRequiresCompleteZoneCnameTargetResolvableInZoneZoneValidator(
    TestCase
):
    def test_requires_complete_zone(self):
        self.assertTrue(
            CnameTargetResolvableInZoneZoneValidator.requires_complete_zone
        )
