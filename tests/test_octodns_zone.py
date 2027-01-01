#
#
#

from unittest import TestCase

from helpers import (
    SimpleProvider,
    validators_snapshot,
    zone_validators_snapshot,
)

from octodns.context import ContextDict
from octodns.idna import idna_encode
from octodns.merge import CaaMerger, TxtMerger
from octodns.record import (
    AaaaRecord,
    ARecord,
    Create,
    Delete,
    MxRecord,
    NsRecord,
    Record,
    Update,
)
from octodns.zone import (
    DuplicateRecordException,
    InvalidNameError,
    SubzoneRecordException,
    Zone,
)
from octodns.zone.exception import ValidationError, ZoneException


class TestZone(TestCase):
    def test_lowering(self):
        zone = Zone('UniT.TEsTs.', [])
        self.assertEqual('unit.tests.', zone.name)

    def test_utf8(self):
        utf8 = 'grüßen.de.'
        encoded = idna_encode(utf8)
        zone = Zone(utf8, [])
        self.assertEqual(encoded, zone.name)
        self.assertEqual(utf8, zone.decoded_name)

    def test_sigma(self):
        # the same label gets the same name no matter what follows it
        for name, encoded, decoded in (
            ('ΑΣ.', 'xn--mxa0b.', 'ασ.'),
            ('ΑΣ.gr.', 'xn--mxa0b.gr.', 'ασ.gr.'),
            ('ΑΣ-1.gr.', 'xn---1-b9b6e.gr.', 'ασ-1.gr.'),
            ('ας.gr.', 'xn--mxa8a.gr.', 'ας.gr.'),
        ):
            zone = Zone(name, [])
            self.assertEqual(encoded, zone.name)
            self.assertEqual(decoded, zone.decoded_name)
            self.assertEqual('www', zone.hostname_from_fqdn(f'www.{decoded}'))
            self.assertEqual('www', zone.hostname_from_fqdn(f'www.{encoded}'))
            self.assertEqual('www', zone.hostname_from_fqdn(f'www.{name}'))

        # sub-zones match too
        zone = Zone('unit.tests.', {'ασ-1'})
        self.assertFalse(zone.owns('A', 'ΑΣ-1.unit.tests.'))
        self.assertTrue(zone.owns('NS', 'ΑΣ-1.unit.tests.'))

    def test_hostname_from_fqdn(self):
        zone = Zone('unit.tests.', [])
        for hostname, fqdn in (
            ('', 'unit.tests.'),
            ('', 'unit.tests'),
            ('foo', 'foo.unit.tests.'),
            ('foo', 'foo.unit.tests'),
            ('foo.bar', 'foo.bar.unit.tests.'),
            ('foo.bar', 'foo.bar.unit.tests'),
            ('foo.unit.tests', 'foo.unit.tests.unit.tests.'),
            ('foo.unit.tests', 'foo.unit.tests.unit.tests'),
            # if we pass utf8 we get utf8
            ('déjà', 'déjà.unit.tests'),
            ('déjà.foo', 'déjà.foo.unit.tests'),
            ('bar.déjà', 'bar.déjà.unit.tests'),
            ('bar.déjà.foo', 'bar.déjà.foo.unit.tests'),
            # if we pass idna we get idna
            ('xn--dj-kia8a', 'xn--dj-kia8a.unit.tests'),
            ('xn--dj-kia8a.foo', 'xn--dj-kia8a.foo.unit.tests'),
            ('bar.xn--dj-kia8a', 'bar.xn--dj-kia8a.unit.tests'),
            ('bar.xn--dj-kia8a.foo', 'bar.xn--dj-kia8a.foo.unit.tests'),
            # case doesn't matter
            ('foo', 'Foo.Unit.TESTS.'),
            ('déjà', 'DÉJÀ.Unit.TESTS.'),
        ):
            self.assertEqual(hostname, zone.hostname_from_fqdn(fqdn))

        zone = Zone('grüßen.de.', [])
        for hostname, fqdn in (
            ('', 'grüßen.de.'),
            ('', 'grüßen.de'),
            ('foo', 'foo.grüßen.de.'),
            ('foo', 'foo.grüßen.de'),
            ('foo.bar', 'foo.bar.grüßen.de.'),
            ('foo.bar', 'foo.bar.grüßen.de'),
            ('foo.grüßen.de', 'foo.grüßen.de.grüßen.de.'),
            ('foo.grüßen.de', 'foo.grüßen.de.grüßen.de'),
            ('déjà', 'déjà.grüßen.de'),
            ('déjà.foo', 'déjà.foo.grüßen.de'),
            ('bar.déjà', 'bar.déjà.grüßen.de'),
            ('bar.déjà.foo', 'bar.déjà.foo.grüßen.de'),
            ('xn--dj-kia8a', 'xn--dj-kia8a.xn--gren-wna7o.de'),
            ('xn--dj-kia8a.foo', 'xn--dj-kia8a.foo.xn--gren-wna7o.de'),
            ('bar.xn--dj-kia8a', 'bar.xn--dj-kia8a.xn--gren-wna7o.de'),
            ('bar.xn--dj-kia8a.foo', 'bar.xn--dj-kia8a.foo.xn--gren-wna7o.de'),
        ):
            self.assertEqual(hostname, zone.hostname_from_fqdn(fqdn))

    def test_add_record(self):
        zone = Zone('unit.tests.', [])

        a = ARecord(zone, 'a', {'ttl': 42, 'value': '1.1.1.1'})
        b = ARecord(zone, 'b', {'ttl': 42, 'value': '1.1.1.1'})
        c = ARecord(zone, 'a', {'ttl': 43, 'value': '2.2.2.2'})

        zone.add_record(a)
        self.assertEqual(zone.records, set([a]))
        # Can't add record with same name & type
        with self.assertRaises(DuplicateRecordException) as ctx:
            zone.add_record(a)
        self.assertEqual(
            'Duplicate record a.unit.tests., type A', str(ctx.exception)
        )
        self.assertEqual(zone.records, set([a]))

        # can add duplicate with replace=True
        zone.add_record(c, replace=True)
        self.assertEqual('2.2.2.2', list(zone.records)[0].values[0])

        # Can add dup name, with different type
        zone.add_record(b)
        self.assertEqual(zone.records, set([a, b]))

    def test_duplicate_context_handling(self):
        zone = Zone('unit.tests.', [])

        # these will be ==, but one has context and the other doesn't
        no_context = ARecord(zone, 'a', {'ttl': 42, 'value': '1.1.1.1'})
        has_context = ARecord(
            zone, 'a', {'ttl': 42, 'value': '1.1.1.1'}, context='hello world'
        )

        # both have context
        zone.add_record(has_context)
        with self.assertRaises(DuplicateRecordException) as ctx:
            zone.add_record(has_context)
        self.assertEqual(has_context, ctx.exception.existing)
        self.assertEqual(has_context, ctx.exception.new)
        zone.remove_record(has_context)
        self.assertEqual(
            [
                'Duplicate record a.unit.tests., type A',
                '  existing: hello world',
                '  new:      hello world',
            ],
            str(ctx.exception).split('\n'),
        )

        # new has context
        zone.add_record(no_context)
        with self.assertRaises(DuplicateRecordException) as ctx:
            zone.add_record(has_context)
        self.assertEqual(no_context, ctx.exception.existing)
        self.assertEqual(has_context, ctx.exception.new)
        zone.remove_record(no_context)
        self.assertEqual(
            [
                'Duplicate record a.unit.tests., type A',
                '  existing: [UNKNOWN]',
                '  new:      hello world',
            ],
            str(ctx.exception).split('\n'),
        )

        # existing has context
        zone.add_record(has_context)
        with self.assertRaises(DuplicateRecordException) as ctx:
            zone.add_record(no_context)
        self.assertEqual(has_context, ctx.exception.existing)
        self.assertEqual(no_context, ctx.exception.new)
        self.assertEqual(
            [
                'Duplicate record a.unit.tests., type A',
                '  existing: hello world',
                '  new:      [UNKNOWN]',
            ],
            str(ctx.exception).split('\n'),
        )

    def test_changes(self):
        before = Zone('unit.tests.', [])
        a = ARecord(before, 'a', {'ttl': 42, 'value': '1.1.1.1'})
        before.add_record(a)
        b = AaaaRecord(before, 'b', {'ttl': 42, 'value': '1:1:1::1'})
        before.add_record(b)

        after = Zone('unit.tests.', [])
        after.add_record(a)
        after.add_record(b)

        target = SimpleProvider()

        # before == after -> no changes
        self.assertFalse(before.changes(after, target))
        copy = before.copy()
        copy.apply([])
        self.assertEqual(copy.records, before.records)

        # add a record, delete a record -> [Delete, Create]
        c = ARecord(before, 'c', {'ttl': 42, 'value': '1.1.1.1'})
        after.add_record(c)
        after.remove_record(b)
        self.assertEqual(after.records, set([a, c]))
        changes = before.changes(after, target)
        self.assertEqual(2, len(changes))
        for change in changes:
            if isinstance(change, Create):
                create = change
            elif isinstance(change, Delete):
                delete = change
        self.assertEqual(b, delete.existing)
        self.assertFalse(delete.new)
        self.assertEqual(c, create.new)
        self.assertFalse(create.existing)
        delete.__repr__()
        create.__repr__()

        # make a copy of before
        copy = before.copy()
        # apply the changes to it
        copy.apply(changes)
        # copy should not match it's origin any longer
        self.assertNotEqual(copy.records, before.records)
        # and it should now match the target
        self.assertEqual(copy.records, after.records)

        after = Zone('unit.tests.', [])
        changed = ARecord(before, 'a', {'ttl': 42, 'value': '2.2.2.2'})
        after.add_record(changed)
        after.add_record(b)
        changes = before.changes(after, target)
        self.assertEqual(1, len(changes))
        update = changes[0]
        self.assertIsInstance(update, Update)
        # Using changes here to get a full equality
        self.assertFalse(a.changes(update.existing, target))
        self.assertFalse(changed.changes(update.new, target))
        update.__repr__()

    def test_deprecated__remove_record(self):
        zone = Zone('unit.tests.', [])
        a = ARecord(zone, 'a', {'ttl': 42, 'value': '1.1.1.1'})
        zone.add_record(a)
        self.assertEqual({a}, zone.records)
        zone._remove_record(a)
        self.assertEqual(set(), zone.records)

    def test_unsupporting(self):
        class NoAaaaProvider(object):
            id = 'no-aaaa'
            SUPPORTS_GEO = False
            SUPPORTS_DYNAMIC = False

            def supports(self, record):
                return record._type != 'AAAA'

        current = Zone('unit.tests.', [])

        desired = Zone('unit.tests.', [])
        a = ARecord(desired, 'a', {'ttl': 42, 'value': '1.1.1.1'})
        desired.add_record(a)
        aaaa = AaaaRecord(desired, 'b', {'ttl': 42, 'value': '1:1:1::1'})
        desired.add_record(aaaa)

        # Only create the supported A, not the AAAA
        changes = current.changes(desired, NoAaaaProvider())
        self.assertEqual(1, len(changes))
        self.assertIsInstance(changes[0], Create)

        # Only delete the supported A, not the AAAA
        changes = desired.changes(current, NoAaaaProvider())
        self.assertEqual(1, len(changes))
        self.assertIsInstance(changes[0], Delete)

    def test_missing_dot(self):
        with self.assertRaises(InvalidNameError) as ctx:
            Zone('not.allowed', [])
        self.assertIn('missing ending dot', str(ctx.exception))

    def test_double_dot(self):
        with self.assertRaises(InvalidNameError) as ctx:
            Zone('ending.double.dot..', [])
        self.assertIn('double dot not allowed', str(ctx.exception))

        with self.assertRaises(InvalidNameError) as ctx:
            Zone('mid.double..dot.', [])
        self.assertIn('double dot not allowed', str(ctx.exception))

    def test_whitespace(self):
        with self.assertRaises(InvalidNameError) as ctx:
            Zone('space not allowed.', [])
        self.assertIn('whitespace not allowed', str(ctx.exception))

    def test_owns(self):
        zone = Zone('unit.tests.', set(['sub']))

        self.assertTrue(zone.owns('A', 'unit.tests'))
        self.assertTrue(zone.owns('A', 'unit.tests.'))
        self.assertTrue(zone.owns('A', 'www.unit.tests.'))
        self.assertTrue(zone.owns('A', 'www.unit.tests.'))
        # we do own our direct sub's delegation NS records
        self.assertTrue(zone.owns('NS', 'sub.unit.tests.'))

        # we don't own the root of our sub
        self.assertFalse(zone.owns('A', 'sub.unit.tests.'))

        # of anything under it
        self.assertFalse(zone.owns('A', 'www.sub.unit.tests.'))

        # including subsequent delegatoin NS records
        self.assertFalse(zone.owns('NS', 'below.sub.unit.tests.'))

        # edge cases
        # we don't own something that ends with our name, but isn't a boundary
        self.assertFalse(zone.owns('A', 'foo-unit.tests.'))
        # we do something that ends with the sub-zone, but isn't at a boundary
        self.assertTrue(zone.owns('A', 'foo-sub.unit.tests.'))

        # case doesn't matter
        self.assertTrue(zone.owns('A', 'Unit.TESTS.'))
        self.assertTrue(zone.owns('A', 'WWW.Unit.TESTS'))
        self.assertTrue(zone.owns('NS', 'SUB.Unit.TESTS.'))
        self.assertFalse(zone.owns('A', 'SUB.Unit.TESTS.'))
        self.assertFalse(zone.owns('A', 'www.SUB.Unit.TESTS.'))

    def test_sub_zones(self):
        # NS for exactly the sub is allowed
        zone = Zone('unit.tests.', set(['sub', 'barred']))
        record = Record.new(
            zone,
            'sub',
            {'ttl': 3600, 'type': 'NS', 'values': ['1.2.3.4.', '2.3.4.5.']},
        )
        zone.add_record(record)
        self.assertEqual(set([record]), zone.records)

        # non-NS for exactly the sub is rejected
        zone = Zone('unit.tests.', set(['sub', 'barred']))
        record = Record.new(
            zone,
            'sub',
            {'ttl': 3600, 'type': 'A', 'values': ['1.2.3.4', '2.3.4.5']},
        )
        record.context = 'added context'
        with self.assertRaises(SubzoneRecordException) as ctx:
            zone.add_record(record)
        self.assertIn('not of type NS', str(ctx.exception))
        self.assertIn(', added context', str(ctx.exception))
        # Can add it w/lenient
        zone.add_record(record, lenient=True)
        self.assertEqual(set([record]), zone.records)

        # NS for something below the sub is rejected
        zone = Zone('unit.tests.', set(['sub', 'barred']))
        record = Record.new(
            zone,
            'foo.sub',
            {'ttl': 3600, 'type': 'NS', 'values': ['1.2.3.4.', '2.3.4.5.']},
        )
        with self.assertRaises(SubzoneRecordException) as ctx:
            zone.add_record(record)
        self.assertIn('under a managed subzone', str(ctx.exception))
        # Can add it w/lenient
        zone.add_record(record, lenient=True)
        self.assertEqual(set([record]), zone.records)

        # A for something below the sub is rejected
        zone = Zone('unit.tests.', set(['sub', 'barred']))
        record = Record.new(
            zone,
            'foo.bar.sub',
            {'ttl': 3600, 'type': 'A', 'values': ['1.2.3.4', '2.3.4.5']},
        )
        zone.add_record(record)
        with self.assertRaises(SubzoneRecordException) as ctx:
            zone.records
        self.assertIn('under a managed subzone', str(ctx.exception))
        # Can add it w/lenient
        zone.add_record(record, lenient=True)
        self.assertEqual(set([record]), zone.records)

        # A that happens to end with a string that matches a sub (no .) is OK
        zone = Zone('unit.tests.', set(['sub', 'barred']))
        record = Record.new(
            zone,
            'foo.bar_sub',
            {'ttl': 3600, 'type': 'A', 'values': ['1.2.3.4', '2.3.4.5']},
        )
        zone.add_record(record)
        self.assertEqual(1, len(zone.records))

        # DS record for exactly the sub is allowed
        zone = Zone('unit.tests.', set(['sub', 'barred']))
        record = Record.new(
            zone,
            'sub',
            {
                'ttl': 3600,
                'type': 'DS',
                'values': [
                    {
                        'key_tag': 60485,
                        'algorithm': 5,
                        'digest_type': 1,
                        'digest': '2BB183AF5F22588179A53B0A 98631FAD1A292118',
                    },
                    {
                        'key_tag': 60485,
                        'algorithm': 5,
                        'digest_type': 1,
                        'digest': '2BB183AF5F22588179A53B0A 98631FAD1A292119',
                    },
                ],
            },
        )
        zone.add_record(record)
        self.assertEqual(set([record]), zone.records)

        # DS record for something below the sub is rejected
        zone = Zone('unit.tests.', set(['sub', 'barred']))
        record = Record.new(
            zone,
            'foo.bar.sub',
            {
                'ttl': 3600,
                'type': 'DS',
                'values': [
                    {
                        'key_tag': 60485,
                        'algorithm': 5,
                        'digest_type': 1,
                        'digest': '2BB183AF5F22588179A53B0A 98631FAD1A292118',
                    },
                    {
                        'key_tag': 60485,
                        'algorithm': 5,
                        'digest_type': 1,
                        'digest': '2BB183AF5F22588179A53B0A 98631FAD1A292119',
                    },
                ],
            },
        )
        with self.assertRaises(SubzoneRecordException) as ctx:
            zone.add_record(record)
        self.assertIn('under a managed subzone', str(ctx.exception))
        # Can add it w/lenient
        zone.add_record(record, lenient=True)
        self.assertEqual(set([record]), zone.records)

        # DS record that happens to end with a string that matches a sub (no .) is OK
        zone = Zone('unit.tests.', set(['sub', 'barred']))
        record = Record.new(
            zone,
            'foo.bar_sub',
            {
                'ttl': 3600,
                'type': 'DS',
                'values': [
                    {
                        'key_tag': 60485,
                        'algorithm': 5,
                        'digest_type': 1,
                        'digest': '2BB183AF5F22588179A53B0A 98631FAD1A292118',
                    },
                    {
                        'key_tag': 60485,
                        'algorithm': 5,
                        'digest_type': 1,
                        'digest': '2BB183AF5F22588179A53B0A 98631FAD1A292119',
                    },
                ],
            },
        )
        zone.add_record(record)
        self.assertEqual(1, len(zone.records))

        # something that should live in the sub is allowed when lenient is enabled at the record level
        zone = Zone('unit.tests.', set(['sub', 'barred']))
        record = Record.new(
            zone,
            'ns.sub',
            {
                'octodns': {'lenient': True},
                'ttl': 3600,
                'type': 'A',
                'value': ['1.2.3.4'],
            },
        )
        zone.add_record(record)
        self.assertEqual(1, len(zone.records))

    def test_sub_zone_glue(self):
        def make(zone, name, _type, values):
            return Record.new(
                zone, name, {'ttl': 3600, 'type': _type, 'values': values}
            )

        zone = Zone('unit.tests.', set(['sub']))
        ns = make(zone, 'sub', 'NS', ['ns1.sub.unit.tests.'])
        a = make(zone, 'ns1.sub', 'A', ['1.2.3.4'])
        aaaa = make(zone, 'ns1.sub', 'AAAA', ['2001:db8::53'])
        zone.add_record(ns)
        zone.add_record(a)
        zone.add_record(aaaa)
        self.assertEqual({ns, a, aaaa}, zone.records)

        zone = Zone('unit.tests.', set(['sub']))
        zone.add_record(aaaa)
        zone.add_record(a)
        zone.add_record(ns)
        self.assertEqual({ns, a, aaaa}, zone.records)
        self.assertEqual({a}, zone.get('ns1.sub', 'A'))

        zone = Zone('unit.tests.', set(['sub']))
        zone.add_record(a)
        zone.add_record(ns)
        copied = zone.copy()
        self.assertEqual({ns, a}, copied.records)

        other = make(zone, 'ns2.sub', 'A', ['1.2.3.4'])
        zone.add_record(other)
        with self.assertRaises(SubzoneRecordException) as ctx:
            zone.records
        self.assertIn('under a managed subzone', str(ctx.exception))
        self.assertEqual({ns, a}, zone.records)

        zone = Zone('unit.tests.', set(['sub']))
        zone.add_record(a)
        with self.assertRaises(SubzoneRecordException) as ctx:
            zone.records
        self.assertIn('under a managed subzone', str(ctx.exception))

        zone = Zone('unit.tests.', set(['sub']))
        zone.add_record(a)
        zone.add_record(ns)
        zone.remove_record(a)
        self.assertEqual({ns}, zone.records)

        zone = Zone('unit.tests.', set(['sub']))
        zone.add_record(ns)
        txt = make(zone, 'ns1.sub', 'TXT', ['hi'])
        with self.assertRaises(SubzoneRecordException) as ctx:
            zone.add_record(txt)
        self.assertIn('under a managed subzone', str(ctx.exception))

        zone = Zone('unit.tests.', set(['sub']))
        zone.add_record(a, lenient=True)
        self.assertEqual({a}, zone.records)

        zone = Zone('unit.tests.', set(['sub']), ignore_subzone_adds=True)
        zone.add_record(a)
        zone.add_record(aaaa)
        zone.add_record(ns)
        zone.add_record(other)
        zone.add_record(a.copy(), replace=True)
        self.assertEqual({ns, a, aaaa}, zone.records)
        zone.add_record(make(zone, 'ns1.sub', 'TXT', ['hi']))
        self.assertEqual({ns, a, aaaa}, zone.records)

        zone = Zone('unit.tests.', set(['sub']))
        zone.add_record(a)
        zone.add_record(a.copy())
        zone.add_record(ns)
        with self.assertRaises(DuplicateRecordException):
            zone.records

        zone = Zone('unit.tests.', set(['sub']))
        zone.add_record(a)
        zone.add_record(ns)
        with self.assertRaises(DuplicateRecordException):
            zone.add_record(a.copy())

    def test_sub_zone_glue_nested(self):
        def make(zone, name, _type, values):
            return Record.new(
                zone, name, {'ttl': 3600, 'type': _type, 'values': values}
            )

        for sub_zones in (
            ['child', 'a.child'],
            ['a.child', 'child'],
            {'child', 'a.child'},
            {'a.child', 'child'},
        ):
            for order in (0, 1):
                zone = Zone('unit.tests.', sub_zones)
                ns = make(zone, 'child', 'NS', ['ns1.a.child.unit.tests.'])
                glue = make(zone, 'ns1.a.child', 'A', ['1.2.3.4'])
                if order:
                    zone.add_record(glue)
                    zone.add_record(ns)
                else:
                    zone.add_record(ns)
                    zone.add_record(glue)
                self.assertEqual({ns, glue}, zone.records)

            zone = Zone('unit.tests.', sub_zones)
            stray = make(zone, 'ns2.a.child', 'A', ['1.2.3.4'])
            zone.add_record(
                make(zone, 'child', 'NS', ['ns1.child.unit.tests.'])
            )
            zone.add_record(stray)
            with self.assertRaises(SubzoneRecordException):
                zone.records

    def test_ignore_subzone_adds(self):
        # default is False
        zone = Zone('unit.tests.', set(['sub']))
        self.assertFalse(zone.ignore_subzone_adds)

        # non-NS/DS at exact sub-zone boundary is silently dropped
        zone = Zone(
            'unit.tests.', set(['sub', 'barred']), ignore_subzone_adds=True
        )
        record = Record.new(
            zone, 'sub', {'ttl': 3600, 'type': 'A', 'values': ['1.2.3.4']}
        )
        zone.add_record(record)
        self.assertEqual(set(), zone.records)

        # record under a hierarchical sub-zone is silently dropped
        zone = Zone(
            'unit.tests.', set(['sub', 'barred']), ignore_subzone_adds=True
        )
        record = Record.new(
            zone,
            'foo.bar.sub',
            {'ttl': 3600, 'type': 'A', 'values': ['1.2.3.4']},
        )
        zone.add_record(record)
        self.assertEqual(set(), zone.records)

        # NS at the boundary still added
        zone = Zone(
            'unit.tests.', set(['sub', 'barred']), ignore_subzone_adds=True
        )
        record = Record.new(
            zone,
            'sub',
            {'ttl': 3600, 'type': 'NS', 'values': ['1.2.3.4.', '2.3.4.5.']},
        )
        zone.add_record(record)
        self.assertEqual(set([record]), zone.records)

        # DS at the boundary still added
        zone = Zone(
            'unit.tests.', set(['sub', 'barred']), ignore_subzone_adds=True
        )
        record = Record.new(
            zone,
            'sub',
            {
                'ttl': 3600,
                'type': 'DS',
                'values': [
                    {
                        'key_tag': 60485,
                        'algorithm': 5,
                        'digest_type': 1,
                        'digest': '2BB183AF5F22588179A53B0A 98631FAD1A292118',
                    }
                ],
            },
        )
        zone.add_record(record)
        self.assertEqual(set([record]), zone.records)

        # record-level lenient still wins over ignore_subzone_adds: the
        # record is warn-and-added rather than silently dropped
        zone = Zone(
            'unit.tests.', set(['sub', 'barred']), ignore_subzone_adds=True
        )
        record = Record.new(
            zone,
            'ns.sub',
            {
                'octodns': {'lenient': True},
                'ttl': 3600,
                'type': 'A',
                'value': '1.2.3.4',
            },
        )
        zone.add_record(record)
        self.assertEqual(set([record]), zone.records)

        # call-level lenient also still wins
        zone = Zone(
            'unit.tests.', set(['sub', 'barred']), ignore_subzone_adds=True
        )
        record = Record.new(
            zone,
            'foo.bar.sub',
            {'ttl': 3600, 'type': 'A', 'values': ['1.2.3.4']},
        )
        zone.add_record(record, lenient=True)
        self.assertEqual(set([record]), zone.records)

        # records that don't fall in a sub-zone are unaffected
        zone = Zone('unit.tests.', set(['sub']), ignore_subzone_adds=True)
        record = Record.new(
            zone, 'www', {'ttl': 3600, 'type': 'A', 'values': ['1.2.3.4']}
        )
        zone.add_record(record)
        self.assertEqual(set([record]), zone.records)

    def test_ignored_records(self):
        zone_normal = Zone('unit.tests.', [])
        zone_ignored = Zone('unit.tests.', [])
        zone_missing = Zone('unit.tests.', [])

        normal = Record.new(
            zone_normal, 'www', {'ttl': 60, 'type': 'A', 'value': '9.9.9.9'}
        )
        zone_normal.add_record(normal)

        ignored = Record.new(
            zone_ignored,
            'www',
            {
                'octodns': {'ignored': True},
                'ttl': 60,
                'type': 'A',
                'value': '9.9.9.9',
            },
        )
        zone_ignored.add_record(ignored)

        provider = SimpleProvider()
        msg = 'DEBUG:Zone:changes:  skipping record=www.unit.tests. A - ignored'

        # desired is ignored
        with self.assertLogs('Zone', level='DEBUG') as ctx:
            self.assertFalse(zone_normal.changes(zone_ignored, provider))
        self.assertIn(msg, ctx.output)
        self.assertTrue(zone_normal.changes(zone_missing, provider))

        # existing is ignored
        with self.assertLogs('Zone', level='DEBUG') as ctx:
            self.assertFalse(zone_ignored.changes(zone_normal, provider))
        self.assertIn(msg, ctx.output)
        self.assertFalse(zone_ignored.changes(zone_missing, provider))

        self.assertTrue(zone_missing.changes(zone_normal, provider))
        # addition is ignored
        with self.assertLogs('Zone', level='DEBUG') as ctx:
            self.assertFalse(zone_missing.changes(zone_ignored, provider))
        self.assertIn(msg, ctx.output)

    def test_cname_coexisting(self):
        zone = Zone('unit.tests.', [])
        a = Record.new(
            zone, 'www', {'ttl': 60, 'type': 'A', 'value': '9.9.9.9'}
        )
        cname = Record.new(
            zone, 'www', {'ttl': 60, 'type': 'CNAME', 'value': 'foo.bar.com.'}
        )
        cname.context = 'has some context'

        # add cname to a, succeeds now
        zone.add_record(a)
        zone.add_record(cname)
        self.assertEqual(set([a, cname]), zone.records)
        # but fails validation
        with self.assertRaises(ValidationError) as ctx:
            zone.validate()
        self.assertIn('(has some context)', str(ctx.exception))

        # add a to cname, succeeds now
        zone = Zone('unit.tests.', [])
        zone.add_record(cname)
        zone.add_record(a)
        self.assertEqual(set([cname, a]), zone.records)
        # but fails validation
        with self.assertRaises(ValidationError):
            zone.validate()

        # add cname to lenient a, succeeds now
        a = Record.new(
            zone,
            'www',
            {
                'ttl': 60,
                'type': 'A',
                'value': '9.9.9.9',
                'octodns': {'lenient': True},
            },
        )
        zone = Zone('unit.tests.', [])
        zone.add_record(a)
        zone.add_record(cname)
        self.assertEqual(set([a, cname]), zone.records)
        # but fails validation because cname is not lenient
        with self.assertRaises(ValidationError) as ctx:
            zone.validate()
        self.assertIn('(has some context)', str(ctx.exception))

        # add lenient a to cname, succeeds now
        zone = Zone('unit.tests.', [])
        zone.add_record(cname)
        zone.add_record(a)
        self.assertEqual(set([cname, a]), zone.records)
        # but fails validation because cname is not lenient
        with self.assertRaises(ValidationError):
            zone.validate()

        # add lenient cname to lenient a
        cname = Record.new(
            zone,
            'www',
            {
                'ttl': 60,
                'type': 'CNAME',
                'value': 'foo.bar.com.',
                'octodns': {'lenient': True},
            },
        )
        zone = Zone('unit.tests.', [])
        zone.add_record(a)
        zone.add_record(cname)
        self.assertEqual(set([a, cname]), zone.records)
        # both are lenient so validation passes (no exception raised)
        zone.validate()

        # add lenient a to lenient cname
        zone = Zone('unit.tests.', [])
        zone.add_record(cname)
        zone.add_record(a)
        self.assertEqual(set([a, cname]), zone.records)
        # both are lenient so validation passes
        zone.validate()

        # adding something else w/o lenient, still fails validation
        zone = Zone('unit.tests.', [])
        zone.add_record(cname)
        zone.add_record(a)
        txt = Record.new(
            zone, 'www', {'ttl': 60, 'type': 'TXT', 'value': 'Hello World'}
        )
        zone.add_record(txt)
        self.assertEqual(set([a, cname, txt]), zone.records)
        with self.assertRaises(ValidationError):
            zone.validate()

        # if the 3rd record is lenient it STILL fails validation because not
        # ALL are lenient
        zone = Zone('unit.tests.', [])
        a = Record.new(
            zone, 'www', {'ttl': 60, 'type': 'A', 'value': '9.9.9.9'}
        )
        cname = Record.new(
            zone, 'www', {'ttl': 60, 'type': 'CNAME', 'value': 'foo.bar.com.'}
        )
        zone.add_record(cname)
        zone.add_record(a)
        # non-lenient a and cname are already there
        txt = Record.new(
            zone,
            'www',
            {
                'ttl': 60,
                'type': 'TXT',
                'value': 'Hello World',
                'octodns': {'lenient': True},
            },
        )
        zone.add_record(txt)
        self.assertEqual(set([a, cname, txt]), zone.records)
        with self.assertRaises(ValidationError):
            zone.validate()

        # if all 3 are lenient it passes
        a.octodns['lenient'] = True
        cname.octodns['lenient'] = True
        zone.validate()

    def test_validator_registration_methods(self):
        # Test class methods that delegate to Zone.validators
        # These are currently missing coverage in octodns/zone/__init__.py

        # registered_zone_validators
        self.assertIn(
            'cname-coexistence',
            [v.id for v in Zone.registered_zone_validators()],
        )

        # available_zone_validators
        self.assertIn(
            'cname-coexistence',
            [v.id for v in Zone.available_zone_validators()],
        )

        # enable_zone_validator / disable_zone_validator
        Zone.disable_zone_validator('cname-coexistence')
        self.assertNotIn(
            'cname-coexistence',
            [v.id for v in Zone.registered_zone_validators()],
        )
        Zone.enable_zone_validator('cname-coexistence')
        self.assertIn(
            'cname-coexistence',
            [v.id for v in Zone.registered_zone_validators()],
        )

        # enable_zone_validators (sets)
        Zone.enable_zone_validators(['legacy'])
        self.assertIn(
            'cname-coexistence',
            [v.id for v in Zone.registered_zone_validators()],
        )

    def test_excluded_records(self):
        zone_normal = Zone('unit.tests.', [])
        zone_excluded = Zone('unit.tests.', [])
        zone_missing = Zone('unit.tests.', [])

        normal = Record.new(
            zone_normal, 'www', {'ttl': 60, 'type': 'A', 'value': '9.9.9.9'}
        )
        zone_normal.add_record(normal)

        excluded = Record.new(
            zone_excluded,
            'www',
            {
                'octodns': {'excluded': ['test']},
                'ttl': 60,
                'type': 'A',
                'value': '9.9.9.9',
            },
        )
        zone_excluded.add_record(excluded)

        provider = SimpleProvider()

        self.assertFalse(zone_normal.changes(zone_excluded, provider))
        self.assertTrue(zone_normal.changes(zone_missing, provider))

        self.assertFalse(zone_excluded.changes(zone_normal, provider))
        self.assertFalse(zone_excluded.changes(zone_missing, provider))

        self.assertTrue(zone_missing.changes(zone_normal, provider))
        self.assertFalse(zone_missing.changes(zone_excluded, provider))

    def test_included_records(self):
        zone_normal = Zone('unit.tests.', [])
        zone_included = Zone('unit.tests.', [])
        zone_missing = Zone('unit.tests.', [])

        normal = Record.new(
            zone_normal, 'www', {'ttl': 60, 'type': 'A', 'value': '9.9.9.9'}
        )
        zone_normal.add_record(normal)

        included = Record.new(
            zone_included,
            'www',
            {
                'octodns': {'included': ['test']},
                'ttl': 60,
                'type': 'A',
                'value': '9.9.9.9',
            },
        )
        zone_included.add_record(included)

        provider = SimpleProvider()

        self.assertFalse(zone_normal.changes(zone_included, provider))
        self.assertTrue(zone_normal.changes(zone_missing, provider))

        self.assertFalse(zone_included.changes(zone_normal, provider))
        self.assertTrue(zone_included.changes(zone_missing, provider))

        self.assertTrue(zone_missing.changes(zone_normal, provider))
        self.assertTrue(zone_missing.changes(zone_included, provider))

    def test_not_included_records(self):
        zone_normal = Zone('unit.tests.', [])
        zone_included = Zone('unit.tests.', [])
        zone_missing = Zone('unit.tests.', [])

        normal = Record.new(
            zone_normal, 'www', {'ttl': 60, 'type': 'A', 'value': '9.9.9.9'}
        )
        zone_normal.add_record(normal)

        included = Record.new(
            zone_included,
            'www',
            {
                'octodns': {'included': ['not-here']},
                'ttl': 60,
                'type': 'A',
                'value': '9.9.9.9',
            },
        )
        zone_included.add_record(included)

        provider = SimpleProvider()

        self.assertFalse(zone_normal.changes(zone_included, provider))
        self.assertTrue(zone_normal.changes(zone_missing, provider))

        self.assertFalse(zone_included.changes(zone_normal, provider))
        self.assertFalse(zone_included.changes(zone_missing, provider))

        self.assertTrue(zone_missing.changes(zone_normal, provider))
        self.assertFalse(zone_missing.changes(zone_included, provider))

    def test_changes_logs_not_managed_by(self):
        provider = SimpleProvider()
        msg = 'DEBUG:Zone:changes:  skipping record=www.unit.tests. A - not managed by test'

        def zone_with(**extra):
            zone = Zone('unit.tests.', [])
            data = {'ttl': 60, 'type': 'A', 'value': '9.9.9.9', **extra}
            zone.add_record(Record.new(zone, 'www', data))
            return zone

        normal = zone_with(ttl=61)
        missing = Zone('unit.tests.', [])
        for octodns in ({'excluded': ['test']}, {'included': ['other']}):
            unmanaged = zone_with(octodns=octodns)
            for case, existing, desired in (
                ('existing', unmanaged, missing),
                ('desired', normal, unmanaged),
                ('addition', missing, unmanaged),
            ):
                with self.subTest(octodns=octodns, case=case):
                    with self.assertLogs('Zone', level='DEBUG') as ctx:
                        self.assertEqual(
                            [], existing.changes(desired, provider)
                        )
                    self.assertIn(msg, ctx.output)

    def assertEqualNameAndValues(self, a, b):
        a = dict([(r.name, r.values[0]) for r in a])
        b = dict([(r.name, r.values[0]) for r in b])
        self.assertEqual(a, b)

    def test_copy(self):
        zone = Zone('unit.tests.', [])

        a = ARecord(zone, 'a', {'ttl': 42, 'value': '1.1.1.1'})
        zone.add_record(a)
        b = ARecord(zone, 'b', {'ttl': 42, 'value': '1.1.1.2'})
        zone.add_record(b)

        # Sanity check
        self.assertEqualNameAndValues(set((a, b)), zone.records)

        copy = zone.copy()
        # We have an origin set and it is the source/original zone
        self.assertEqual(zone, copy._origin)
        # Our records are zone's records to start (references)
        self.assertEqualNameAndValues(zone.records, copy.records)

        # If we try and change something that's already there we realize and
        # then get an error about a duplicate
        b_prime = ARecord(zone, 'b', {'ttl': 42, 'value': '1.1.1.3'})
        with self.assertRaises(DuplicateRecordException):
            copy.add_record(b_prime)
        self.assertIsNone(copy._origin)
        # Unchanged, straight copies
        self.assertEqualNameAndValues(zone.records, copy.records)

        # If we add with replace things will be realized and the record will
        # have changed
        copy = zone.copy()
        copy.add_record(b_prime, replace=True)
        self.assertIsNone(copy._origin)
        self.assertEqualNameAndValues(set((a, b_prime)), copy.records)

        # If we add another record, things are reliazed and it has been added
        copy = zone.copy()
        c = ARecord(zone, 'c', {'ttl': 42, 'value': '1.1.1.3'})
        copy.add_record(c)
        self.assertEqualNameAndValues(set((a, b, c)), copy.records)

        # If we remove a record, things are reliazed and it has been removed
        copy = zone.copy()
        copy.remove_record(a)
        self.assertEqualNameAndValues(set((b,)), copy.records)

        # Re-realizing is a noop
        copy = zone.copy()
        # Happens the first time
        self.assertTrue(copy.hydrate())
        # Doesn't the second
        self.assertFalse(copy.hydrate())

    def test_copy_context(self):
        zone = Zone('unit.tests.', [])

        no_context = Record.new(
            zone, 'a', {'ttl': 42, 'type': 'A', 'value': '1.1.1.1'}
        )
        self.assertFalse(no_context.context)
        self.assertFalse(no_context.copy().context)

        data = ContextDict(
            {'ttl': 42, 'type': 'A', 'value': '1.1.1.1'}, context='hello world'
        )
        has_context = Record.new(zone, 'a', data)
        self.assertTrue(has_context.context)
        self.assertTrue(has_context.copy().context)

    def test_root_ns(self):
        zone = Zone('unit.tests.', [])

        a = ARecord(zone, 'a', {'ttl': 42, 'value': '1.1.1.1'})
        zone.add_record(a)
        # No root NS yet
        self.assertFalse(zone.root_ns)

        non_root_ns = NsRecord(
            zone,
            'sub',
            {'ttl': 42, 'values': ('ns1.unit.tests.', 'ns2.unit.tests.')},
        )
        zone.add_record(non_root_ns)
        # No root NS yet b/c this was a sub
        self.assertFalse(zone.root_ns)

        root_ns = NsRecord(
            zone,
            '',
            {'ttl': 42, 'values': ('ns3.unit.tests.', 'ns4.unit.tests.')},
        )
        zone.add_record(root_ns)
        # Now we have a root NS
        self.assertEqual(root_ns, zone.root_ns)

        # make a copy, it has a root_ns
        copy = zone.copy()
        self.assertEqual(root_ns, copy.root_ns)

        # remove the root NS from it and we don't
        copy.remove_record(root_ns)
        self.assertFalse(copy.root_ns)

        # original still does though
        self.assertEqual(root_ns, zone.root_ns)

        # remove the A, still has root NS
        zone.remove_record(a)
        self.assertEqual(root_ns, zone.root_ns)

        # remove the sub NS, still has root NS
        zone.remove_record(non_root_ns)
        self.assertEqual(root_ns, zone.root_ns)

        # finally remove the root NS, no more
        zone.remove_record(root_ns)
        self.assertFalse(zone.root_ns)


class TestZoneMergers(TestCase):
    def _caa(self, zone, name, values):
        return Record.new(
            zone, name, {'ttl': 300, 'type': 'CAA', 'values': values}
        )

    def _txt(self, zone, name, values):
        return Record.new(
            zone, name, {'ttl': 300, 'type': 'TXT', 'values': values}
        )

    def test_no_mergers_raises(self):
        # default (no mergers) behaves exactly as before: duplicates raise
        zone = Zone('unit.tests.', [])
        zone.add_record(
            self._caa(
                zone, 'caa', [{'flags': 0, 'tag': 'issue', 'value': 'a.com'}]
            )
        )
        with self.assertRaises(DuplicateRecordException):
            zone.add_record(
                self._caa(
                    zone,
                    'caa',
                    [{'flags': 0, 'tag': 'issue', 'value': 'b.com'}],
                )
            )

    def test_caa_merge(self):
        zone = Zone('unit.tests.', [], mergers=[CaaMerger()])
        zone.add_record(
            self._caa(
                zone,
                'caa',
                [{'flags': 0, 'tag': 'issue', 'value': 'letsencrypt.org'}],
            )
        )
        # a disjoint tag still merges into the same record
        zone.add_record(
            self._caa(
                zone, 'caa', [{'flags': 0, 'tag': 'issuewild', 'value': ''}]
            )
        )

        caa = next(
            r for r in zone.records if r._type == 'CAA' and r.name == 'caa'
        )
        self.assertEqual(
            sorted((v.tag, v.value) for v in caa.values),
            [('issue', 'letsencrypt.org'), ('issuewild', '')],
        )

    def test_caa_subset_raises(self):
        # incoming fully present in existing -> nothing to merge -> raise
        zone = Zone('unit.tests.', [], mergers=[CaaMerger()])
        zone.add_record(
            self._caa(
                zone, 'caa', [{'flags': 0, 'tag': 'issue', 'value': 'a.com'}]
            )
        )
        with self.assertRaises(DuplicateRecordException):
            zone.add_record(
                self._caa(
                    zone,
                    'caa',
                    [{'flags': 0, 'tag': 'issue', 'value': 'a.com'}],
                )
            )

    def test_txt_merge(self):
        zone = Zone('unit.tests.', [], mergers=[TxtMerger()])
        zone.add_record(self._txt(zone, 'txt', ['foo']))
        zone.add_record(self._txt(zone, 'txt', ['bar']))

        txt = next(
            r for r in zone.records if r._type == 'TXT' and r.name == 'txt'
        )
        self.assertEqual(['bar', 'foo'], sorted(str(v) for v in txt.values))

    def test_merger_ignores_other_type(self):
        # a CAA merger must not merge TXT records -> duplicate raises
        zone = Zone('unit.tests.', [], mergers=[CaaMerger()])
        zone.add_record(self._txt(zone, 'txt', ['foo']))
        with self.assertRaises(DuplicateRecordException):
            zone.add_record(self._txt(zone, 'txt', ['bar']))

    def test_copy_preserves_mergers(self):
        zone = Zone('unit.tests.', [], mergers=[CaaMerger(), TxtMerger()])
        copy = zone.copy()
        self.assertEqual(['caa', 'txt'], sorted(m.id for m in copy.mergers))

    def test_dnssec_default(self):
        zone = Zone('unit.tests.', [])
        self.assertEqual({}, zone.dnssec)
        self.assertIsNone(zone.dnssec.get('enabled'))

    def test_dnssec_copied(self):
        dnssec = {'enabled': True}
        zone = Zone('unit.tests.', [], dnssec=dnssec)
        self.assertEqual({'enabled': True}, zone.dnssec)
        self.assertIsNot(dnssec, zone.dnssec)
        # mutating the caller's dict doesn't change the zone
        dnssec['enabled'] = False
        self.assertEqual({'enabled': True}, zone.dnssec)

    def test_copy_preserves_dnssec(self):
        zone = Zone('unit.tests.', [], dnssec={'enabled': False})
        copy = zone.copy()
        self.assertEqual({'enabled': False}, copy.dnssec)
        # the copy has its own dict
        self.assertIsNot(zone.dnssec, copy.dnssec)
        copy.dnssec['enabled'] = True
        self.assertEqual({'enabled': False}, zone.dnssec)

    def test_dnssec_targets_not_shared(self):
        dnssec = {'enabled': True, 'targets': ['signer']}
        zone = Zone('unit.tests.', [], dnssec=dnssec)
        # the zone has its own targets list, not the caller's
        dnssec['targets'].append('caller')
        self.assertEqual(['signer'], zone.dnssec['targets'])

        # and so does a copy, not the source zone's
        copy = zone.copy()
        self.assertEqual({'enabled': True, 'targets': ['signer']}, copy.dnssec)
        self.assertIsNot(zone.dnssec['targets'], copy.dnssec['targets'])
        copy.dnssec['targets'].append('other')
        self.assertEqual(['signer'], zone.dnssec['targets'])
        self.assertEqual(['signer', 'caller'], dnssec['targets'])

    def test_caa_merge_with_best_practice_validators(self):
        # reproduces https://github.com/octodns/octodns/pull/1464 as
        # reported: a shared "forbid-all" CAA snippet (issue+issuewild)
        # plus a per-zone CAA record (issue only), merged, with
        # `strict`+`best-practice` record and zone validators enabled.
        #
        # Before the fix, the "issue only" record failed record-level
        # validation via CaaValueBestPracticeValidator before it ever
        # reached the merger, even though the merged RRset (once combined
        # with the "forbid-all" record) does have an explicit issuewild.
        with validators_snapshot(), zone_validators_snapshot():
            Record.enable_validators(['strict', 'best-practice'])
            Zone.enable_zone_validators(['strict', 'best-practice'])

            zone = Zone('example.net.', [], mergers=[CaaMerger()])

            # shared snippet: issue + issuewild, both prohibited
            forbid_all = self._caa(
                zone,
                '',
                [
                    {'flags': 0, 'tag': 'issue', 'value': ';'},
                    {'flags': 0, 'tag': 'issuewild', 'value': ';'},
                ],
            )
            # per-zone record: issue only. Standalone this would have
            # failed CaaValueBestPracticeValidator at Record.new time.
            per_zone = self._caa(
                zone, '', [{'flags': 0, 'tag': 'issue', 'value': 'ca2.com'}]
            )

            zone.add_record(forbid_all)
            zone.add_record(per_zone)

            # the merged whole is checked by CaaZoneValidator instead, and
            # passes since issuewild is present
            zone.validate()

            caa = next(r for r in zone.records if r._type == 'CAA')
            self.assertEqual(
                sorted((v.tag, v.value) for v in caa.values),
                [('issue', ';'), ('issue', 'ca2.com'), ('issuewild', ';')],
            )

    def test_caa_merge_still_fails_without_issuewild(self):
        # same as above, but no source ever supplies issuewild -> the zone
        # validator (not the record validator) is what now catches it
        with validators_snapshot(), zone_validators_snapshot():
            Record.enable_validators(['strict', 'best-practice'])
            Zone.enable_zone_validators(['strict', 'best-practice'])

            zone = Zone('example.net.', [], mergers=[CaaMerger()])
            zone.add_record(
                self._caa(
                    zone, '', [{'flags': 0, 'tag': 'issue', 'value': 'a.com'}]
                )
            )
            zone.add_record(
                self._caa(
                    zone, '', [{'flags': 0, 'tag': 'issue', 'value': 'b.com'}]
                )
            )

            with self.assertRaises(ValidationError) as ctx:
                zone.validate()
            self.assertIn('caa-best-practices', str(ctx.exception))


class TestZoneValidatorsConfig(TestCase):
    def test_defaults(self):
        zone = Zone('unit.tests.', [])
        self.assertEqual({}, zone.validators_config)
        self.assertEqual({}, zone.disabled_record_validators)
        self.assertEqual(frozenset(), zone.disabled_zone_validators)

    def test_disabled_record_validators(self):
        zone = Zone(
            'unit.tests.',
            [],
            validators={
                'record': {
                    'disable_validators': {
                        'MX': ['mx-value'],
                        '*': ['healthcheck'],
                    }
                }
            },
        )
        self.assertEqual(
            {'MX': frozenset({'mx-value'}), '*': frozenset({'healthcheck'})},
            zone.disabled_record_validators,
        )
        self.assertEqual(frozenset(), zone.disabled_zone_validators)

    def test_disabled_zone_validators(self):
        zone = Zone(
            'unit.tests.',
            [],
            validators={'zone': {'disable_validators': ['dname-coexistence']}},
        )
        self.assertEqual(
            frozenset({'dname-coexistence'}), zone.disabled_zone_validators
        )
        self.assertEqual({}, zone.disabled_record_validators)

    def test_bridge_record_validator_rejected(self):
        with self.assertRaises(ZoneException) as ctx:
            Zone(
                'unit.tests.',
                [],
                validators={
                    'record': {'disable_validators': {'MX': ['_values-type']}}
                },
            )
        self.assertIn(
            'Cannot disable bridge validator "_values-type"', str(ctx.exception)
        )
        self.assertIn('unit.tests.', str(ctx.exception))

    def test_bridge_zone_validator_rejected(self):
        with self.assertRaises(ZoneException) as ctx:
            Zone(
                'unit.tests.',
                [],
                validators={'zone': {'disable_validators': ['_internal']}},
            )
        self.assertIn(
            'Cannot disable bridge zone validator "_internal"',
            str(ctx.exception),
        )
        self.assertIn('unit.tests.', str(ctx.exception))

    def test_copy_propagates_validators_config(self):
        zone = Zone(
            'unit.tests.',
            [],
            validators={
                'record': {'disable_validators': {'MX': ['mx-value']}},
                'zone': {'disable_validators': ['dname-coexistence']},
            },
        )
        copy = zone.copy()
        self.assertEqual(zone.validators_config, copy.validators_config)
        self.assertEqual(
            zone.disabled_record_validators, copy.disabled_record_validators
        )
        self.assertEqual(
            zone.disabled_zone_validators, copy.disabled_zone_validators
        )


class TestZoneGet(TestCase):
    def test_get_all_at_name(self):
        zone = Zone('unit.tests.', [])
        a = ARecord(zone, 'www', {'ttl': 300, 'value': '1.2.3.4'})
        zone.add_record(a)
        self.assertEqual({a}, zone.get('www'))

    def test_get_filtered_by_type(self):
        zone = Zone('unit.tests.', [])
        a = ARecord(zone, 'host', {'ttl': 300, 'value': '1.2.3.4'})
        zone.add_record(a)
        self.assertEqual({a}, zone.get('host', type='A'))
        self.assertEqual(set(), zone.get('host', type='MX'))

    def test_get_multiple_types_at_same_name(self):
        zone = Zone('unit.tests.', [])
        a = ARecord(zone, 'host', {'ttl': 300, 'value': '1.2.3.4'})
        mx = MxRecord(
            zone,
            'host',
            {
                'ttl': 300,
                'values': [{'preference': 10, 'exchange': 'mail.unit.tests.'}],
            },
        )
        zone.add_record(a)
        zone.add_record(mx)
        self.assertEqual({a, mx}, zone.get('host'))
        self.assertEqual({a}, zone.get('host', type='A'))
        self.assertEqual({mx}, zone.get('host', type='MX'))

    def test_get_missing_name(self):
        zone = Zone('unit.tests.', [])
        self.assertEqual(set(), zone.get('nonexistent'))
        self.assertEqual(set(), zone.get('nonexistent', type='A'))

    def test_get_apex(self):
        zone = Zone('unit.tests.', [])
        ns = NsRecord(
            zone,
            '',
            {'ttl': 300, 'values': ['ns1.unit.tests.', 'ns2.unit.tests.']},
        )
        zone.add_record(ns, replace=True)
        self.assertIn(ns, zone.get(''))
        self.assertIn(ns, zone.get('', type='NS'))
        self.assertEqual(set(), zone.get('', type='MX'))

    def test_get_on_shallow_copy(self):
        zone = Zone('unit.tests.', [])
        a = ARecord(zone, 'www', {'ttl': 300, 'value': '5.6.7.8'})
        zone.add_record(a)
        copy = zone.copy()
        self.assertIsNotNone(copy._origin)
        self.assertEqual({a}, copy.get('www', type='A'))
