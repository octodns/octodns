#
#
#

from unittest import TestCase

from helpers import PlannableProvider, zone_validators_snapshot

from octodns.processor.ownership import OwnershipException, OwnershipProcessor
from octodns.provider.plan import Plan
from octodns.record import Delete, Record, Update, ValueMixin
from octodns.zone import DuplicateRecordException, Zone
from octodns.zone.exception import ValidationError

zone = Zone('unit.tests.', [])
records = {}
for record in [
    Record.new(
        zone, '', {'ttl': 30, 'type': 'A', 'values': ['1.2.3.4', '5.6.7.8']}
    ),
    Record.new(zone, 'the-a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}),
    Record.new(zone, 'the-aaaa', {'ttl': 30, 'type': 'AAAA', 'value': '::1'}),
    Record.new(
        zone, 'the-txt', {'ttl': 30, 'type': 'TXT', 'value': 'Hello World!'}
    ),
    Record.new(zone, '*', {'ttl': 30, 'type': 'A', 'value': '4.3.2.1'}),
]:
    records[record.name] = record
    zone.add_record(record)


class MixedCaseValue(str):
    @classmethod
    def parse_rdata_text(cls, value):
        return value

    @classmethod
    def validate(cls, data, _type):
        return []

    @classmethod
    def process(cls, value):
        return MixedCaseValue(value)

    @property
    def rdata_text(self):
        return self


class MixedCase(ValueMixin, Record):
    # Provider-specific types are not required to be upper case, e.g.
    # octodns-route53's Route53Provider/ALIAS
    _type = 'Provider/MiXeD'
    _value_type = MixedCaseValue


Record.register_type(MixedCase, 'Provider/MiXeD')


class TestOwnershipProcessor(TestCase):
    def test_process_source_zone(self):
        ownership = OwnershipProcessor('ownership')

        got = ownership.process_source_zone(zone.copy(), None)
        self.assertEqual(
            [
                '',
                '*',
                '_owner.a',
                '_owner.a._wildcard',
                '_owner.a.the-a',
                '_owner.aaaa.the-aaaa',
                '_owner.txt.the-txt',
                'the-a',
                'the-aaaa',
                'the-txt',
            ],
            sorted([r.name for r in got.records]),
        )

        found = False
        for record in got.records:
            if record.name.startswith(ownership.txt_name):
                self.assertEqual([ownership.txt_value], record.values)
                # test _is_ownership while we're in here
                self.assertTrue(ownership._is_ownership(record))
                # default ttl value
                self.assertEqual(60, record.ttl)
                found = True
            else:
                self.assertFalse(ownership._is_ownership(record))
        self.assertTrue(found)

        # change the ttl from the default
        ownership.txt_ttl = 300
        got = ownership.process_source_zone(zone.copy(), None)
        record = next(
            r for r in got.records if r.name.startswith(ownership.txt_name)
        )
        self.assertEqual(300, record.ttl)

    def test_process_plan(self):
        ownership = OwnershipProcessor('ownership')
        provider = PlannableProvider('helper')

        # No plan, is a quick noop
        self.assertFalse(ownership.process_plan(None, None, None))

        # Nothing exists create both records and ownership
        ownership_added = ownership.process_source_zone(zone.copy(), None)
        plan = provider.plan(ownership_added)
        self.assertTrue(plan)
        # Double the number of records
        self.assertEqual(len(records) * 2, len(plan.changes))
        # Now process the plan, shouldn't make any changes, we're creating
        # everything
        got = ownership.process_plan(plan, None, None)
        self.assertTrue(got)
        self.assertEqual(len(records) * 2, len(got.changes))

        # Something extra exists and doesn't have ownership TXT, leave it
        # alone, we don't own it.
        extra_a = Record.new(
            zone, 'extra-a', {'ttl': 30, 'type': 'A', 'value': '4.4.4.4'}
        )
        plan.existing.add_record(extra_a)
        # If we'd done a "real" plan we'd have a delete for the extra thing.
        plan.changes.append(Delete(extra_a))
        # Process the plan, shouldn't make any changes since the extra bit is
        # something we don't own
        got = ownership.process_plan(plan, None, None)
        self.assertTrue(got)
        self.assertEqual(len(records) * 2, len(got.changes))

        # Something extra exists and does have an ownership record so we will
        # delete it...
        copy = Zone('unit.tests.', [])
        for record in records.values():
            if record.name != 'the-a':
                copy.add_record(record)
        # New ownership, without the `the-a`
        ownership_added = ownership.process_source_zone(copy, None)
        self.assertEqual(len(records) * 2 - 2, len(ownership_added.records))
        plan = provider.plan(ownership_added)
        # Fake the extra existing by adding the record, its ownership, and the
        # two delete changes.
        the_a = records['the-a']
        plan.existing.add_record(the_a)
        name = f'{ownership.txt_name}.a.the-a'
        the_a_ownership = Record.new(
            zone, name, {'ttl': 30, 'type': 'TXT', 'value': ownership.txt_value}
        )
        plan.existing.add_record(the_a_ownership)
        plan.changes.append(Delete(the_a))
        plan.changes.append(Delete(the_a_ownership))
        # Finally process the plan, should be a noop and we should get the same
        # plan out, meaning the planned deletes were allowed to happen.
        got = ownership.process_plan(plan, None, None)
        self.assertTrue(got)
        self.assertEqual(plan, got)
        self.assertEqual(len(plan.changes), len(got.changes))

    def test_remove_last_change(self):
        ownership = OwnershipProcessor('ownership')

        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '4.4.4.4'}
        )

        existing = Zone('unit.tests.', [])
        existing.add_record(record)
        desired = Zone('unit.tests.', [])

        change = Delete(record)

        plan = Plan(
            existing=existing, desired=desired, changes=[change], exists=True
        )
        self.assertEqual(1, len(plan.changes))
        plan = ownership.process_plan(plan, None, None)
        self.assertFalse(plan)

    def test_process_plan_meta(self):
        ownership = OwnershipProcessor('ownership')
        dnssec = {'state': {}, 'enabled': True, 'operations': ['enable']}
        core = {'dnssec': dnssec}
        mixed = {'dnssec': dnssec, 'tier': 'gold'}
        provider = {'tier': 'gold'}

        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '4.4.4.4'}
        )
        existing = Zone('unit.tests.', [])
        existing.add_record(record)
        # core only plans DNSSEC operations when the zone configures it
        desired = Zone('unit.tests.', [], dnssec={'enabled': True})
        unconfigured = Zone('unit.tests.', [])

        # the only change is filtered out, but the plan has core DNSSEC
        # operations, so it's kept without record changes
        plan = Plan(
            existing,
            desired,
            [Delete(record)],
            True,
            update_pcent_threshold=0.5,
            delete_pcent_threshold=0.6,
            meta=core,
        )
        got = ownership.process_plan(plan, None, None)
        self.assertTrue(got)
        self.assertEqual([], got.changes)
        self.assertEqual(core, got.meta)
        self.assertIs(existing, got.existing)
        self.assertIs(desired, got.desired)
        self.assertTrue(got.exists)
        self.assertEqual(0.5, got.update_pcent_threshold)
        self.assertEqual(0.6, got.delete_pcent_threshold)

        # mixed meta keeps only the dnssec key
        plan = Plan(existing, desired, [Delete(record)], True, meta=mixed)
        got = ownership.process_plan(plan, None, None)
        self.assertEqual([], got.changes)
        self.assertEqual(core, got.meta)

        # provider-only meta doesn't keep the plan, as before
        plan = Plan(existing, desired, [Delete(record)], True, meta=provider)
        self.assertIsNone(ownership.process_plan(plan, None, None))
        # nor does a provider's own dnssec meta when the zone doesn't
        # configure it
        plan = Plan(existing, unconfigured, [Delete(record)], True, meta=mixed)
        self.assertIsNone(ownership.process_plan(plan, None, None))

        # no record changes at all, core meta only
        plan = Plan(existing, desired, [], True, meta=core)
        got = ownership.process_plan(plan, None, None)
        self.assertTrue(got)
        self.assertEqual([], got.changes)
        self.assertEqual(core, got.meta)
        # no record changes, mixed meta is narrowed to the dnssec key
        plan = Plan(existing, desired, [], True, meta=mixed)
        got = ownership.process_plan(plan, None, None)
        self.assertIsNot(plan, got)
        self.assertEqual([], got.changes)
        self.assertEqual(core, got.meta)
        # no record changes, provider-only meta is dropped
        plan = Plan(existing, desired, [], True, meta=provider)
        self.assertIsNone(ownership.process_plan(plan, None, None))

        # some changes filtered out, the rebuilt plan keeps only the dnssec
        # key
        owned = ownership.process_source_zone(zone.copy(), None)
        plan = PlannableProvider('helper').plan(owned)
        # as if the zone configured DNSSEC
        plan.desired.dnssec = {'enabled': True}
        plan.changes.append(Delete(record))
        plan.meta = mixed
        got = ownership.process_plan(plan, None, None)
        self.assertIsNot(plan, got)
        self.assertEqual(len(records) * 2, len(got.changes))
        self.assertEqual(core, got.meta)
        # and without any core meta the rebuilt plan has none, as before
        plan.meta = provider
        got = ownership.process_plan(plan, None, None)
        self.assertIsNot(plan, got)
        self.assertEqual(len(records) * 2, len(got.changes))
        self.assertIsNone(got.meta)

        # nothing filtered out, the plan is returned untouched, meta and all
        plan = PlannableProvider('helper').plan(owned)
        plan.meta = mixed
        self.assertIs(plan, ownership.process_plan(plan, None, None))
        self.assertEqual(mixed, plan.meta)

    def test_should_replace(self):
        ownership = OwnershipProcessor('ownership')
        self.assertFalse(ownership.should_replace)

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '4.4.4.4'}
        )
        zone.add_record(record)

        got = ownership.process_source_zone(zone.copy(), None)
        self.assertEqual(
            ['_owner.a.a', 'a'], sorted([r.name for r in got.records])
        )

        # will fail w/a duplicate
        with self.assertRaises(DuplicateRecordException):
            ownership.process_source_zone(got.copy(), None)

        # enable should_replace, will replace instead of failing
        ownership.should_replace = True
        got = ownership.process_source_zone(got.copy(), None)
        # same expected result
        self.assertEqual(
            ['_owner.a.a', 'a'], sorted([r.name for r in got.records])
        )

    def test_allow_takeover(self):
        ownership = OwnershipProcessor('ownership')
        # disallowed by default
        self.assertFalse(ownership.allow_takeover)

        provider = PlannableProvider('helper')

        # `the-a` is managed by us (and thus has its ownership marker in
        # plan.desired), but a foreign ownership record for it already
        # exists in plan.existing
        ownership_added = ownership.process_source_zone(zone.copy(), None)
        plan = provider.plan(ownership_added)

        the_a = records['the-a']
        plan.existing.add_record(the_a)
        foreign_ownership = Record.new(
            zone,
            f'{ownership.txt_name}.a.the-a',
            {'ttl': 30, 'type': 'TXT', 'value': 'someone-else'},
        )
        plan.existing.add_record(foreign_ownership)

        with self.assertRaises(OwnershipException) as ctx:
            ownership.process_plan(plan, None, None)
        self.assertIn('the-a', str(ctx.exception))
        self.assertIn('someone-else', str(ctx.exception))

        # opting in restores the old, silent takeover behavior
        ownership.allow_takeover = True
        got = ownership.process_plan(plan, None, None)
        self.assertTrue(got)

        # a foreign ownership record for something we don't manage is left
        # alone and does not raise, regardless of allow_takeover
        ownership.allow_takeover = False
        plan = provider.plan(ownership_added)
        foreign_unmanaged = Record.new(
            zone,
            f'{ownership.txt_name}.a.extra-a',
            {'ttl': 30, 'type': 'TXT', 'value': 'someone-else'},
        )
        plan.existing.add_record(foreign_unmanaged)
        got = ownership.process_plan(plan, None, None)
        self.assertTrue(got)

    def test_txt_name_is_not_a_marker(self):
        # TXT records that only start with txt_name aren't ownership markers,
        # they don't say what type or name they'd be for
        ownership = OwnershipProcessor('ownership')
        provider = PlannableProvider('helper')
        ownership_added = ownership.process_source_zone(zone.copy(), None)
        plan = provider.plan(ownership_added)
        for name in ('_owner', '_owner-contact'):
            plan.existing.add_record(
                Record.new(
                    zone, name, {'ttl': 30, 'type': 'TXT', 'value': 'dns team'}
                )
            )
        got = ownership.process_plan(plan, None, None)
        self.assertEqual(plan, got)
        self.assertEqual(len(records) * 2, len(got.changes))

    def test_txt_name_with_dot(self):
        ownership = OwnershipProcessor('ownership', txt_name='_owner.octodns')
        provider = PlannableProvider('helper')
        ownership_added = ownership.process_source_zone(zone.copy(), None)
        self.assertEqual(
            {
                '_owner.octodns.a',
                '_owner.octodns.a.the-a',
                '_owner.octodns.aaaa.the-aaaa',
                '_owner.octodns.txt.the-txt',
                '_owner.octodns.a._wildcard',
            },
            {r.name for r in ownership_added.records if r.name not in records},
        )
        plan = provider.plan(ownership_added)
        # both the records and their ownership markers are created
        got = ownership.process_plan(plan, None, None)
        self.assertEqual(len(records) * 2, len(got.changes))

    def test_process_plan_mixed_case_type(self):
        # Record names are lower cased, so the ownership TXT for a
        # provider-specific type records that type in lower case. The plan
        # filter has to account for that or changes to those records are
        # silently dropped even though we own them.
        ownership = OwnershipProcessor('ownership')

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            'mixed',
            {'ttl': 30, 'type': 'Provider/MiXeD', 'value': 'before'},
        )
        updated = Record.new(
            zone,
            'mixed',
            {'ttl': 30, 'type': 'Provider/MiXeD', 'value': 'after'},
        )

        marker = Record.new(
            zone,
            f'{ownership.txt_name}.provider/mixed.mixed',
            {'ttl': 60, 'type': 'TXT', 'value': ownership.txt_value},
            lenient=True,
        )
        # the marker name is lower cased on the way in
        self.assertEqual(
            f'{ownership.txt_name}.provider/mixed.mixed', marker.name
        )

        existing = Zone(zone.name, [])
        desired = Zone(zone.name, [])
        for zone_, value in ((existing, record), (desired, updated)):
            zone_.add_record(value, lenient=True)
            zone_.add_record(marker, lenient=True)

        change = Update(record, updated)
        plan = Plan(existing, desired, [change], True)

        got = ownership.process_plan(plan, None, None)
        self.assertTrue(got)
        self.assertEqual([change], got.changes)

        # an unowned record of the same type is still left alone
        unowned = Record.new(
            zone,
            'unowned',
            {'ttl': 30, 'type': 'Provider/MiXeD', 'value': 'before'},
        )
        existing = Zone(zone.name, [])
        existing.add_record(unowned, lenient=True)
        plan = Plan(existing, Zone(zone.name, []), [Delete(unowned)], True)
        self.assertFalse(ownership.process_plan(plan, None, None))


class TestOwnershipDelegations(TestCase):
    def _zone(self):
        zone = Zone('unit.tests.', [])
        for name, data in (
            ('', {'type': 'NS', 'values': ['ns1.other.tests.']}),
            ('sub', {'type': 'NS', 'values': ['ns1.sub.unit.tests.']}),
            ('ns1.sub', {'type': 'A', 'value': '1.2.3.4'}),
            (
                'sub',
                {
                    'type': 'DS',
                    'value': {
                        'key_tag': 1,
                        'algorithm': 8,
                        'digest_type': 2,
                        'digest': 'aa' * 32,
                    },
                },
            ),
            ('www', {'type': 'A', 'value': '1.2.3.5'}),
        ):
            data['ttl'] = 300
            zone.add_record(Record.new(zone, name, data))
        return zone

    def _by_name(self, zone):
        return {r.name: r for r in zone.records}

    def test_ownership_records_are_lenient(self):
        zone = self._zone()
        OwnershipProcessor('owner').process_source_zone(zone, [])
        by_name = self._by_name(zone)

        for name in (
            '_owner.ns.sub',
            '_owner.ds.sub',
            '_owner.a.ns1.sub',
            '_owner.a.www',
            '_owner.ns',
        ):
            self.assertTrue(by_name[name].lenient, name)

    def test_configured_sub_zone(self):
        # the ownership record for the delegation is under the configured
        # sub-zone, record-level lenient allows it to be added
        zone = Zone('unit.tests.', ['sub'])
        zone.add_record(
            Record.new(
                zone,
                'sub',
                {'type': 'NS', 'ttl': 300, 'values': ['ns1.other.tests.']},
            )
        )
        OwnershipProcessor('owner').process_source_zone(zone, [])
        self.assertTrue(self._by_name(zone)['_owner.ns.sub'].lenient)

    def test_strict_validation(self):
        zone = self._zone()
        OwnershipProcessor('owner').process_source_zone(zone, [])

        with zone_validators_snapshot():
            Zone.enable_zone_validators({'strict'})
            with self.assertLogs('Zone', level='WARNING') as logs:
                zone.validate()
            self.assertTrue(any('_owner.ns.sub' in m for m in logs.output))

            zone.add_record(
                Record.new(
                    zone,
                    'www.sub',
                    {'type': 'A', 'ttl': 300, 'value': '1.2.3.6'},
                )
            )
            with self.assertRaises(ValidationError) as ctx:
                zone.validate()
            self.assertIn('www.sub.unit.tests.', str(ctx.exception))

    def test_alias_zone(self):
        # no in-bailiwick glue here, it would be (accurately) flagged in the
        # alias zone, see the docs
        zone = Zone('unit.tests.', [])
        for name, data in (
            ('sub', {'type': 'NS', 'values': ['ns1.other.tests.']}),
            ('www', {'type': 'A', 'value': '1.2.3.5'}),
        ):
            data['ttl'] = 300
            zone.add_record(Record.new(zone, name, data))
        OwnershipProcessor('owner').process_source_zone(zone, [])

        # same as Manager._populate_and_plan's alias handling
        alias = Zone('alias.tests.', [])
        for _, records in zone._records.items():
            for record in records:
                alias.add_record(record.copy(zone=alias), lenient=False)
        by_name = self._by_name(alias)
        self.assertTrue(by_name['_owner.ns.sub'].lenient)
        self.assertTrue(by_name['_owner.a.www'].lenient)

        with zone_validators_snapshot():
            Zone.enable_zone_validators({'strict'})
            with self.assertLogs('Zone', level='WARNING') as logs:
                alias.validate()
            self.assertTrue(any('_owner.ns.sub' in m for m in logs.output))
