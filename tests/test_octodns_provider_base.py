#
#
#

from copy import deepcopy
from itertools import product
from json import dumps, loads
from logging import getLogger
from pprint import pformat
from unittest import TestCase
from unittest.mock import MagicMock, call

from helpers import DnssecProvider

from octodns.processor.base import BaseProcessor
from octodns.provider import ProviderException, SupportsException
from octodns.provider.base import BaseProvider, DnssecKeyState, DnssecOperation
from octodns.provider.plan import Plan, UnsafePlan
from octodns.record import Create, Delete, Record, Update
from octodns.record.dnskey import DnskeyValue
from octodns.record.ds import DsValue
from octodns.zone import Zone


class HelperProvider(BaseProvider):
    log = getLogger('HelperProvider')

    SUPPORTS = set(('A', 'NS', 'PTR'))
    SUPPORTS_MULTIVALUE_PTR = False
    SUPPORTS_DYNAMIC = False

    id = 'test'
    strict_supports = False

    def __init__(
        self,
        extra_changes=[],
        apply_disabled=False,
        include_change_callback=None,
        root_ns_warnings=True,
    ):
        self.__extra_changes = extra_changes
        self.apply_disabled = apply_disabled
        self.include_change_callback = include_change_callback
        self.update_pcent_threshold = Plan.MAX_SAFE_UPDATE_PCENT
        self.delete_pcent_threshold = Plan.MAX_SAFE_DELETE_PCENT
        self.root_ns_warnings = root_ns_warnings

    def populate(self, zone, target=False, lenient=False):
        return True

    def _include_change(self, change):
        return not self.include_change_callback or self.include_change_callback(
            change
        )

    def _extra_changes(self, **kwargs):
        return self.__extra_changes

    def _apply(self, plan):
        pass


class TrickyProcessor(BaseProcessor):
    def __init__(self, name, add_during_process_target_zone):
        super().__init__(name)
        self.add_during_process_target_zone = add_during_process_target_zone
        self.reset()

    def reset(self):
        self.existing = None
        self.target = None
        self.called_lenient = False

    def process_target_zone(self, existing, target, lenient=False):
        self.existing = existing
        self.target = target
        self.called_lenient = lenient

        new = existing.copy()
        for record in existing.records:
            new.add_record(record, replace=True)
        for record in self.add_during_process_target_zone:
            new.add_record(record, replace=True)
        return new


class TestBaseProvider(TestCase):
    def test_base_provider(self):
        with self.assertRaises(NotImplementedError) as ctx:
            BaseProvider('base')
        self.assertEqual(
            'Abstract base class, log property missing', str(ctx.exception)
        )

        class HasLog(BaseProvider):
            log = getLogger('HasLog')

        with self.assertRaises(NotImplementedError) as ctx:
            HasLog('haslog')
        self.assertEqual(
            'Abstract base class, SUPPORTS_GEO property missing',
            str(ctx.exception),
        )

        class HasSupportsGeo(HasLog):
            SUPPORTS_GEO = False

        zone = Zone('unit.tests.', ['sub'])
        with self.assertRaises(NotImplementedError) as ctx:
            HasSupportsGeo('hassupportsgeo').populate(zone)
        self.assertEqual(
            'Abstract base class, SUPPORTS property missing', str(ctx.exception)
        )

        class HasSupports(HasSupportsGeo):
            SUPPORTS = set(('A',))

        with self.assertRaises(NotImplementedError) as ctx:
            HasSupports('hassupports').populate(zone)
        self.assertEqual(
            'Abstract base class, populate method missing', str(ctx.exception)
        )

        # SUPPORTS_DYNAMIC has a default/fallback
        self.assertFalse(HasSupports('hassupports').SUPPORTS_DYNAMIC)

        # But can be overridden
        class HasSupportsDyanmic(HasSupports):
            SUPPORTS_DYNAMIC = True

        self.assertTrue(
            HasSupportsDyanmic('hassupportsdynamic').SUPPORTS_DYNAMIC
        )

        class HasPopulate(HasSupports):
            def populate(self, zone, target=False, lenient=False):
                zone.add_record(
                    Record.new(
                        zone, '', {'ttl': 60, 'type': 'A', 'value': '2.3.4.5'}
                    ),
                    lenient=lenient,
                )
                zone.add_record(
                    Record.new(
                        zone,
                        'going',
                        {'ttl': 60, 'type': 'A', 'value': '3.4.5.6'},
                    ),
                    lenient=lenient,
                )
                zone.add_record(
                    Record.new(
                        zone,
                        'foo.sub',
                        {'ttl': 61, 'type': 'A', 'value': '4.5.6.7'},
                    ),
                    lenient=lenient,
                )

        zone.add_record(
            Record.new(zone, '', {'ttl': 60, 'type': 'A', 'value': '1.2.3.4'})
        )

        self.assertTrue(
            HasSupports('hassupportsgeo').supports(list(zone.records)[0])
        )

        plan = HasPopulate('haspopulate').plan(zone)
        self.assertEqual(3, len(plan.changes))

        with self.assertRaises(NotImplementedError) as ctx:
            HasPopulate('haspopulate').apply(plan)
        self.assertEqual(
            'Abstract base class, _apply method missing', str(ctx.exception)
        )

    def test_plan(self):
        ignored = Zone('unit.tests.', [])

        # No change, thus no plan
        provider = HelperProvider([])
        self.assertEqual(None, provider.plan(ignored))

        record = Record.new(
            ignored, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        provider = HelperProvider([Create(record)])
        plan = provider.plan(ignored)
        self.assertTrue(plan)
        self.assertEqual(1, len(plan.changes))
        self.assertIsNone(plan.meta)

    def test_plan_existing_zone_inherits_validators_config(self):
        # The `existing` zone built inside plan() must carry over the
        # `desired` zone's per-zone validators config, otherwise a
        # validator disabled for this zone via `desired` would still run
        # (and warn, since populate(existing, ...) is always lenient) when
        # populating the current/existing state.
        class CapturingProvider(HelperProvider):
            def populate(self, zone, target=False, lenient=False):
                self.captured_zone = zone
                return True

        desired = Zone(
            'unit.tests.',
            [],
            validators={
                'record': {'disable_validators': {'*': ['healthcheck']}}
            },
        )
        provider = CapturingProvider([])
        provider.plan(desired)

        self.assertEqual(
            desired.disabled_record_validators,
            provider.captured_zone.disabled_record_validators,
        )

    def test_plan_zone_thresholds(self):
        def add_records(zone, count, value='1.2.3.4'):
            for i in range(count):
                data = {'ttl': 60, 'type': 'A', 'value': value}
                zone.add_record(Record.new(zone, f'www{i}', data), replace=True)

        class PopulateProvider(HelperProvider):
            SUPPORTS_GEO = False

            def populate(self, zone, target=False, lenient=False):
                add_records(zone, 10)
                return True

        provider = PopulateProvider([])

        def plan_updates(count, **thresholds):
            desired = Zone('unit.tests.', [], **thresholds)
            add_records(desired, 10)
            add_records(desired, count, value='5.6.7.8')
            return provider.plan(desired)

        def plan_deletes(count, **thresholds):
            desired = Zone('unit.tests.', [], **thresholds)
            add_records(desired, 10 - count)
            return provider.plan(desired)

        for plan, name in (
            (plan_updates, 'update_pcent_threshold'),
            (plan_deletes, 'delete_pcent_threshold'),
        ):
            for threshold, allowed, expected in (
                # not set on the zone, the provider's 30% applies
                (None, 3, '40.00% is over 30.00%'),
                # tighter than the provider's
                (0.1, 1, '20.00% is over 10.00%'),
                # looser than the provider's
                (0.5, 5, '60.00% is over 50.00%'),
            ):
                thresholds = {name: threshold}
                plan(allowed, **thresholds).raise_if_unsafe()
                with self.assertRaises(UnsafePlan) as ctx:
                    plan(allowed + 1, **thresholds).raise_if_unsafe()
                self.assertIn(expected, str(ctx.exception))

            # 0 is a threshold too, nothing is allowed
            with self.assertRaises(UnsafePlan) as ctx:
                plan(1, **{name: 0}).raise_if_unsafe()
            self.assertIn('10.00% is over 0.00%', str(ctx.exception))

        # each one is independent, the provider's is used for the other
        plan = plan_updates(1, delete_pcent_threshold=0.1)
        self.assertEqual(0.3, plan.update_pcent_threshold)
        self.assertEqual(0.1, plan.delete_pcent_threshold)

    def test_plan_meta(self):
        class HasMetaProvider(HelperProvider):
            def _plan_meta(self, *args, **kwargs):
                return 42

        provider = HasMetaProvider([])
        ignored = Zone('unit.tests.', [])
        # we will get a plan even without any changes b/c there's a meta change
        plan = provider.plan(ignored)
        self.assertTrue(plan)
        self.assertEqual(42, plan.meta)

        # with a change we get meta & and change
        record = Record.new(
            ignored, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        provider = HasMetaProvider([Create(record)])
        plan = provider.plan(ignored)
        self.assertTrue(plan)
        self.assertEqual(1, len(plan.changes))
        self.assertEqual(42, plan.meta)

    def test_plan_with_process_desired_zone_kwarg_fallback(self):
        ignored = Zone('unit.tests.', [])

        class OldApiProvider(HelperProvider):
            def _process_desired_zone(self, desired):
                return desired

        # No change, thus no plan
        provider = OldApiProvider([])
        self.assertEqual(None, provider.plan(ignored))

        class OtherTypeErrorProvider(HelperProvider):
            def _process_desired_zone(self, desired, exists=False):
                raise TypeError('foo')

        provider = OtherTypeErrorProvider([])
        with self.assertRaises(TypeError) as ctx:
            provider.plan(ignored)
        self.assertEqual('foo', str(ctx.exception))

    def test_plan_with_unsupported_type(self):
        zone = Zone('unit.tests.', [])

        # supported
        supported = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        zone.add_record(supported)
        # not supported
        not_supported = Record.new(
            zone,
            'aaaa',
            {
                'ttl': 30,
                'type': 'AAAA',
                'value': '2601:644:500:e210:62f8:1dff:feb8:947a',
            },
        )
        zone.add_record(not_supported)
        provider = HelperProvider()
        plan = provider.plan(zone)
        self.assertTrue(plan)
        self.assertEqual(1, len(plan.changes))
        self.assertEqual(supported, plan.changes[0].new)

    def test_plan_with_processors(self):
        zone = Zone('unit.tests.', [])

        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        provider = HelperProvider()
        # Processor that adds a record to the zone, which planning will then
        # delete since it won't know anything about it
        tricky = TrickyProcessor('tricky', [record])
        plan = provider.plan(zone, processors=[tricky])
        self.assertTrue(plan)
        self.assertEqual(1, len(plan.changes))
        self.assertIsInstance(plan.changes[0], Delete)
        # Called processor stored its params
        self.assertTrue(tricky.existing)
        self.assertEqual(zone.name, tricky.existing.name)

        # Chain of processors happen one after the other
        other = Record.new(
            zone, 'b', {'ttl': 30, 'type': 'A', 'value': '5.6.7.8'}
        )
        # Another processor will add its record, thus 2 deletes
        another = TrickyProcessor('tricky', [other])
        plan = provider.plan(zone, processors=[tricky, another])
        self.assertTrue(plan)
        self.assertEqual(2, len(plan.changes))
        self.assertIsInstance(plan.changes[0], Delete)
        self.assertIsInstance(plan.changes[1], Delete)
        # 2nd processor stored its params, and we'll see the record the
        # first one added
        self.assertTrue(another.existing)
        self.assertEqual(zone.name, another.existing.name)
        self.assertEqual(1, len(another.existing.records))

    def test_plan_passes_lenient_to_processors(self):
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        zone.add_record(record)
        provider = HelperProvider()

        tricky = TrickyProcessor('tricky', [])

        # Without lenient
        tricky.reset()
        provider.plan(zone, processors=[tricky], lenient=False)
        self.assertFalse(tricky.called_lenient)

        # With lenient
        tricky.reset()
        provider.plan(zone, processors=[tricky], lenient=True)
        self.assertTrue(tricky.called_lenient)

    def test_plan_processor_lenient_fallback(self):
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        zone.add_record(record)
        provider = HelperProvider()

        # Processor that doesn't accept lenient in process_target_zone
        class NoLenientTargetProcessor(BaseProcessor):
            def process_target_zone(self, existing, target):
                return existing

        proc = NoLenientTargetProcessor('test')
        # Should fall back gracefully
        provider.plan(zone, processors=[proc], lenient=True)

        # Processor that doesn't accept lenient in
        # process_source_and_target_zones
        class NoLenientSATProcessor(BaseProcessor):
            def process_source_and_target_zones(
                self, desired, existing, target
            ):
                return desired, existing

        proc = NoLenientSATProcessor('test')
        # Should fall back gracefully
        provider.plan(zone, processors=[proc], lenient=True)

        # Processor that raises a different TypeError in process_target_zone
        class OtherTypeErrorTargetProcessor(BaseProcessor):
            def process_target_zone(self, existing, target, lenient=False):
                raise TypeError('something else')

        proc = OtherTypeErrorTargetProcessor('test')
        with self.assertRaises(TypeError) as ctx:
            provider.plan(zone, processors=[proc], lenient=True)
        self.assertEqual('something else', str(ctx.exception))

        # Processor that raises a different TypeError in
        # process_source_and_target_zones
        class OtherTypeErrorSATProcessor(BaseProcessor):
            def process_source_and_target_zones(
                self, desired, existing, target, lenient=False
            ):
                raise TypeError('something else')

        proc = OtherTypeErrorSATProcessor('test')
        with self.assertRaises(TypeError) as ctx:
            provider.plan(zone, processors=[proc], lenient=True)
        self.assertEqual('something else', str(ctx.exception))

    def test_plan_with_root_ns(self):
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, '', {'ttl': 30, 'type': 'NS', 'value': '1.2.3.4.'}
        )
        zone.add_record(record)

        # No root NS support, no change, thus no plan
        provider = HelperProvider()
        self.assertEqual(None, provider.plan(zone))

        # set Support root NS records, see the record
        provider.SUPPORTS_ROOT_NS = True
        plan = provider.plan(zone)
        self.assertTrue(plan)
        self.assertEqual(1, len(plan.changes))

    def test_apply(self):
        ignored = Zone('unit.tests.', [])

        record = Record.new(
            ignored, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        provider = HelperProvider([Create(record)], apply_disabled=True)
        plan = provider.plan(ignored)
        provider.apply(plan)

        provider.apply_disabled = False
        self.assertEqual(1, provider.apply(plan))

    def test_include_change(self):
        zone = Zone('unit.tests.', [])

        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        zone.add_record(record)
        provider = HelperProvider([], include_change_callback=lambda c: False)
        plan = provider.plan(zone)
        # We filtered out the only change
        self.assertFalse(plan)

    def test_plan_order_of_operations(self):
        class MockProvider(BaseProvider):
            log = getLogger('mock-provider')
            SUPPORTS = set(('A',))
            SUPPORTS_GEO = False

            def __init__(self):
                super().__init__('mock-provider')
                self.calls = []

            def populate(self, *args, **kwargs):
                self.calls.append('populate')

            def _process_desired_zone(self, *args, **kwargs):
                self.calls.append('_process_desired_zone')
                return super()._process_desired_zone(*args, **kwargs)

            def _process_existing_zone(self, *args, **kwargs):
                self.calls.append('_process_existing_zone')
                return super()._process_existing_zone(*args, **kwargs)

        provider = MockProvider()

        zone = Zone('unit.tests.', [])
        self.assertFalse(provider.plan(zone))
        # ensure the calls were made in the expected order, populate comes
        # first, then desired, then existing
        self.assertEqual(
            ['populate', '_process_desired_zone', '_process_existing_zone'],
            provider.calls,
        )

    def test_process_desired_zone(self):
        provider = HelperProvider('test')

        # SUPPORTS_MULTIVALUE_PTR
        provider.SUPPORTS_MULTIVALUE_PTR = False
        zone1 = Zone('unit.tests.', [])
        record1 = Record.new(
            zone1,
            'ptr',
            {'type': 'PTR', 'ttl': 3600, 'values': ['foo.com.', 'bar.com.']},
        )
        zone1.add_record(record1)

        zone2 = provider._process_desired_zone(zone1.copy())
        record2 = list(zone2.records)[0]
        self.assertEqual(len(record2.values), 1)

        provider.SUPPORTS_MULTIVALUE_PTR = True
        zone2 = provider._process_desired_zone(zone1.copy())
        record2 = list(zone2.records)[0]
        self.assertEqual(len(record2.values), 2)

        # SUPPORTS_DYNAMIC
        provider.SUPPORTS_DYNAMIC = False
        zone1 = Zone('unit.tests.', [])
        record1 = Record.new(
            zone1,
            'a',
            {
                'dynamic': {
                    'pools': {'one': {'values': [{'value': '1.1.1.1'}]}},
                    'rules': [{'pool': 'one'}],
                },
                'type': 'A',
                'ttl': 3600,
                'values': ['2.2.2.2'],
            },
        )
        self.assertTrue(record1.dynamic)
        zone1.add_record(record1)

        zone2 = provider._process_desired_zone(zone1.copy())
        record2 = list(zone2.records)[0]
        self.assertFalse(record2.dynamic)

        provider.SUPPORTS_DYNAMIC = True
        zone2 = provider._process_desired_zone(zone1.copy())
        record2 = list(zone2.records)[0]
        self.assertTrue(record2.dynamic)

        # SUPPORTS_POOL_VALUE_STATUS
        provider.SUPPORTS_POOL_VALUE_STATUS = False
        zone1 = Zone('unit.tests.', [])
        record1.dynamic.pools['one'].data['values'][0]['status'] = 'up'
        zone1.add_record(record1)

        zone2 = provider._process_desired_zone(zone1.copy())
        record2 = list(zone2.records)[0]
        self.assertEqual(
            record2.dynamic.pools['one'].data['values'][0]['status'], 'obey'
        )

        # SUPPORTS_DYNAMIC_SUBNETS
        provider.SUPPORTS_POOL_VALUE_STATUS = False
        zone1 = Zone('unit.tests.', [])
        record1 = Record.new(
            zone1,
            'a',
            {
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': '1.1.1.1'}]},
                        'two': {'values': [{'value': '2.2.2.2'}]},
                        'three': {'values': [{'value': '3.3.3.3'}]},
                    },
                    'rules': [
                        {'subnets': ['10.1.0.0/16'], 'pool': 'two'},
                        {
                            'subnets': ['11.1.0.0/16'],
                            'geos': ['NA'],
                            'pool': 'three',
                        },
                        {'pool': 'one'},
                    ],
                },
                'type': 'A',
                'ttl': 3600,
                'values': ['2.2.2.2'],
            },
        )
        zone1.add_record(record1)

        zone2 = provider._process_desired_zone(zone1.copy())
        record2 = list(zone2.records)[0]
        dynamic = record2.dynamic
        # subnet-only rule is dropped
        self.assertNotEqual('two', dynamic.rules[0].data['pool'])
        self.assertEqual(2, len(dynamic.rules))
        # subnets are dropped from subnet+geo rule
        self.assertNotIn('subnets', dynamic.rules[0].data)
        # unused pool is dropped
        self.assertNotIn('two', record2.dynamic.pools)

        # SUPPORTS_ROOT_NS
        provider.SUPPORTS_ROOT_NS = False
        zone1 = Zone('unit.tests.', [])
        record1 = Record.new(
            zone1,
            '',
            {'type': 'NS', 'ttl': 3600, 'values': ['foo.com.', 'bar.com.']},
        )
        zone1.add_record(record1)

        zone2 = provider._process_desired_zone(zone1.copy())
        self.assertEqual(0, len(zone2.records))

        provider.SUPPORTS_ROOT_NS = True
        zone2 = provider._process_desired_zone(zone1.copy())
        self.assertEqual(1, len(zone2.records))
        self.assertEqual(record1, list(zone2.records)[0])

    def test_process_existing_zone(self):
        provider = HelperProvider('test')

        # SUPPORTS_ROOT_NS
        provider.SUPPORTS_ROOT_NS = False
        zone1 = Zone('unit.tests.', [])
        record1 = Record.new(
            zone1,
            '',
            {'type': 'NS', 'ttl': 3600, 'values': ['foo.com.', 'bar.com.']},
        )
        zone1.add_record(record1)

        zone2 = provider._process_existing_zone(zone1.copy(), zone1)
        self.assertEqual(0, len(zone2.records))

        provider.SUPPORTS_ROOT_NS = True
        zone2 = provider._process_existing_zone(zone1.copy(), zone1)
        self.assertEqual(1, len(zone2.records))
        self.assertEqual(record1, list(zone2.records)[0])

    def test_safe_none(self):
        # No changes is safe
        Plan(None, None, [], True).raise_if_unsafe()

    def test_safe_creates(self):
        # Creates are safe when existing records is under MIN_EXISTING_RECORDS
        zone = Zone('unit.tests.', [])

        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        Plan(
            zone, zone, [Create(record) for i in range(10)], True
        ).raise_if_unsafe()

    def test_safe_min_existing_creates(self):
        # Creates are safe when existing records is over MIN_EXISTING_RECORDS
        zone = Zone('unit.tests.', [])

        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )

        for i in range(int(Plan.MIN_EXISTING_RECORDS)):
            zone.add_record(
                Record.new(
                    zone, str(i), {'ttl': 60, 'type': 'A', 'value': '2.3.4.5'}
                )
            )

        Plan(
            zone, zone, [Create(record) for i in range(10)], True
        ).raise_if_unsafe()

    def test_safe_no_existing(self):
        # existing records fewer than MIN_EXISTING_RECORDS is safe
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )

        updates = [Update(record, record), Update(record, record)]
        Plan(zone, zone, updates, True).raise_if_unsafe()

    def test_safe_updates_min_existing(self):
        # MAX_SAFE_UPDATE_PCENT+1 fails when more
        # than MIN_EXISTING_RECORDS exist
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )

        for i in range(int(Plan.MIN_EXISTING_RECORDS)):
            zone.add_record(
                Record.new(
                    zone, str(i), {'ttl': 60, 'type': 'A', 'value': '2.3.4.5'}
                )
            )

        changes = [
            Update(record, record)
            for i in range(
                int(Plan.MIN_EXISTING_RECORDS * Plan.MAX_SAFE_UPDATE_PCENT) + 1
            )
        ]

        with self.assertRaises(UnsafePlan) as ctx:
            Plan(zone, zone, changes, True).raise_if_unsafe()

        self.assertIn('Too many updates', str(ctx.exception))

    def test_safe_updates_min_existing_pcent(self):
        # MAX_SAFE_UPDATE_PCENT is safe when more
        # than MIN_EXISTING_RECORDS exist
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )

        for i in range(int(Plan.MIN_EXISTING_RECORDS)):
            zone.add_record(
                Record.new(
                    zone, str(i), {'ttl': 60, 'type': 'A', 'value': '2.3.4.5'}
                )
            )
        changes = [
            Update(record, record)
            for i in range(
                int(Plan.MIN_EXISTING_RECORDS * Plan.MAX_SAFE_UPDATE_PCENT)
            )
        ]

        Plan(zone, zone, changes, True).raise_if_unsafe()

    def test_safe_deletes_min_existing(self):
        # MAX_SAFE_DELETE_PCENT+1 fails when more
        # than MIN_EXISTING_RECORDS exist
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )

        for i in range(int(Plan.MIN_EXISTING_RECORDS)):
            zone.add_record(
                Record.new(
                    zone, str(i), {'ttl': 60, 'type': 'A', 'value': '2.3.4.5'}
                )
            )

        changes = [
            Delete(record)
            for i in range(
                int(Plan.MIN_EXISTING_RECORDS * Plan.MAX_SAFE_DELETE_PCENT) + 1
            )
        ]

        with self.assertRaises(UnsafePlan) as ctx:
            Plan(zone, zone, changes, True).raise_if_unsafe()

        self.assertIn('Too many deletes', str(ctx.exception))

    def test_safe_deletes_min_existing_pcent(self):
        # MAX_SAFE_DELETE_PCENT is safe when more
        # than MIN_EXISTING_RECORDS exist
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )

        for i in range(int(Plan.MIN_EXISTING_RECORDS)):
            zone.add_record(
                Record.new(
                    zone, str(i), {'ttl': 60, 'type': 'A', 'value': '2.3.4.5'}
                )
            )
        changes = [
            Delete(record)
            for i in range(
                int(Plan.MIN_EXISTING_RECORDS * Plan.MAX_SAFE_DELETE_PCENT)
            )
        ]

        Plan(zone, zone, changes, True).raise_if_unsafe()

    def test_safe_updates_min_existing_override(self):
        safe_pcent = 0.4
        # 40% + 1 fails when more
        # than MIN_EXISTING_RECORDS exist
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )

        for i in range(int(Plan.MIN_EXISTING_RECORDS)):
            zone.add_record(
                Record.new(
                    zone, str(i), {'ttl': 60, 'type': 'A', 'value': '2.3.4.5'}
                )
            )

        changes = [
            Update(record, record)
            for i in range(int(Plan.MIN_EXISTING_RECORDS * safe_pcent) + 1)
        ]

        with self.assertRaises(UnsafePlan) as ctx:
            Plan(
                zone, zone, changes, True, update_pcent_threshold=safe_pcent
            ).raise_if_unsafe()

        self.assertIn('Too many updates', str(ctx.exception))

    def test_safe_deletes_min_existing_override(self):
        safe_pcent = 0.4
        # 40% + 1 fails when more
        # than MIN_EXISTING_RECORDS exist
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )

        for i in range(int(Plan.MIN_EXISTING_RECORDS)):
            zone.add_record(
                Record.new(
                    zone, str(i), {'ttl': 60, 'type': 'A', 'value': '2.3.4.5'}
                )
            )

        changes = [
            Delete(record)
            for i in range(int(Plan.MIN_EXISTING_RECORDS * safe_pcent) + 1)
        ]

        with self.assertRaises(UnsafePlan) as ctx:
            Plan(
                zone, zone, changes, True, delete_pcent_threshold=safe_pcent
            ).raise_if_unsafe()

        self.assertIn('Too many deletes', str(ctx.exception))

    def test_root_ns_warnings(self):
        class PopulateProvider(HelperProvider):
            SUPPORTS_ROOT_NS = False

            def populate(self, zone, target=False, lenient=False):
                zone.add_record(
                    Record.new(
                        zone,
                        '',
                        {'ttl': 60, 'type': 'NS', 'value': 'dns1.octo.dns.'},
                    ),
                    lenient=lenient,
                )

        provider = HelperProvider([])
        zone = Zone('unit.tests.', [])

        # Provider supports root NS, but no root NS records configured in zone.
        provider.SUPPORTS_ROOT_NS = True
        with self.assertLogs('HelperProvider', level='DEBUG') as lc:
            provider.plan(zone)
        self.assertIn(
            'WARNING:HelperProvider:root NS record supported, but no record is '
            'configured for unit.tests.',
            lc.output,
        )

        # No warning logged if "root_ns_warnings" is disabled.
        provider.root_ns_warnings = False
        with self.assertLogs('HelperProvider', level='DEBUG') as lc:
            provider.plan(zone)
        self.assertNotIn(
            'WARNING:HelperProvider:root NS record supported, but no record is '
            'configured for unit.tests.',
            lc.output,
        )

        # Provider doesn't supports root NS, but root NS records are configured
        # in zone.
        provider.SUPPORTS_ROOT_NS = False
        provider.root_ns_warnings = True
        zone.add_record(
            Record.new(
                zone, '', {'ttl': 60, 'type': 'NS', 'value': 'ns1.octo.dns.'}
            )
        )
        with self.assertLogs('HelperProvider', level='DEBUG') as lc:
            provider.plan(zone)
        self.assertIn(
            'WARNING:HelperProvider:root NS record not supported for '
            'unit.tests.; ignoring it',
            lc.output,
        )

        # No warning logged if "root_ns_warnings" is disabled.
        provider.root_ns_warnings = False
        with self.assertLogs('HelperProvider', level='DEBUG') as lc:
            provider.plan(zone)
        self.assertNotIn(
            'WARNING:HelperProvider:root NS record not supported for '
            'unit.tests.; ignoring it',
            lc.output,
        )

        # When "strict_supports" is enabled, a SupportsException is raised
        # instead.
        provider.strict_supports = True
        with self.assertRaises(SupportsException) as ctx:
            provider.plan(zone)
        self.assertEqual(
            'test: root NS record not supported for unit.tests.',
            str(ctx.exception),
        )

        # Root NS records are present in existing zone, but provider doesn't
        # supports root NS.
        provider = PopulateProvider([])
        with self.assertLogs('HelperProvider', level='DEBUG') as lc:
            provider.plan(zone)
        self.assertIn(
            'INFO:HelperProvider:root NS record in existing, but not supported '
            'or not configured; ignoring it',
            lc.output,
        )

        # No warning logged if "root_ns_warnings" is disabled.
        provider.root_ns_warnings = False
        with self.assertLogs('HelperProvider', level='DEBUG') as lc:
            provider.plan(zone)
        self.assertNotIn(
            'INFO:HelperProvider:root NS record in existing, but not supported '
            'or not configured; ignoring it',
            lc.output,
        )

    def test_supports_warn_or_except(self):
        class MinimalProvider(BaseProvider):
            SUPPORTS = set()
            SUPPORTS_GEO = False

            def __init__(self, **kwargs):
                self.log = MagicMock()
                super().__init__('minimal', **kwargs)

        normal = MinimalProvider(strict_supports=False)
        # Should log and not expect
        normal.supports_warn_or_except('Hello World!', 'Goodbye')
        normal.log.warning.assert_called_once()
        normal.log.warning.assert_has_calls(
            [call('%s; %s', 'Hello World!', 'Goodbye')]
        )

        strict = MinimalProvider(strict_supports=True)
        # Should log and not expect
        with self.assertRaises(SupportsException) as ctx:
            strict.supports_warn_or_except('Hello World!', 'Will not see')
        self.assertEqual('minimal: Hello World!', str(ctx.exception))
        strict.log.warning.assert_not_called()

    def test_dnssec_flag_defaults(self):
        provider = HelperProvider()
        self.assertFalse(provider.SUPPORTS_DNSSEC)
        self.assertFalse(provider.SUPPORTS_DNSSEC_MULTI_SIGNER)

        provider = DnssecProvider('test')
        zone = Zone('unit.tests.', [])
        provider.dnssec_state['unit.tests.'] = {
            'signing': True,
            'can_stop_signing': True,
        }
        self.assertEqual(
            {'signing': True, 'can_stop_signing': True},
            provider._dnssec_state(zone),
        )
        self.assertEqual(
            {'signing': False}, DnssecProvider('test')._dnssec_state(zone)
        )

    def _dnssec_zone_and_changes(self, dnssec):
        zone = Zone('unit.tests.', [], dnssec=dnssec)
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        zone.add_record(record)
        return zone, [Create(record)]

    def test_plan_dnssec_supported(self):
        zone, changes = self._dnssec_zone_and_changes({'enabled': True})
        provider = HelperProvider(changes)
        provider.SUPPORTS_DNSSEC = True
        # already in the desired state, no dnssec meta
        provider._dnssec_state = lambda zone: {'signing': True}
        provider.strict_supports = True

        plan = provider.plan(zone)
        self.assertEqual({'enabled': True}, plan.desired.dnssec)
        # plan's desired is a copy, not the caller's zone
        self.assertIsNot(zone, plan.desired)

        # enabled: False is carried through as well
        zone, changes = self._dnssec_zone_and_changes({'enabled': False})
        provider = HelperProvider(changes)
        provider.SUPPORTS_DNSSEC = True
        provider._dnssec_state = lambda zone: {'signing': False}
        plan = provider.plan(zone)
        self.assertEqual({'enabled': False}, plan.desired.dnssec)

    def test_plan_dnssec_unsupported_strict(self):
        zone, changes = self._dnssec_zone_and_changes({'enabled': True})
        provider = HelperProvider(changes)
        provider.strict_supports = True

        with self.assertRaises(SupportsException) as ctx:
            provider.plan(zone)
        self.assertEqual(
            'test: DNSSEC not supported for unit.tests.', str(ctx.exception)
        )

    def test_plan_dnssec_unsupported_non_strict(self):
        zone, changes = self._dnssec_zone_and_changes({'enabled': True})
        provider = HelperProvider(changes)
        provider.strict_supports = False

        with self.assertLogs('HelperProvider', level='WARNING') as lc:
            plan = provider.plan(zone)
        self.assertIn(
            'WARNING:HelperProvider:DNSSEC not supported for unit.tests.; '
            'ignoring dnssec config',
            lc.output,
        )
        # cleared on this target's desired
        self.assertEqual({}, plan.desired.dnssec)
        # caller's zone is untouched
        self.assertEqual({'enabled': True}, zone.dnssec)

    def test_plan_dnssec_unsupported_disabled_or_unset(self):
        for dnssec in ({'enabled': False}, {}, None):
            zone, changes = self._dnssec_zone_and_changes(dnssec)
            provider = HelperProvider(changes)
            # strict so any warning would raise
            provider.strict_supports = True
            plan = provider.plan(zone)
            self.assertEqual(dnssec or {}, plan.desired.dnssec)

    def test_plan_dnssec_targets_listed(self):
        # a listed provider behaves as it would without the list
        dnssec = {'enabled': True, 'targets': ['other', 'test']}
        zone, changes = self._dnssec_zone_and_changes(dnssec)
        provider = HelperProvider(changes)
        provider.strict_supports = True
        with self.assertRaises(SupportsException) as ctx:
            provider.plan(zone)
        self.assertEqual(
            'test: DNSSEC not supported for unit.tests.', str(ctx.exception)
        )

        provider = DnssecProvider('test')
        zone = Zone('unit.tests.', [], dnssec=dnssec)
        plan = provider.plan(zone)
        self.assertEqual(dnssec, plan.desired.dnssec)
        self.assertEqual(['enable'], plan.meta['dnssec']['operations'])

    def test_plan_dnssec_targets_unlisted(self):
        # a provider without DNSSEC support that isn't listed is left alone,
        # even when strict
        for enabled in (True, False):
            dnssec = {'enabled': enabled, 'targets': ['other']}
            zone, changes = self._dnssec_zone_and_changes(dnssec)
            provider = HelperProvider(changes)
            provider.strict_supports = True
            with self.assertNoLogs('HelperProvider', level='WARNING'):
                plan = provider.plan(zone)
            self.assertEqual({}, plan.desired.dnssec)
            self.assertIsNone(plan.meta)
            # caller's zone is untouched
            self.assertEqual(dnssec, zone.dnssec)

        # one with DNSSEC support isn't asked to change anything, and its
        # state isn't even looked at, whether the zone is signed there or not
        for enabled in (True, False):
            dnssec = {'enabled': enabled, 'targets': ['other']}
            zone = Zone('unit.tests.', [], dnssec=dnssec)
            # a record change so there's a plan to look at
            zone.add_record(
                Record.new(
                    zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
                )
            )
            for signing in (True, False, None):
                provider = DnssecProvider(
                    'test',
                    strict_supports=True,
                    dnssec_state={'unit.tests.': {'signing': signing}},
                )
                # the zone exists, avoids the missing exists warning
                provider.populate = lambda *args, **kwargs: True
                with self.assertNoLogs('DnssecProvider', level='WARNING'):
                    plan = provider.plan(zone)
                self.assertEqual({}, plan.desired.dnssec)
                self.assertIsNone(plan.meta)
                self.assertEqual([], provider.dnssec_state_calls)

    def test_plan_dnssec_targets_scoped_before_process_desired_zone(self):
        seen = []

        class ReadsDnssecProvider(DnssecProvider):
            def _process_desired_zone(self, desired):
                # reads the setting before calling super
                seen.append(dict(desired.dnssec))
                return super()._process_desired_zone(desired)

        zone = Zone(
            'unit.tests.', [], dnssec={'enabled': True, 'targets': ['other']}
        )
        ReadsDnssecProvider('test').plan(zone)
        # unlisted, it only ever sees the scoped (cleared) setting
        self.assertEqual([{}], seen)

        seen.clear()
        ReadsDnssecProvider('other').plan(zone)
        # listed, it sees the zone's setting
        self.assertEqual([{'enabled': True, 'targets': ['other']}], seen)

    def test_dnssec_state_base(self):
        with self.assertRaises(NotImplementedError) as ctx:
            HelperProvider()._dnssec_state(Zone('unit.tests.', []))
        self.assertEqual(
            'Abstract base class, _dnssec_state method missing',
            str(ctx.exception),
        )

    def test_dnssec_operation_enum(self):
        self.assertEqual(
            {'enable', 'withdraw_ds', 'stop_signing'},
            {op.value for op in DnssecOperation},
        )
        self.assertEqual('enable', DnssecOperation.ENABLE)
        self.assertEqual('withdraw_ds', DnssecOperation.WITHDRAW_DS)
        self.assertEqual('stop_signing', DnssecOperation.STOP_SIGNING)
        self.assertEqual(DnssecOperation.ENABLE, 'enable')
        self.assertNotEqual(DnssecOperation.ENABLE, 'stop_signing')
        self.assertEqual(hash('enable'), hash(DnssecOperation.ENABLE))
        self.assertIn(DnssecOperation.ENABLE, ['enable'])
        self.assertIn('enable', [DnssecOperation.ENABLE])
        self.assertIn('withdraw_ds', {DnssecOperation.WITHDRAW_DS})
        self.assertIs(DnssecOperation.ENABLE, DnssecOperation('enable'))
        self.assertEqual('enable', str(DnssecOperation.ENABLE))
        self.assertEqual('enable', f'{DnssecOperation.ENABLE}')
        self.assertEqual("'enable'", repr(DnssecOperation.ENABLE))
        meta = {'dnssec': {'operations': [DnssecOperation.ENABLE]}}
        self.assertEqual(
            "{'dnssec': {'operations': ['enable']}}", pformat(meta)
        )
        self.assertEqual('{"dnssec": {"operations": ["enable"]}}', dumps(meta))
        self.assertEqual(
            '["withdraw_ds", "stop_signing"]',
            dumps([DnssecOperation.WITHDRAW_DS, DnssecOperation.STOP_SIGNING]),
        )

    def test_dnssec_ops_constants(self):
        self.assertFalse(HelperProvider().SUPPORTS_DNSSEC_DS_WITHDRAWAL)

    def test_dnssec_normalize_state(self):
        provider = DnssecProvider('test')
        zone = Zone('unit.tests.', [])

        # defaults filled in
        self.assertEqual(
            {
                'signing': None,
                'ds_withdrawal_requested': False,
                'parent_ds_seen': None,
                'in_progress': False,
                'can_stop_signing': True,
                'provider_state': None,
            },
            provider._dnssec_normalize_state(zone, {'signing': None}),
        )

        # everything provided is kept, and the input isn't modified
        state = {
            'signing': True,
            'ds_withdrawal_requested': True,
            'parent_ds_seen': False,
            'in_progress': True,
            'can_stop_signing': False,
            'provider_state': 'SIGNING',
        }
        self.assertEqual(
            state, provider._dnssec_normalize_state(zone, dict(state))
        )

        # not a dict
        for bad in (None, [], 'signing'):
            with self.assertRaises(ProviderException) as ctx:
                provider._dnssec_normalize_state(zone, bad)
            self.assertEqual(
                'test: invalid DNSSEC state for unit.tests., must be a dict',
                str(ctx.exception),
            )

        # signing and parent_ds_seen are True, False or None
        for key in ('signing', 'parent_ds_seen'):
            for bad in (1, 0, 'yes', 'SIGNING', {}):
                state = {'signing': True, key: bad}
                with self.assertRaises(ProviderException) as ctx:
                    provider._dnssec_normalize_state(zone, state)
                self.assertEqual(
                    f'test: invalid DNSSEC state for unit.tests., {key} must be True, False or None',
                    str(ctx.exception),
                )

        # the other flags are True or False
        for key in (
            'ds_withdrawal_requested',
            'in_progress',
            'can_stop_signing',
        ):
            for bad in (None, 1, 'no'):
                state = {'signing': True, key: bad}
                with self.assertRaises(ProviderException) as ctx:
                    provider._dnssec_normalize_state(zone, state)
                self.assertEqual(
                    f'test: invalid DNSSEC state for unit.tests., {key} must be True or False',
                    str(ctx.exception),
                )

        # provider_state is free-form
        for value in ('SIGNING', 42, {'raw': 'state'}, None):
            self.assertEqual(
                value,
                provider._dnssec_normalize_state(
                    zone, {'signing': False, 'provider_state': value}
                )['provider_state'],
            )

        # signing is required
        with self.assertRaises(ProviderException) as ctx:
            provider._dnssec_normalize_state(zone, {'in_progress': True})
        self.assertEqual(
            'test: invalid DNSSEC state for unit.tests., missing signing',
            str(ctx.exception),
        )

        # unknown keys are rejected
        with self.assertRaises(ProviderException) as ctx:
            provider._dnssec_normalize_state(
                zone, {'signing': True, 'nope': 1, 'algo': 13}
            )
        self.assertEqual(
            'test: invalid DNSSEC state for unit.tests., unknown keys: algo, nope',
            str(ctx.exception),
        )

        # and errors surface from planning
        provider.dnssec_state['unit.tests.'] = {'enabled': True}
        zone = Zone('unit.tests.', [], dnssec={'enabled': True})
        with self.assertRaises(ProviderException):
            provider.plan(zone)

    # RFC 6605 section 6.1 example.net. P-256 KSK, key tag 55648, and its DS
    DNSSEC_KSK = (
        'GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb'
        'krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=='
    )
    DNSSEC_KSK_DS = (
        '55648 13 2 '
        'b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17'
    )

    def _dnssec_key(self, flags, public_key=None):
        return DnskeyValue(
            {
                'flags': flags,
                'protocol': 3,
                'algorithm': 13,
                'public_key': public_key or self.DNSSEC_KSK,
            }
        )

    def test_dnssec_keys_base(self):
        with self.assertRaises(NotImplementedError) as ctx:
            HelperProvider()._dnssec_keys(Zone('unit.tests.', []))
        self.assertEqual(
            'Abstract base class, _dnssec_keys method missing',
            str(ctx.exception),
        )

    def test_dnssec_key_constants(self):
        self.assertEqual(('ksk', 'zsk', 'csk'), BaseProvider.DNSSEC_KEY_ROLES)

    def test_dnssec_key_state_enum(self):
        self.assertEqual(
            {'active', 'published', 'retired', 'unpublished'},
            {state.value for state in DnssecKeyState},
        )
        self.assertEqual('active', DnssecKeyState.ACTIVE)
        self.assertEqual('published', DnssecKeyState.PUBLISHED)
        self.assertEqual('retired', DnssecKeyState.RETIRED)
        self.assertEqual('unpublished', DnssecKeyState.UNPUBLISHED)
        self.assertEqual(DnssecKeyState.ACTIVE, 'active')
        self.assertNotEqual(DnssecKeyState.ACTIVE, 'retired')
        self.assertEqual(hash('active'), hash(DnssecKeyState.ACTIVE))
        self.assertIn(DnssecKeyState.ACTIVE, ['active'])
        self.assertIn('active', [DnssecKeyState.ACTIVE])
        self.assertIn('retired', {DnssecKeyState.RETIRED})
        self.assertIs(DnssecKeyState.ACTIVE, DnssecKeyState('active'))
        self.assertEqual('active', str(DnssecKeyState.ACTIVE))
        self.assertEqual('active', f'{DnssecKeyState.ACTIVE}')
        self.assertEqual("'active'", repr(DnssecKeyState.ACTIVE))
        key = {'state': DnssecKeyState.ACTIVE}
        self.assertEqual("{'state': 'active'}", pformat(key))
        self.assertEqual('{"state": "active"}', dumps(key))

    def test_dnssec_keys_state_normalized(self):
        zone = Zone('example.net.', [])
        dnskey = f'257 3 13 {self.DNSSEC_KSK}'
        for state in ('active', DnssecKeyState.ACTIVE):
            provider = DnssecProvider(
                'test',
                dnssec_keys={
                    'example.net.': [{'dnskey': dnskey, 'state': state}]
                },
            )
            got = provider.dnssec_keys(zone)[0]['state']
            self.assertIs(DnssecKeyState.ACTIVE, got)
        for key in ({'dnskey': dnskey}, {'dnskey': dnskey, 'state': None}):
            provider = DnssecProvider(
                'test', dnssec_keys={'example.net.': [key]}
            )
            self.assertIsNone(provider.dnssec_keys(zone)[0]['state'])
        provider = DnssecProvider(
            'test',
            dnssec_keys={'example.net.': [{'dnskey': dnskey, 'state': 'gone'}]},
        )
        with self.assertRaises(ProviderException) as ctx:
            provider.dnssec_keys(zone)
        self.assertTrue(str(ctx.exception).endswith('invalid state "gone"'))

    def test_dnssec_keys(self):
        zone = Zone('example.net.', [])
        ksk = self._dnssec_key(257)
        zsk = self._dnssec_key(256)
        ds = DsValue(DsValue.from_rdata_text(self.DNSSEC_KSK_DS))
        # another ZSK, RFC 6605's P-384 key bytes are fine for this
        other = self._dnssec_key(
            256,
            'xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1'
            'w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8'
            '/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40',
        )

        # no keys
        provider = DnssecProvider('test')
        self.assertEqual([], provider.dnssec_keys(zone))

        provider = DnssecProvider(
            'test',
            dnssec_keys={
                'example.net.': [
                    # rdata text, role from the provider, ZSKs sort last
                    {'dnskey': f'256 3 13 {self.DNSSEC_KSK}', 'role': 'zsk'},
                    # dict, role inferred from the flags
                    {'dnskey': dict(other), 'state': 'published'},
                    # DnskeyValue, role inferred as ksk from the SEP flag
                    {'dnskey': ksk, 'state': 'active'},
                ]
            },
        )
        keys = provider.dnssec_keys(zone)
        self.assertEqual(
            [
                {
                    'dnskey': ksk,
                    'key_tag': 55648,
                    'algorithm': 13,
                    'role': 'ksk',
                    'state': 'active',
                    'ds': [ds],
                },
                # ZSKs ordered by key tag
                {
                    'dnskey': other,
                    'key_tag': 10769,
                    'algorithm': 13,
                    'role': 'zsk',
                    'state': 'published',
                    'ds': [],
                },
                {
                    'dnskey': zsk,
                    'key_tag': 55647,
                    'algorithm': 13,
                    'role': 'zsk',
                    'state': None,
                    'ds': [],
                },
            ],
            keys,
        )
        for key in keys:
            self.assertIsInstance(key['dnskey'], DnskeyValue)
        self.assertIsInstance(keys[0]['ds'][0], DsValue)

        # a provider supplied role is kept, a CSK sorts with KSKs, the key's
        # flags still decide the DS
        provider.dnssec_keys_data['example.net.'] = [
            {'dnskey': zsk},
            {'dnskey': ksk, 'role': 'csk', 'state': 'retired'},
        ]
        self.assertEqual(
            [
                {
                    'dnskey': ksk,
                    'key_tag': 55648,
                    'algorithm': 13,
                    'role': 'csk',
                    'state': 'retired',
                    'ds': [ds],
                },
                {
                    'dnskey': zsk,
                    'key_tag': 55647,
                    'algorithm': 13,
                    'role': 'zsk',
                    'state': None,
                    'ds': [],
                },
            ],
            provider.dnssec_keys(zone),
        )

    def test_dnssec_keys_ds_eligible(self):
        zone = Zone('example.net.', [])
        ds = DsValue(DsValue.from_rdata_text(self.DNSSEC_KSK_DS))
        provider = DnssecProvider('test')
        # only a zone key with SEP set that isn't revoked gets a DS and is
        # inferred to be a KSK
        for flags, role, dss in (
            (257, 'ksk', [ds]),
            (256, 'zsk', []),
            # revoked
            (385, 'zsk', []),
            # SEP without the zone key bit
            (1, 'zsk', []),
        ):
            key = self._dnssec_key(flags)
            provider.dnssec_keys_data['example.net.'] = [{'dnskey': key}]
            got = provider.dnssec_keys(zone)
            self.assertEqual(1, len(got))
            self.assertEqual(role, got[0]['role'], flags)
            # DS digests cover the flags, compare against the key's own
            expected = [key.ds(zone.name)] if dss else []
            self.assertEqual(expected, got[0]['ds'], flags)
        # sanity check, the 257 key's DS is the known one
        self.assertEqual(ds, self._dnssec_key(257).ds(zone.name))

        # a provider supplied role doesn't make an ineligible key's DS
        provider.dnssec_keys_data['example.net.'] = [
            {'dnskey': self._dnssec_key(385), 'role': 'ksk'}
        ]
        got = provider.dnssec_keys(zone)
        self.assertEqual('ksk', got[0]['role'])
        self.assertEqual([], got[0]['ds'])

    # RFC 4034 section 5.4 dskey.example.com. RSA/SHA-1 ZSK, key tag 60485,
    # and its SHA-1 DS
    DNSSEC_RFC4034_ZSK = (
        'AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxe'
        'YCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2'
        'wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw=='
    )
    DNSSEC_RFC4034_ZSK_DS = '60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118'

    def test_dnssec_keys_ds_only(self):
        zone = Zone('example.net.', [])
        ds = DsValue(DsValue.from_rdata_text(self.DNSSEC_KSK_DS))
        provider = DnssecProvider('test')
        expected = {
            'dnskey': None,
            'key_tag': 55648,
            'algorithm': 13,
            'role': 'ksk',
            'state': None,
            'ds': [ds],
        }
        # rdata text, upper-case and chunked, a dict, a DsValue
        key_tag, algorithm, digest_type, digest = self.DNSSEC_KSK_DS.split()
        for value in (
            self.DNSSEC_KSK_DS,
            f'{key_tag} {algorithm} {digest_type} {digest[:32].upper()} '
            f'{digest[32:].upper()}',
            dict(ds),
            DsValue(dict(ds)),
        ):
            provider.dnssec_keys_data['example.net.'] = [{'ds': [value]}]
            got = provider.dnssec_keys(zone)
            self.assertEqual([expected], got)
            self.assertIsInstance(got[0]['ds'][0], DsValue)
            self.assertEqual(digest, got[0]['ds'][0].digest)

        # multiple digest types are ordered by digest type and duplicates
        # dropped, DS-only digests aren't verified, the role and state come
        # from the provider
        sha384 = DsValue(
            {
                'key_tag': 55648,
                'algorithm': 13,
                'digest_type': 4,
                'digest': 'ab' * 48,
            }
        )
        sha1 = DsValue(
            {
                'key_tag': 55648,
                'algorithm': 13,
                'digest_type': 1,
                'digest': 'cd' * 20,
            }
        )
        provider.dnssec_keys_data['example.net.'] = [
            {
                'ds': [sha384, self.DNSSEC_KSK_DS.upper(), sha1, dict(ds)],
                'role': 'csk',
                'state': 'active',
            }
        ]
        self.assertEqual(
            [
                {
                    'dnskey': None,
                    'key_tag': 55648,
                    'algorithm': 13,
                    'role': 'csk',
                    'state': 'active',
                    'ds': [sha1, ds, sha384],
                }
            ],
            provider.dnssec_keys(zone),
        )

        # the DS records must refer to one key
        prefix = 'test: invalid DNSSEC key for example.net., '
        for other in (
            {**ds, 'key_tag': 55649},
            {**ds, 'algorithm': 14},
            {**ds, 'key_tag': 55649, 'algorithm': 14},
        ):
            provider.dnssec_keys_data['example.net.'] = [{'ds': [ds, other]}]
            with self.assertRaises(ProviderException) as ctx:
                provider.dnssec_keys(zone)
            self.assertEqual(
                f'{prefix}ds records disagree on key tag or algorithm',
                str(ctx.exception),
            )

        for value, msg in (
            ([], 'invalid ds: expected a non-empty list'),
            (None, 'invalid ds: expected a non-empty list'),
            (self.DNSSEC_KSK_DS, 'invalid ds: expected a non-empty list'),
            ((self.DNSSEC_KSK_DS,), 'invalid ds: expected a non-empty list'),
            (
                ['55648 13 2'],
                'invalid ds: invalid DS "55648 13 2", expected key_tag '
                'algorithm digest_type digest',
            ),
            ([42], 'invalid ds: invalid DS, expected a dict or RDATA text'),
            (
                [ds, '55648 13 2 xyz'],
                'invalid ds: invalid DS digest "xyz", must be hex',
            ),
            (
                [{**ds, 'key_tag': 65536}],
                'invalid ds: invalid DS key_tag "65536", must be 0-65535',
            ),
            (
                [{'key_tag': 1, 'algorithm': 13, 'digest_type': 2}],
                'invalid ds: invalid DS, missing digest',
            ),
            # provider DS digests must suit their digest type
            (
                ['55648 13 2 b4c8'],
                'invalid ds: invalid DS digest "b4c8", must be 64 hex '
                'characters for digest_type 2',
            ),
            (
                [ds, f'55648 13 5 {"ab" * 16}a'],
                f'invalid ds: invalid DS digest "{"ab" * 16}a", must have an '
                'even number of hex characters',
            ),
            (
                [f'55648 13 0 {"ab" * 32}'],
                'invalid ds: invalid DS digest_type "0", it\'s reserved',
            ),
        ):
            provider.dnssec_keys_data['example.net.'] = [{'ds': value}]
            with self.assertRaises(ProviderException) as ctx:
                provider.dnssec_keys(zone)
            self.assertEqual(f'{prefix}{msg}', str(ctx.exception))
        # a DS-only key can't be a ZSK, other roles are fine
        provider.dnssec_keys_data['example.net.'] = [
            {'ds': [self.DNSSEC_KSK_DS], 'role': 'zsk'}
        ]
        with self.assertRaises(ProviderException) as ctx:
            provider.dnssec_keys(zone)
        self.assertEqual(
            f"{prefix}a key reported only by its ds can't have role zsk, a "
            "DS doesn't refer to a ZSK",
            str(ctx.exception),
        )
        for role in ('ksk', 'csk'):
            provider.dnssec_keys_data['example.net.'] = [
                {'ds': [self.DNSSEC_KSK_DS], 'role': role}
            ]
            self.assertEqual(
                [{**expected, 'role': role}], provider.dnssec_keys(zone)
            )
        # an invalid ds is invalid alongside a dnskey too
        provider.dnssec_keys_data['example.net.'] = [
            {'dnskey': self._dnssec_key(257), 'ds': []}
        ]
        with self.assertRaises(ProviderException) as ctx:
            provider.dnssec_keys(zone)
        self.assertEqual(
            f'{prefix}invalid ds: expected a non-empty list', str(ctx.exception)
        )

    def test_dnssec_keys_dnskey_and_ds(self):
        zone = Zone('example.net.', [])
        ds = DsValue(DsValue.from_rdata_text(self.DNSSEC_KSK_DS))
        ksk = self._dnssec_key(257)
        prefix = 'test: invalid DNSSEC key for example.net., '
        provider = DnssecProvider('test')
        expected = [
            {
                'dnskey': ksk,
                'key_tag': 55648,
                'algorithm': 13,
                'role': 'ksk',
                'state': None,
                'ds': [ds],
            }
        ]

        # a matching SHA-256 DS, the result is the same as without it
        provider.dnssec_keys_data['example.net.'] = [
            {'dnskey': ksk, 'ds': [self.DNSSEC_KSK_DS.upper()]}
        ]
        self.assertEqual(expected, provider.dnssec_keys(zone))

        # unverifiable digest types are ignored, whatever they say, another
        # key tag or algorithm included, and the provider's DS records aren't
        # reported
        for digest_type in (3, 5):
            provider.dnssec_keys_data['example.net.'] = [
                {
                    'dnskey': ksk,
                    'ds': [
                        f'1 8 {digest_type} abcd',
                        f'1 13 {digest_type} abcd',
                        f'55648 8 {digest_type} abcd',
                        f'55648 13 {digest_type} abcd',
                    ],
                }
            ]
            self.assertEqual(expected, provider.dnssec_keys(zone))

        # a DS that doesn't match fails, wrong digest, key tag, algorithm or
        # a verifiable digest type that the provider got wrong
        bad_digest = 'b5' + ds.digest[2:]
        for value, text in (
            ({**ds, 'digest': bad_digest}, f'55648 13 2 {bad_digest}'),
            ({**ds, 'key_tag': 55649}, f'55649 13 2 {ds.digest}'),
            ({**ds, 'algorithm': 8}, f'55648 8 2 {ds.digest}'),
            (
                {**ds, 'digest_type': 4, 'digest': ds.digest + '00' * 16},
                f'55648 13 4 {ds.digest}{"00" * 16}',
            ),
            (
                {**ds, 'digest_type': 1, 'digest': ds.digest[:40]},
                f'55648 13 1 {ds.digest[:40]}',
            ),
        ):
            provider.dnssec_keys_data['example.net.'] = [
                {'dnskey': ksk, 'ds': [ds, value]}
            ]
            with self.assertRaises(ProviderException) as ctx:
                provider.dnssec_keys(zone)
            self.assertEqual(
                f"{prefix}provider ds {text} doesn't match its dnskey",
                str(ctx.exception),
            )

        # a matching SHA-1 DS on a key that isn't DS-eligible, it's checked
        # but no DS is computed
        zone = Zone('dskey.example.com.', [])
        zsk = DnskeyValue(
            {
                'flags': 256,
                'protocol': 3,
                'algorithm': 5,
                'public_key': self.DNSSEC_RFC4034_ZSK,
            }
        )
        provider.dnssec_keys_data['dskey.example.com.'] = [
            {'dnskey': zsk, 'ds': [self.DNSSEC_RFC4034_ZSK_DS]}
        ]
        self.assertEqual(
            [
                {
                    'dnskey': zsk,
                    'key_tag': 60485,
                    'algorithm': 5,
                    'role': 'zsk',
                    'state': None,
                    'ds': [],
                }
            ],
            provider.dnssec_keys(zone),
        )
        bad = self.DNSSEC_RFC4034_ZSK_DS[:-1] + '9'
        provider.dnssec_keys_data['dskey.example.com.'] = [
            {'dnskey': zsk, 'ds': [bad]}
        ]
        with self.assertRaises(ProviderException) as ctx:
            provider.dnssec_keys(zone)
        self.assertEqual(
            'test: invalid DNSSEC key for dskey.example.com., provider ds '
            f"{bad.lower()} doesn't match its dnskey",
            str(ctx.exception),
        )

    def test_dnssec_keys_order_mixed(self):
        zone = Zone('example.net.', [])
        ksk = self._dnssec_key(257)
        zsk = self._dnssec_key(256)

        def ds(key_tag, algorithm, digest):
            return DsValue(
                {
                    'key_tag': key_tag,
                    'algorithm': algorithm,
                    'digest_type': 2,
                    'digest': digest * 32,
                }
            )

        def entry(dnskey, key_tag, algorithm, role, dss):
            return {
                'dnskey': dnskey,
                'key_tag': key_tag,
                'algorithm': algorithm,
                'role': role,
                'state': None,
                'ds': dss,
            }

        provider = DnssecProvider(
            'test',
            dnssec_keys={
                'example.net.': [
                    {'dnskey': zsk},
                    {'ds': [ds(1, 13, 'aa')], 'role': 'csk'},
                    {'ds': [ds(55648, 13, 'cc')]},
                    {'ds': [ds(55648, 13, 'bb')]},
                    {'dnskey': ksk},
                    {'ds': [ds(55648, 8, 'dd')]},
                    {'ds': [ds(60000, 13, 'ee')], 'role': 'csk'},
                ]
            },
        )
        self.assertEqual(
            [
                # KSKs and CSKs first, by key tag, then algorithm
                entry(None, 1, 13, 'csk', [ds(1, 13, 'aa')]),
                entry(None, 55648, 8, 'ksk', [ds(55648, 8, 'dd')]),
                # keys with a DNSKEY before DS-only ones
                entry(ksk, 55648, 13, 'ksk', [ksk.ds('example.net.')]),
                # then by DS
                entry(None, 55648, 13, 'ksk', [ds(55648, 13, 'bb')]),
                entry(None, 55648, 13, 'ksk', [ds(55648, 13, 'cc')]),
                entry(None, 60000, 13, 'csk', [ds(60000, 13, 'ee')]),
                # ZSKs last
                entry(zsk, 55647, 13, 'zsk', []),
            ],
            provider.dnssec_keys(zone),
        )

    def test_dnssec_keys_invalid(self):
        zone = Zone('example.net.', [])
        provider = DnssecProvider('test')
        dnskey = f'257 3 13 {self.DNSSEC_KSK}'
        prefix = 'test: invalid DNSSEC key for example.net., '
        for keys, msg in (
            (None, 'expected a list'),
            ({'dnskey': dnskey}, 'expected a list'),
            ([dnskey], 'expected a dict'),
            (
                [{'dnskey': dnskey, 'private_key': 'x', 'key_tag': 1}],
                'unknown keys: key_tag, private_key',
            ),
            ([{'role': 'ksk'}], 'missing dnskey or ds'),
            ([{'dnskey': '257 3 13'}], 'invalid dnskey: '),
            ([{'dnskey': '257 3 13 !!!!'}], 'invalid dnskey: '),
            ([{'dnskey': {'flags': 257}}], 'invalid dnskey: '),
            ([{'dnskey': 42}], 'invalid dnskey: '),
            (
                [{'dnskey': {'flags': 257, 'protocol': 3, 'algorithm': 13}}],
                'invalid dnskey: invalid DNSKEY, missing public_key',
            ),
            (
                [
                    {
                        'dnskey': {
                            'flags': 257,
                            'protocol': 3,
                            'algorithm': 13,
                            'public_key': None,
                        }
                    }
                ],
                'invalid dnskey: invalid DNSKEY public_key, expected a string',
            ),
            (
                [{'dnskey': f'257 2 13 {self.DNSSEC_KSK}'}],
                'invalid dnskey: invalid DNSKEY protocol "2", must be 3',
            ),
            ([{'dnskey': dnskey, 'role': 'KSK'}], 'invalid role "KSK"'),
            ([{'dnskey': dnskey, 'state': 'gone'}], 'invalid state "gone"'),
        ):
            provider.dnssec_keys_data['example.net.'] = keys
            with self.assertRaises(ProviderException) as ctx:
                provider.dnssec_keys(zone)
            self.assertTrue(
                str(ctx.exception).startswith(f'{prefix}{msg}'),
                str(ctx.exception),
            )

    def test_dnssec_ds_blocker(self):
        zone = Zone('example.net.', [])

        def blocker(**state):
            return BaseProvider.dnssec_ds_blocker(
                DnssecProvider('test')._dnssec_normalize_state(zone, state)
            )

        self.assertIsNone(blocker(signing=True))
        # a parent DS doesn't matter, nor does whether signing can stop
        self.assertIsNone(
            blocker(signing=True, parent_ds_seen=True, can_stop_signing=False)
        )
        self.assertEqual("the target isn't signing", blocker(signing=False))
        self.assertEqual(
            "the target's signing state is unknown", blocker(signing=None)
        )
        self.assertEqual(
            'a DNSSEC operation is in progress',
            blocker(signing=True, in_progress=True),
        )
        self.assertEqual(
            'DS withdrawal requested',
            blocker(signing=True, ds_withdrawal_requested=True),
        )
        # the signing state comes first, then an operation in progress
        self.assertEqual(
            "the target isn't signing", blocker(signing=False, in_progress=True)
        )
        self.assertEqual(
            'a DNSSEC operation is in progress',
            blocker(
                signing=True, in_progress=True, ds_withdrawal_requested=True
            ),
        )

    def _dnssec_enabled_log(self):
        return (
            'INFO:DnssecProvider:apply: applied a DNSSEC enable for example.net., '
            "once it's signing run octodns-dnssec --output-format records "
            'for the DS records to publish at the parent, only once '
            "test's nameservers are the only ones in the zone's delegation"
        )

    def test_apply_dnssec_enable_logs_pointer(self):
        provider = DnssecProvider(
            'test',
            dnssec_keys={
                'example.net.': [{'dnskey': f'257 3 13 {self.DNSSEC_KSK}'}]
            },
        )
        zone = Zone('example.net.', [], dnssec={'enabled': True})
        plan = provider.plan(zone)
        self.assertEqual(['enable'], plan.meta['dnssec']['operations'])
        with self.assertLogs('DnssecProvider', level='INFO') as logs:
            provider.apply(plan)
        # once, after the apply, no DS records
        self.assertEqual(
            [
                'INFO:DnssecProvider:apply: making 0 changes to example.net.',
                self._dnssec_enabled_log(),
            ],
            logs.output,
        )
        self.assertEqual([('example.net.', 'enable')], provider.dnssec_applied)
        # signing now, the next sync has nothing to apply
        self.assertIsNone(provider.plan(zone))

    def test_apply_dnssec_no_enable_no_pointer(self):
        making = 'INFO:DnssecProvider:apply: making {} changes to example.net.'

        # a disable, stop signing
        provider = DnssecProvider(
            'test', dnssec_state={'example.net.': {'signing': True}}
        )
        zone = Zone('example.net.', [], dnssec={'enabled': False})
        plan = provider.plan(zone)
        self.assertEqual(['stop_signing'], plan.meta['dnssec']['operations'])
        with self.assertLogs('DnssecProvider', level='INFO') as logs:
            provider.apply(plan)
        self.assertEqual([making.format(0)], logs.output)
        self.assertEqual(
            [('example.net.', 'stop_signing')], provider.dnssec_applied
        )

        # record changes on a signed zone, no DNSSEC operations
        zone = Zone('example.net.', [], dnssec={'enabled': True})
        zone.add_record(
            Record.new(
                zone, 'www', {'type': 'A', 'ttl': 30, 'value': '1.2.3.4'}
            )
        )
        provider = DnssecProvider(
            'test', dnssec_state={'example.net.': {'signing': True}}
        )
        plan = provider.plan(zone)
        self.assertIsNone(plan.dnssec_meta)
        with self.assertLogs('DnssecProvider', level='INFO') as logs:
            provider.apply(plan)
        self.assertEqual([making.format(1)], logs.output)

        # an enable planned but apply disabled, nothing is applied
        zone = Zone('example.net.', [], dnssec={'enabled': True})
        provider = DnssecProvider('test', apply_disabled=True)
        plan = provider.plan(zone)
        self.assertEqual(['enable'], plan.meta['dnssec']['operations'])
        with self.assertLogs('DnssecProvider', level='INFO') as logs:
            self.assertEqual(0, provider.apply(plan))
        self.assertEqual(['INFO:DnssecProvider:apply: disabled'], logs.output)
        self.assertEqual([], provider.dnssec_applied)

        # _apply fails, nothing is logged after it
        provider = DnssecProvider('test')
        plan = provider.plan(zone)
        provider._apply = MagicMock(side_effect=ProviderException('boom'))
        with self.assertLogs('DnssecProvider', level='INFO') as logs:
            with self.assertRaises(ProviderException):
                provider.apply(plan)
        self.assertEqual([making.format(0)], logs.output)

        # a provider without SUPPORTS_DNSSEC, even with an enable in the
        # plan's meta
        provider = DnssecProvider('test')
        plan = provider.plan(zone)
        provider.SUPPORTS_DNSSEC = False
        with self.assertLogs('DnssecProvider', level='INFO') as logs:
            provider.apply(plan)
        self.assertEqual([making.format(0)], logs.output)

    def _dnssec_ops(self, provider, enabled, **state):
        zone = Zone('unit.tests.', [])
        return provider._dnssec_operations(
            zone, provider._dnssec_normalize_state(zone, state), enabled
        )

    def test_dnssec_operations_in_progress(self):
        provider = DnssecProvider('test')
        for enabled in (True, False):
            for signing in (True, False, None):
                with self.assertLogs('DnssecProvider', 'WARNING') as lc:
                    self.assertEqual(
                        [],
                        self._dnssec_ops(
                            provider, enabled, signing=signing, in_progress=True
                        ),
                    )
                self.assertEqual(
                    [
                        'WARNING:DnssecProvider:DNSSEC operation in progress at '
                        'the provider for unit.tests., no DNSSEC change planned'
                    ],
                    lc.output,
                )

    def test_dnssec_operations_enable(self):
        provider = DnssecProvider('test')
        enable = [DnssecOperation.ENABLE]

        # already signed
        self.assertEqual([], self._dnssec_ops(provider, True, signing=True))
        # not signed or unknown
        self.assertEqual(
            enable, self._dnssec_ops(provider, True, signing=False)
        )
        self.assertEqual(enable, self._dnssec_ops(provider, True, signing=None))
        # signed, but a DS withdrawal has been requested, cancel it
        self.assertEqual(
            enable,
            self._dnssec_ops(
                provider, True, signing=True, ds_withdrawal_requested=True
            ),
        )
        # can_stop_signing doesn't matter when enabling
        self.assertEqual(
            [],
            self._dnssec_ops(
                provider, True, signing=True, can_stop_signing=False
            ),
        )

    def test_dnssec_operations_disable(self):
        provider = DnssecProvider('test')
        stop = [DnssecOperation.STOP_SIGNING]

        # not signed, nothing to do
        self.assertEqual([], self._dnssec_ops(provider, False, signing=False))
        # signed or unknown, stop signing
        self.assertEqual(stop, self._dnssec_ops(provider, False, signing=True))
        self.assertEqual(stop, self._dnssec_ops(provider, False, signing=None))
        # a withdrawal is requested (by something else), still stop signing
        self.assertEqual(
            stop,
            self._dnssec_ops(
                provider, False, signing=True, ds_withdrawal_requested=True
            ),
        )

    def test_dnssec_operations_disable_withdrawal(self):
        provider = DnssecProvider('test')
        provider.SUPPORTS_DNSSEC_DS_WITHDRAWAL = True

        # first step withdraws the DS, never alongside stop_signing
        for signing in (True, None):
            self.assertEqual(
                [DnssecOperation.WITHDRAW_DS],
                self._dnssec_ops(provider, False, signing=signing),
            )
        # once requested, the next step stops signing
        self.assertEqual(
            [DnssecOperation.STOP_SIGNING],
            self._dnssec_ops(
                provider, False, signing=True, ds_withdrawal_requested=True
            ),
        )
        # not signed, nothing to do
        self.assertEqual([], self._dnssec_ops(provider, False, signing=False))

    def test_dnssec_operations_disable_parent_ds_seen(self):
        provider = DnssecProvider('test')
        provider.SUPPORTS_DNSSEC_DS_WITHDRAWAL = True
        hold = [
            'WARNING:DnssecProvider:Not stopping DNSSEC signing for '
            'unit.tests., the provider still sees a DS for the zone at its '
            'parent; signing will stop in a later sync once the DS is removed there and the provider no longer sees it, nothing in octoDNS overrides this'
        ]

        # the DS withdrawal is still planned while the parent has a DS
        self.assertEqual(
            [DnssecOperation.WITHDRAW_DS],
            self._dnssec_ops(
                provider, False, signing=True, parent_ds_seen=True
            ),
        )
        # once requested, stopping signing is held until the DS is gone
        with self.assertLogs('DnssecProvider', 'WARNING') as lc:
            self.assertEqual(
                [],
                self._dnssec_ops(
                    provider,
                    False,
                    signing=True,
                    ds_withdrawal_requested=True,
                    parent_ds_seen=True,
                ),
            )
        self.assertEqual(hold, lc.output)
        # gone, or unknown, stop signing
        for parent_ds_seen in (False, None):
            self.assertEqual(
                [DnssecOperation.STOP_SIGNING],
                self._dnssec_ops(
                    provider,
                    False,
                    signing=True,
                    ds_withdrawal_requested=True,
                    parent_ds_seen=parent_ds_seen,
                ),
            )

        # without withdrawal support stopping signing is held too
        provider.SUPPORTS_DNSSEC_DS_WITHDRAWAL = False
        for signing in (True, None):
            with self.assertLogs('DnssecProvider', 'WARNING') as lc:
                self.assertEqual(
                    [],
                    self._dnssec_ops(
                        provider, False, signing=signing, parent_ds_seen=True
                    ),
                )
            self.assertEqual(hold, lc.output)
        # not signed, nothing to hold
        self.assertEqual(
            [],
            self._dnssec_ops(
                provider, False, signing=False, parent_ds_seen=True
            ),
        )
        # enabling isn't affected
        self.assertEqual(
            [DnssecOperation.ENABLE],
            self._dnssec_ops(
                provider, True, signing=False, parent_ds_seen=True
            ),
        )

    def test_dnssec_operations_cant_stop_signing(self):
        provider = DnssecProvider('test', strict_supports=False)
        provider.SUPPORTS_DNSSEC_DS_WITHDRAWAL = True
        # signed, and unknown or not signed, e.g. a zone that doesn't exist
        # yet at a provider that always signs, it'll be signed once it's
        # created, still a problem, but don't claim it's signed
        for signing, fallback in (
            (True, 'leaving it signed'),
            (None, 'leaving signing as is'),
            (False, 'leaving signing as is'),
        ):
            with self.assertLogs('DnssecProvider', 'WARNING') as lc:
                self.assertEqual(
                    [],
                    self._dnssec_ops(
                        provider, False, signing=signing, can_stop_signing=False
                    ),
                )
            self.assertEqual(
                [
                    'WARNING:DnssecProvider:DNSSEC can not be disabled for '
                    f'unit.tests.; {fallback}'
                ],
                lc.output,
            )

        provider = DnssecProvider('test', strict_supports=True)
        for signing in (True, False, None):
            with self.assertRaises(SupportsException) as ctx:
                self._dnssec_ops(
                    provider, False, signing=signing, can_stop_signing=False
                )
            self.assertEqual(
                'test: DNSSEC can not be disabled for unit.tests.',
                str(ctx.exception),
            )

        # planning a zone that doesn't exist yet at a provider that can't stop
        # signing, with dnssec disabled
        provider = DnssecProvider(
            'test',
            strict_supports=True,
            dnssec_state={
                'unit.tests.': {'signing': False, 'can_stop_signing': False}
            },
        )
        zone = Zone('unit.tests.', [], dnssec={'enabled': False})
        with self.assertRaises(SupportsException) as ctx:
            provider.plan(zone)
        self.assertEqual(
            'test: DNSSEC can not be disabled for unit.tests.',
            str(ctx.exception),
        )

    def _dnssec_meta(self, enabled, operations, **state):
        normalized = dict(BaseProvider.DNSSEC_STATE_DEFAULTS)
        normalized.update(state)
        return {
            'dnssec': {
                'state': normalized,
                'enabled': enabled,
                'operations': operations,
            }
        }

    def test_plan_dnssec_meta(self):
        # not supported, hook isn't consulted
        provider = DnssecProvider('test')
        provider.SUPPORTS_DNSSEC = False
        zone = Zone('unit.tests.', [], dnssec={'enabled': True})
        self.assertIsNone(provider._plan_dnssec_meta(zone))
        self.assertEqual([], provider.dnssec_state_calls)

        # supported, but enabled unset, hook isn't consulted
        provider = DnssecProvider('test')
        for dnssec in (None, {}):
            zone = Zone('unit.tests.', [], dnssec=dnssec)
            self.assertIsNone(provider._plan_dnssec_meta(zone))
        self.assertEqual([], provider.dnssec_state_calls)

        # already matches, no operations
        for signing in (True, False):
            provider = DnssecProvider(
                'test', dnssec_state={'unit.tests.': {'signing': signing}}
            )
            zone = Zone('unit.tests.', [], dnssec={'enabled': signing})
            self.assertIsNone(provider._plan_dnssec_meta(zone))
            self.assertEqual(['unit.tests.'], provider.dnssec_state_calls)

        # in progress, no operations
        provider = DnssecProvider(
            'test',
            dnssec_state={
                'unit.tests.': {'signing': None, 'in_progress': True}
            },
        )
        zone = Zone('unit.tests.', [], dnssec={'enabled': True})
        with self.assertLogs('DnssecProvider', 'WARNING'):
            self.assertIsNone(provider._plan_dnssec_meta(zone))

        # enabling, zone unknown to the provider counts as unsigned
        provider = DnssecProvider('test')
        zone = Zone('unit.tests.', [], dnssec={'enabled': True})
        self.assertEqual(
            self._dnssec_meta(True, ['enable'], signing=False),
            provider._plan_dnssec_meta(zone),
        )
        self.assertEqual(['unit.tests.'], provider.dnssec_state_calls)

        # disabling, the observed state is passed through normalized
        provider = DnssecProvider(
            'test',
            dnssec_state={
                'unit.tests.': {'signing': True, 'provider_state': 'ACTIVE'}
            },
        )
        zone = Zone('unit.tests.', [], dnssec={'enabled': False})
        self.assertEqual(
            self._dnssec_meta(
                False, ['stop_signing'], signing=True, provider_state='ACTIVE'
            ),
            provider._plan_dnssec_meta(zone),
        )

        # provider overriding _dnssec_operations
        class MultiStepProvider(DnssecProvider):
            def _dnssec_operations(self, zone, state, enabled):
                return ['withdraw_ds', 'stop_signing']

        provider = MultiStepProvider(
            'test', dnssec_state={'unit.tests.': {'signing': True}}
        )
        self.assertEqual(
            self._dnssec_meta(
                False, ['withdraw_ds', 'stop_signing'], signing=True
            ),
            provider._plan_dnssec_meta(zone),
        )

    def test_plan_dnssec_meta_only(self):
        provider = DnssecProvider('test')
        zone = Zone('unit.tests.', [], dnssec={'enabled': True})

        plan = provider.plan(zone)
        self.assertIsInstance(plan, Plan)
        self.assertEqual([], plan.changes)
        expected = self._dnssec_meta(True, ['enable'], signing=False)
        self.assertEqual(expected, plan.meta)
        # meta must be serializable, it's part of the plan checksum
        self.assertEqual(
            {'changes': [], 'meta': expected}, loads(dumps(plan.data))
        )

        # nothing to count, but _apply is called and acts on the meta
        self.assertEqual(0, provider.apply(plan))
        self.assertEqual(
            {'unit.tests.': {'signing': True}}, provider.dnssec_state
        )
        self.assertEqual([('unit.tests.', 'enable')], provider.dnssec_applied)

        # now in sync, no plan
        self.assertIsNone(provider.plan(zone))

    def test_plan_dnssec_withdrawal_steps(self):
        provider = DnssecProvider(
            'test', dnssec_state={'unit.tests.': {'signing': True}}
        )
        provider.SUPPORTS_DNSSEC_DS_WITHDRAWAL = True
        zone = Zone('unit.tests.', [], dnssec={'enabled': False})

        # first sync asks for the DS to be withdrawn
        plan = provider.plan(zone)
        self.assertEqual(['withdraw_ds'], plan.meta['dnssec']['operations'])
        provider.apply(plan)
        # second stops signing
        plan = provider.plan(zone)
        self.assertEqual(['stop_signing'], plan.meta['dnssec']['operations'])
        self.assertTrue(plan.meta['dnssec']['state']['ds_withdrawal_requested'])
        provider.apply(plan)
        # then it's done
        self.assertIsNone(provider.plan(zone))
        self.assertEqual(
            [('unit.tests.', 'withdraw_ds'), ('unit.tests.', 'stop_signing')],
            provider.dnssec_applied,
        )

    def test_plan_dnssec_meta_and_changes(self):
        provider = DnssecProvider(
            'test', dnssec_state={'unit.tests.': {'signing': True}}
        )
        zone, _ = self._dnssec_zone_and_changes({'enabled': False})

        plan = provider.plan(zone)
        self.assertEqual(1, len(plan.changes))
        self.assertIsInstance(plan.changes[0], Create)
        self.assertEqual(
            self._dnssec_meta(False, ['stop_signing'], signing=True), plan.meta
        )
        self.assertEqual(1, provider.apply(plan))
        self.assertEqual(
            {'unit.tests.': {'signing': False}}, provider.dnssec_state
        )

    def test_plan_dnssec_in_sync(self):
        provider = DnssecProvider(
            'test', dnssec_state={'unit.tests.': {'signing': True}}
        )
        zone = Zone('unit.tests.', [], dnssec={'enabled': True})
        self.assertIsNone(provider.plan(zone))
        self.assertEqual(['unit.tests.'], provider.dnssec_state_calls)

        # record changes without dnssec meta apply without touching the state
        zone, _ = self._dnssec_zone_and_changes({'enabled': True})
        plan = provider.plan(zone)
        self.assertEqual(1, len(plan.changes))
        self.assertIsNone(plan.meta)
        self.assertEqual(1, provider.apply(plan))
        self.assertEqual(
            {'unit.tests.': {'signing': True}}, provider.dnssec_state
        )
        self.assertEqual([], provider.dnssec_applied)

    def test_plan_meta_override_merges_dnssec(self):
        class OwnMetaProvider(DnssecProvider):
            def _plan_meta(self, existing, desired, changes):
                meta = {'plan': {'existing': 'free', 'desired': 'pro'}}
                meta.update(self._plan_dnssec_meta(desired) or {})
                return meta

        provider = OwnMetaProvider('test')
        zone = Zone('unit.tests.', [], dnssec={'enabled': True})
        plan = provider.plan(zone)
        expected = {'plan': {'existing': 'free', 'desired': 'pro'}}
        expected.update(self._dnssec_meta(True, ['enable'], signing=False))
        self.assertEqual(expected, plan.meta)

        # dnssec in sync, only the provider's own meta remains
        provider.dnssec_state['unit.tests.'] = {'signing': True}
        plan = provider.plan(zone)
        self.assertEqual(
            {'plan': {'existing': 'free', 'desired': 'pro'}}, plan.meta
        )


class TestBaseProviderUnmanagedRecords(TestCase):
    # each of these means the target `test` doesn't manage the record
    UNMANAGED = (
        {'ignored': True},
        {'excluded': ['test']},
        {'included': ['other']},
    )

    A = {'type': 'A', 'ttl': 60, 'value': '1.2.3.4'}
    DS = {
        'type': 'DS',
        'ttl': 60,
        'value': {
            'key_tag': 1,
            'algorithm': 13,
            'digest_type': 2,
            'digest': 'ab' * 32,
        },
    }
    MX = {
        'type': 'MX',
        'ttl': 60,
        'value': {'preference': 10, 'exchange': 'mx.unit.tests.'},
    }
    NS = {'type': 'NS', 'ttl': 60, 'value': 'ns1.unit.tests.'}

    class LiveProvider(HelperProvider):
        # A HelperProvider that has `live` records and remembers what
        # _process_desired_zone came up with
        SUPPORTS = set(('A', 'DS', 'NS', 'PTR'))
        SUPPORTS_GEO = False
        SUPPORTS_ROOT_NS = True

        def __init__(self, live=[], strict_supports=True, **kwargs):
            # root NS warnings are only of interest to the root NS tests
            kwargs.setdefault('root_ns_warnings', False)
            super().__init__(**kwargs)
            self.live = live
            self.strict_supports = strict_supports
            self.processed = None

        def populate(self, zone, target=False, lenient=False):
            for name, data in self.live:
                zone.add_record(
                    Record.new(zone, name, data, lenient=lenient),
                    lenient=lenient,
                )
            return True

        def _process_desired_zone(self, desired):
            self.processed = super()._process_desired_zone(desired)
            return self.processed

    class DsNeedsNsProvider(LiveProvider):
        # Checks one record against another, a DS requires an NS with its name

        def _process_desired_zone(self, desired):
            nses = {r.name for r in desired.records if r._type == 'NS'}
            for record in desired.records:
                if record._type == 'DS' and record.name not in nses:
                    self.supports_warn_or_except('DS w/o NS', 'omitting record')
                    desired.remove_record(record)
            return super()._process_desired_zone(desired)

    def _zone(self, *records):
        zone = Zone('unit.tests.', [])
        for name, data in records:
            zone.add_record(Record.new(zone, name, data))
        return zone

    def _cases(self):
        return product(self.UNMANAGED, (True, False))

    def _changes(self, plan):
        return [
            (c.__class__, c.record.name, c.record._type) for c in plan.changes
        ]

    def test_unsupported_type(self):
        for octodns, strict in self._cases():
            with self.subTest(octodns=octodns, strict_supports=strict):
                provider = self.LiveProvider(strict_supports=strict)
                zone = self._zone(('mx', {**self.MX, 'octodns': octodns}))
                with self.assertNoLogs('HelperProvider', level='WARNING'):
                    self.assertIsNone(provider.plan(zone))
                self.assertEqual(set(), provider.processed.records)
                # the source zone isn't touched
                self.assertEqual(1, len(zone.records))

        # the target does manage this one
        provider = self.LiveProvider(strict_supports=True)
        with self.assertRaises(SupportsException):
            provider.plan(self._zone(('mx', self.MX)))

    def test_unsupported_type_not_in_plan_desired(self):
        for octodns, strict in self._cases():
            with self.subTest(octodns=octodns, strict_supports=strict):
                provider = self.LiveProvider(strict_supports=strict)
                plan = provider.plan(
                    self._zone(
                        ('a', self.A), ('mx', {**self.MX, 'octodns': octodns})
                    )
                )
                self.assertEqual([(Create, 'a', 'A')], self._changes(plan))
                self.assertEqual(
                    [('a', 'A')],
                    [(r.name, r._type) for r in plan.desired.records],
                )

    def test_cross_record_checks(self):
        live = [('sub', self.DS), ('sub', self.NS)]
        for octodns, strict in self._cases():
            with self.subTest(octodns=octodns, strict_supports=strict):
                provider = self.DsNeedsNsProvider(live, strict_supports=strict)
                zone = self._zone(
                    ('sub', self.DS), ('sub', {**self.NS, 'octodns': octodns})
                )
                with self.assertNoLogs('HelperProvider', level='WARNING'):
                    self.assertIsNone(provider.plan(zone))
                self.assertEqual(
                    {'DS', 'NS'}, {r._type for r in provider.processed.records}
                )

        # the check does fire when there's no NS at all
        provider = self.DsNeedsNsProvider(live, strict_supports=True)
        with self.assertRaises(SupportsException):
            provider.plan(self._zone(('sub', self.DS)))

    def test_root_ns(self):
        for supports_root_ns in (True, False):
            for octodns, strict in self._cases():
                with self.subTest(
                    octodns=octodns,
                    strict_supports=strict,
                    supports_root_ns=supports_root_ns,
                ):
                    provider = self.LiveProvider(
                        [('', {**self.NS, 'value': 'live.unit.tests.'})],
                        strict_supports=strict,
                        root_ns_warnings=True,
                    )
                    provider.SUPPORTS_ROOT_NS = supports_root_ns
                    zone = self._zone(('', {**self.NS, 'octodns': octodns}))
                    with self.assertNoLogs('HelperProvider', level='WARNING'):
                        self.assertIsNone(provider.plan(zone))
                    self.assertEqual(
                        supports_root_ns, bool(provider.processed.root_ns)
                    )

    def test_unsupported_features(self):
        # unmanaged records get the same fallback as with strict_supports
        # False, so that desired is in the form providers expect, but w/o an
        # exception or a warning
        dynamic = {
            **self.A,
            'dynamic': {
                'pools': {'one': {'values': [{'value': '1.1.1.1'}]}},
                'rules': [{'pool': 'one'}],
            },
        }
        ptr = {'type': 'PTR', 'ttl': 60, 'values': ['a.tests.', 'b.tests.']}
        for data, expected in (
            (dynamic, self.A),
            (ptr, {'type': 'PTR', 'ttl': 60, 'value': 'a.tests.'}),
        ):
            for octodns, strict in self._cases():
                with self.subTest(
                    octodns=octodns, strict_supports=strict, type=data['type']
                ):
                    provider = self.LiveProvider(strict_supports=strict)
                    zone = self._zone(('x', {**data, 'octodns': octodns}))
                    record = list(zone.records)[0]
                    before = record.data
                    with self.assertNoLogs('HelperProvider', level='WARNING'):
                        self.assertIsNone(provider.plan(zone))
                    processed = list(provider.processed.records)
                    self.assertEqual(1, len(processed))
                    want = {**expected, 'octodns': octodns}
                    want.pop('type')
                    self.assertEqual(want, processed[0].data)
                    # the source record isn't touched
                    self.assertEqual(before, record.data)

            # the target does manage this one
            provider = self.LiveProvider(strict_supports=True)
            with self.assertRaises(SupportsException):
                provider.plan(self._zone(('x', data)))

    def test_unsupported_subnets(self):
        class DynamicProvider(self.LiveProvider):
            SUPPORTS_DYNAMIC = True
            SUPPORTS_DYNAMIC_SUBNETS = False

        data = {
            **self.A,
            'dynamic': {
                'pools': {
                    'one': {'values': [{'value': '1.1.1.1'}]},
                    'two': {'values': [{'value': '2.2.2.2'}]},
                },
                'rules': [
                    {'pool': 'one', 'subnets': ['10.1.0.0/16']},
                    {'pool': 'two'},
                ],
            },
        }
        for octodns, strict in self._cases():
            with self.subTest(octodns=octodns, strict_supports=strict):
                provider = DynamicProvider(strict_supports=strict)
                zone = self._zone(('x', {**data, 'octodns': octodns}))
                with self.assertNoLogs('HelperProvider', level='WARNING'):
                    self.assertIsNone(provider.plan(zone))
                processed = list(provider.processed.records)[0]
                # the subnet rule and the pool only it used are gone
                self.assertEqual(['two'], list(processed.dynamic.pools.keys()))
                self.assertEqual(
                    [{'pool': 'two'}], [r.data for r in processed.dynamic.rules]
                )

        # the target does manage this one, the unused pool is a warning
        provider = DynamicProvider(strict_supports=False)
        with self.assertLogs('HelperProvider', level='WARNING') as lc:
            provider.plan(self._zone(('x', data)))
        self.assertTrue(
            any('skipping pool one' in line for line in lc.output), lc.output
        )

    def test_unsupported_pool_status_and_geo_subnets(self):
        class DynamicProvider(self.LiveProvider):
            SUPPORTS_DYNAMIC = True
            SUPPORTS_DYNAMIC_SUBNETS = False
            SUPPORTS_POOL_VALUE_STATUS = False

        status = {
            **self.A,
            'dynamic': {
                'pools': {
                    'one': {'values': [{'value': '1.1.1.1', 'status': 'up'}]}
                },
                'rules': [{'pool': 'one'}],
            },
        }
        geo_subnets = {
            **self.A,
            'dynamic': {
                'pools': {
                    'one': {'values': [{'value': '1.1.1.1'}]},
                    'two': {'values': [{'value': '2.2.2.2'}]},
                },
                'rules': [
                    {'pool': 'one', 'geos': ['EU'], 'subnets': ['10.1.0.0/16']},
                    {'pool': 'two'},
                ],
            },
        }

        def check_status(record):
            self.assertEqual(
                ['obey'],
                [
                    v['status']
                    for v in record.dynamic.pools['one'].data['values']
                ],
            )

        def check_geo_subnets(record):
            self.assertEqual(
                [{'pool': 'one', 'geos': ['EU']}, {'pool': 'two'}],
                [r.data for r in record.dynamic.rules],
            )

        for data, check in (
            (status, check_status),
            (geo_subnets, check_geo_subnets),
        ):
            for octodns, strict in self._cases():
                with self.subTest(
                    octodns=octodns, strict_supports=strict, check=check
                ):
                    provider = DynamicProvider(strict_supports=strict)
                    zone = self._zone(('x', {**data, 'octodns': octodns}))
                    with self.assertNoLogs('HelperProvider', level='WARNING'):
                        self.assertIsNone(provider.plan(zone))
                    check(list(provider.processed.records)[0])

            # the target does manage this one
            provider = DynamicProvider(strict_supports=True)
            with self.assertRaises(SupportsException):
                provider.plan(self._zone(('x', data)))

    def test_supports_warn_or_except_record(self):
        zone = Zone('unit.tests.', [])
        managed = Record.new(zone, 'a', self.A)
        for strict in (True, False):
            provider = self.LiveProvider(strict_supports=strict)
            for octodns in self.UNMANAGED:
                with self.subTest(octodns=octodns, strict_supports=strict):
                    unmanaged = Record.new(
                        zone, 'a', {**self.A, 'octodns': octodns}
                    )
                    with self.assertLogs('HelperProvider', level='DEBUG') as lc:
                        provider.supports_warn_or_except(
                            'nope', 'falling back', record=unmanaged
                        )
                    self.assertEqual(
                        [
                            'DEBUG:HelperProvider:nope; falling back, not '
                            'managed by this target'
                        ],
                        lc.output,
                    )

        # a managed record behaves as if it hadn't been passed
        provider = self.LiveProvider(strict_supports=True)
        with self.assertRaises(SupportsException) as ctx:
            provider.supports_warn_or_except(
                'nope', 'falling back', record=managed
            )
        self.assertEqual('test: nope', str(ctx.exception))
        provider = self.LiveProvider(strict_supports=False)
        with self.assertLogs('HelperProvider', level='WARNING') as lc:
            provider.supports_warn_or_except(
                'nope', 'falling back', record=managed
            )
        self.assertEqual(
            ['WARNING:HelperProvider:nope; falling back'], lc.output
        )


class TestBaseProviderSubzoneFallbacks(TestCase):
    # Records at or under a configured sub-zone that were let into the zone by
    # its lenient setting, not their own, get fallbacks like any other record

    class DynamicProvider(HelperProvider):
        SUPPORTS_DYNAMIC = True
        SUPPORTS_DYNAMIC_SUBNETS = False
        SUPPORTS_POOL_VALUE_STATUS = False

    def _check(self, provider_class, data, warning, check):
        for name, ignore_subzone_adds in product(
            ('sub', 'www.sub'), (False, True)
        ):
            with self.subTest(
                name=name, ignore_subzone_adds=ignore_subzone_adds
            ):
                zone = Zone(
                    'unit.tests.',
                    ['sub'],
                    ignore_subzone_adds=ignore_subzone_adds,
                )
                record = Record.new(zone, name, data)
                # this is what sources do when the zone is lenient
                zone.add_record(record, lenient=True)
                # data shares its nested dicts with the record
                before = deepcopy(record.data)

                provider = provider_class()
                with self.assertLogs('HelperProvider', level='WARNING') as lc:
                    plan = provider.plan(zone, lenient=True)
                self.assertTrue(
                    any(warning in line for line in lc.output), lc.output
                )
                self.assertEqual(1, len(plan.changes))
                self.assertIsInstance(plan.changes[0], Create)
                check(plan.changes[0].new)

                # the source zone's record isn't touched
                self.assertEqual({record}, zone.records)
                self.assertEqual(before, record.data)

                # strict_supports still wins
                provider.strict_supports = True
                with self.assertRaises(SupportsException):
                    provider.plan(zone, lenient=True)

    def _dynamic(self, value, rule):
        return {
            'type': 'A',
            'ttl': 60,
            'value': '1.2.3.4',
            'dynamic': {
                'pools': {
                    'one': {'values': [value]},
                    'two': {'values': [{'value': '2.2.2.2'}]},
                },
                'rules': [{'pool': 'one', **rule}, {'pool': 'two'}],
            },
        }

    def test_dynamic(self):
        def check(record):
            self.assertFalse(record.dynamic)
            self.assertEqual(['1.2.3.4'], record.values)

        self._check(
            HelperProvider,
            self._dynamic({'value': '1.1.1.1'}, {'geos': ['EU']}),
            'dynamic records not supported',
            check,
        )

    def test_multi_value_ptr(self):
        self._check(
            HelperProvider,
            {'type': 'PTR', 'ttl': 60, 'values': ['a.tests.', 'b.tests.']},
            'multi-value PTR records not supported',
            lambda record: self.assertEqual(['a.tests.'], record.values),
        )

    def test_pool_status(self):
        def check(record):
            self.assertEqual(
                'obey', record.dynamic.pools['one'].data['values'][0]['status']
            )

        self._check(
            self.DynamicProvider,
            self._dynamic(
                {'value': '1.1.1.1', 'status': 'up'}, {'geos': ['EU']}
            ),
            '"status" flag used in pools one',
            check,
        )

    def test_subnet_rules(self):
        self._check(
            self.DynamicProvider,
            self._dynamic({'value': '1.1.1.1'}, {'subnets': ['10.1.0.0/16']}),
            'rule 1 contains unsupported subnet matching',
            lambda record: self.assertEqual(
                [{'pool': 'two'}], [r.data for r in record.dynamic.rules]
            ),
        )


class TestBaseProviderSupportsRootNs(TestCase):
    class Provider(BaseProvider):
        log = getLogger('Provider')

        SUPPORTS = set(('A', 'NS'))
        SUPPORTS_GEO = False
        SUPPORTS_ROOT_NS = False

        strict_supports = False

        def __init__(self, existing=None):
            super().__init__('test')
            self.existing = existing

        def populate(self, zone, target=False, lenient=False):
            if self.existing:
                for record in self.existing.records:
                    zone.add_record(record)
                return True
            return False

    zone = Zone('unit.tests.', [])
    a_record = Record.new(
        zone,
        'ptr',
        {'type': 'A', 'ttl': 3600, 'values': ['1.2.3.4', '2.3.4.5']},
    )
    ns_record = Record.new(
        zone,
        'sub',
        {'type': 'NS', 'ttl': 3600, 'values': ['ns2.foo.com.', 'ns2.bar.com.']},
    )
    no_root = zone.copy()
    no_root.add_record(a_record)
    no_root.add_record(ns_record)

    root_ns_record = Record.new(
        zone,
        '',
        {'type': 'NS', 'ttl': 3600, 'values': ['ns1.foo.com.', 'ns1.bar.com.']},
    )
    has_root = no_root.copy()
    has_root.add_record(root_ns_record)

    other_root_ns_record = Record.new(
        zone,
        '',
        {'type': 'NS', 'ttl': 3600, 'values': ['ns4.foo.com.', 'ns4.bar.com.']},
    )
    different_root = no_root.copy()
    different_root.add_record(other_root_ns_record)

    # False

    def test_supports_root_ns_false_matches(self):
        # provider has a matching existing root record
        provider = self.Provider(self.has_root)
        provider.strict_supports = False
        provider.SUPPORTS_ROOT_NS = False

        # matching root NS in the desired
        plan = provider.plan(self.has_root)

        # no root ns upport on the target provider so doesn't matter, still no
        # changes
        self.assertFalse(plan)

        # plan again with strict_supports enabled, we should get an exception
        # b/c we have something configured that can't be managed
        provider.strict_supports = True
        with self.assertRaises(SupportsException) as ctx:
            provider.plan(self.has_root)
        self.assertEqual(
            'test: root NS record not supported for unit.tests.',
            str(ctx.exception),
        )

    def test_supports_root_ns_false_different(self):
        # provider has a non-matching existing record
        provider = self.Provider(self.different_root)
        provider.strict_supports = False
        provider.SUPPORTS_ROOT_NS = False

        # different root is in the desired
        plan = provider.plan(self.has_root)

        # the mismatch doesn't matter since we can't manage the records
        # anyway, they will have been removed from the desired and existing.
        self.assertFalse(plan)

        # plan again with strict_supports enabled, we should get an exception
        # b/c we have something configured that can't be managed (doesn't
        # matter that it's a mismatch)
        provider.strict_supports = True
        with self.assertRaises(SupportsException) as ctx:
            provider.plan(self.has_root)
        self.assertEqual(
            'test: root NS record not supported for unit.tests.',
            str(ctx.exception),
        )

    def test_supports_root_ns_false_missing(self):
        # provider has an existing record
        provider = self.Provider(self.has_root)
        provider.strict_supports = False
        provider.SUPPORTS_ROOT_NS = False

        # desired doesn't have a root
        plan = provider.plan(self.no_root)

        # the mismatch doesn't matter since we can't manage the records
        # anyway, they will have been removed from the desired and existing.
        self.assertFalse(plan)

        # plan again with strict supports enabled, no change since desired
        # isn't asking to manage root
        provider.strict_supports = True
        plan = provider.plan(self.no_root)
        self.assertFalse(plan)

    def test_supports_root_ns_false_create_zone(self):
        # provider has no existing records (create)
        provider = self.Provider()
        provider.strict_supports = False
        provider.SUPPORTS_ROOT_NS = False

        # case where we have a root NS in the desired
        plan = provider.plan(self.has_root)

        # no support for root NS so we only create the other two records
        self.assertTrue(plan)
        self.assertEqual(2, len(plan.changes))

        # plan again with strict supports enabled, we'll get an exception b/c
        # the target provider can't manage something in desired
        provider.strict_supports = True
        with self.assertRaises(SupportsException) as ctx:
            provider.plan(self.has_root)
        self.assertEqual(
            'test: root NS record not supported for unit.tests.',
            str(ctx.exception),
        )

    def test_supports_root_ns_false_create_zone_missing(self):
        # provider has no existing records (create)
        provider = self.Provider()
        provider.SUPPORTS_ROOT_NS = False

        # case where we have a root NS in the desired
        plan = provider.plan(self.no_root)

        # no support for root NS so we only create the other two records
        self.assertTrue(plan)
        self.assertEqual(2, len(plan.changes))

        # plan again with strict supports enabled, same result since we're not
        # asking for a root NS it's just the 2 other changes
        provider.strict_supports = True
        plan = provider.plan(self.no_root)
        self.assertTrue(plan)
        self.assertEqual(2, len(plan.changes))

    # True

    def test_supports_root_ns_true_matches(self):
        # provider has a matching existing root record
        provider = self.Provider(self.has_root)
        provider.SUPPORTS_ROOT_NS = True

        # same root NS in the desired
        plan = provider.plan(self.has_root)

        # root NS is supported in the target provider, but they match so no
        # change
        self.assertFalse(plan)

        # again with strict supports enabled, no difference
        provider.strict_supports = True
        plan = provider.plan(self.has_root)
        self.assertFalse(plan)

    def test_supports_root_ns_true_different(self):
        # provider has a non-matching existing record
        provider = self.Provider(self.different_root)
        provider.SUPPORTS_ROOT_NS = True

        # non-matching root NS in the desired
        plan = provider.plan(self.has_root)

        # root NS mismatch in a target provider that supports it, we'll see the
        # change
        self.assertTrue(plan)
        change = plan.changes[0]
        self.assertEqual(self.other_root_ns_record, change.existing)
        self.assertEqual(self.root_ns_record, change.new)

        # again with strict supports enabled, no difference, we see the change
        provider.strict_supports = True
        plan = provider.plan(self.has_root)
        self.assertTrue(plan)
        change = plan.changes[0]
        self.assertEqual(self.other_root_ns_record, change.existing)
        self.assertEqual(self.root_ns_record, change.new)

    def test_supports_root_ns_true_missing(self):
        # provider has a matching existing root record
        provider = self.Provider(self.has_root)
        provider.SUPPORTS_ROOT_NS = True

        # there's no root record in the desired
        plan = provider.plan(self.no_root)

        # the existing root NS in the target is left alone/as is since we
        # aren't configured with one to manage
        self.assertFalse(plan)

        # again with strict supports enabled, no difference as non-configured
        # root NS is a special case that we always just warn about. This is
        # because we can't known them before it's created and some people may
        # choose to just leave them unmanaged undefinitely which has been the
        # behavior up until now.
        provider.strict_supports = True
        plan = provider.plan(self.no_root)
        self.assertFalse(plan)

    def test_supports_root_ns_true_create_zone(self):
        # provider has no existing records (create)
        provider = self.Provider()
        provider.SUPPORTS_ROOT_NS = True

        # case where we have a root NS in the desired
        plan = provider.plan(self.has_root)

        # there's no existing root record since we're creating the zone so
        # we'll get a plan that creates everything, including it
        self.assertTrue(plan)
        self.assertEqual(3, len(plan.changes))
        change = [
            c for c in plan.changes if c.new.name == '' and c.new._type == 'NS'
        ][0]
        self.assertFalse(change.existing)
        self.assertEqual(self.root_ns_record, change.new)

        # again with strict supports enabled, no difference, we see all 3
        # changes
        provider.strict_supports = True
        plan = provider.plan(self.has_root)
        self.assertTrue(plan)
        self.assertEqual(3, len(plan.changes))
        change = [
            c for c in plan.changes if c.new.name == '' and c.new._type == 'NS'
        ][0]
        self.assertFalse(change.existing)
        self.assertEqual(self.root_ns_record, change.new)

    def test_supports_root_ns_true_create_zone_missing(self):
        # provider has no existing records (create)
        provider = self.Provider()
        provider.SUPPORTS_ROOT_NS = True

        # we don't have a root NS configured so we'll ignore them and just
        # manage the other records
        plan = provider.plan(self.no_root)
        self.assertEqual(2, len(plan.changes))

        # again with strict supports enabled, we'd normally throw an exception,
        # but since this is a create and we often can't know the root NS values
        # before the zone is created it's special cased and will only warn
        provider.strict_supports = True
        plan = provider.plan(self.no_root)
        self.assertEqual(2, len(plan.changes))
