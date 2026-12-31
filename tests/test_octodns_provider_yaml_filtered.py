from unittest import TestCase

from helpers import TemporaryDirectory

from octodns.processor.acme import AcmeManagingProcessor
from octodns.processor.base import BaseProcessor
from octodns.processor.filter import (
    IgnoreRootNsFilter,
    NetworkValueRejectlistFilter,
    TypeAllowlistFilter,
    TypeRejectlistFilter,
)
from octodns.processor.ownership import OwnershipProcessor
from octodns.provider.yaml import YamlProvider
from octodns.record import Record
from octodns.zone import Zone


class RestoreRecords(BaseProcessor):
    def process_source_and_target_zones(
        self, desired, existing, target, lenient=False
    ):
        existing.add_record(
            Record.new(
                existing,
                'manual',
                {'type': 'TXT', 'ttl': 3600, 'value': 'keep me'},
            ),
            replace=True,
        )
        return desired, existing


class TestYamlProviderFilteredRecords(TestCase):
    def records(self, provider):
        zone = Zone('unit.tests.', [])
        provider.populate(zone, target=True)
        return {(r.name, r._type): r.data for r in zone.records}

    def setup_provider(self, directory, split=False):
        kwargs = {'split_extension': '.'} if split else {}
        provider = YamlProvider(
            'target', directory, escaped_semicolons=True, **kwargs
        )
        initial = Zone('unit.tests.', [])
        for name, data in [
            ('', {'type': 'NS', 'ttl': 3600, 'values': ['ns1.example.com.']}),
            ('manual', {'type': 'TXT', 'ttl': 60, 'value': 'keep me'}),
            (
                '_acme-challenge',
                {'type': 'TXT', 'ttl': 3600, 'value': 'challenge'},
            ),
            ('lan', {'type': 'A', 'ttl': 3600, 'value': '192.168.0.1'}),
            ('old', {'type': 'A', 'ttl': 3600, 'value': '192.0.2.2'}),
        ]:
            initial.add_record(Record.new(initial, name, data))
        provider.apply(provider.plan(initial))
        return provider

    def desired(self):
        zone = Zone('unit.tests.', [])
        for name, data in [
            ('', {'type': 'NS', 'ttl': 3600, 'values': ['ns1.example.com.']}),
            ('www', {'type': 'A', 'ttl': 3600, 'value': '192.0.2.1'}),
        ]:
            zone.add_record(Record.new(zone, name, data))
        return zone

    def test_preserves_filtered_records(self):
        for split in (False, True):
            with self.subTest(split=split), TemporaryDirectory() as td:
                provider = self.setup_provider(td.dirname, split=split)
                before = self.records(provider)
                processors = [
                    IgnoreRootNsFilter('root'),
                    AcmeManagingProcessor('acme'),
                    TypeRejectlistFilter('txt', ['TXT']),
                    NetworkValueRejectlistFilter('lan', ['192.168.0.0/16']),
                ]
                plan = provider.plan(self.desired(), processors=processors)
                provider.apply(plan)
                after = self.records(provider)
                for key in [
                    ('', 'NS'),
                    ('manual', 'TXT'),
                    ('_acme-challenge', 'TXT'),
                    ('lan', 'A'),
                ]:
                    self.assertEqual(before[key], after.get(key))
                self.assertIn(('www', 'A'), after)
                self.assertNotIn(('old', 'A'), after)

    def test_include_target_false_still_deletes(self):
        with TemporaryDirectory() as td:
            provider = self.setup_provider(td.dirname)
            processors = [
                TypeRejectlistFilter('txt', ['TXT'], include_target=False)
            ]
            provider.apply(provider.plan(self.desired(), processors=processors))
            self.assertNotIn(('manual', 'TXT'), self.records(provider))

    def test_preserved_record_not_duplicated(self):
        with TemporaryDirectory() as td:
            provider = self.setup_provider(td.dirname)
            processors = [
                TypeAllowlistFilter('a', ['A', 'NS']),
                RestoreRecords('restore'),
            ]
            provider.apply(provider.plan(self.desired(), processors=processors))
            self.assertEqual(
                'keep me', self.records(provider)[('manual', 'TXT')]['value']
            )

    def test_preserved_when_plan_is_rebuilt(self):
        with TemporaryDirectory() as td:
            provider = self.setup_provider(td.dirname)
            processors = [TypeAllowlistFilter('a', ['A', 'NS'])]
            desired = self.desired()
            owner = OwnershipProcessor('owner')
            desired = owner.process_source_zone(desired, [])
            plan = provider.plan(desired, processors=processors)
            rebuilt = owner.process_plan(plan, [], provider)
            self.assertIsNot(plan, rebuilt)
            provider.apply(rebuilt)
            self.assertIn(('manual', 'TXT'), self.records(provider))
