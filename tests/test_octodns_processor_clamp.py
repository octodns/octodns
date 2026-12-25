from unittest import TestCase

from octodns.processor.clamp import TTLArgumentException, TtlClampProcessor
from octodns.record.base import Record
from octodns.zone import Zone


class TestClampProcessor(TestCase):

    def test_processor_min(self):
        "Test the processor for clamping to the minimum"
        min_ttl = 42
        processor = TtlClampProcessor('test', min_ttl=min_ttl)

        too_low_ttl = 23
        self.assertLess(too_low_ttl, min_ttl)

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone, '', {'type': 'TXT', 'ttl': too_low_ttl, 'value': 'foo'}
            )
        )

        processed_zone = processor.process_source_zone(zone.copy(), None)
        self.assertNotEqual(zone, processed_zone)

        self.assertEqual(len(processed_zone.records), len(zone.records))
        self.assertEqual(len(processed_zone.records), 1)
        self.assertEqual(processed_zone.records.pop().ttl, min_ttl)

    def test_processor_max(self):
        "Test the processor for clamping to the maximum"
        max_ttl = 4711
        processor = TtlClampProcessor('test', max_ttl=max_ttl)

        too_high_ttl = max_ttl + 1
        self.assertLess(max_ttl, too_high_ttl)

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone, '', {'type': 'TXT', 'ttl': too_high_ttl, 'value': 'foo'}
            )
        )

        processed_zone = processor.process_source_zone(zone.copy(), None)
        self.assertNotEqual(zone, processed_zone)

        self.assertEqual(len(processed_zone.records), len(zone.records))
        self.assertEqual(len(processed_zone.records), 1)
        self.assertEqual(processed_zone.records.pop().ttl, max_ttl)

    def test_processor_maxmin(self):
        "Test the processor for unlogical arguments"
        min_ttl = 42
        max_ttl = 23
        self.assertRaises(
            TTLArgumentException,
            TtlClampProcessor,
            'test',
            min_ttl=min_ttl,
            max_ttl=max_ttl,
        )

    def test_processor_minmax(self):
        "Test the processor for clamping both min and max values"
        min_ttl = 42
        max_ttl = 4711
        processor = TtlClampProcessor('test', min_ttl=min_ttl, max_ttl=max_ttl)

        too_low_ttl = min_ttl - 1
        too_high_ttl = max_ttl + 1
        self.assertLess(too_low_ttl, min_ttl)
        self.assertLess(too_low_ttl, min_ttl)
        self.assertLess(max_ttl, too_high_ttl)

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone,
                'high',
                {'type': 'TXT', 'ttl': too_high_ttl, 'value': 'high'},
            )
        )
        zone.add_record(
            Record.new(
                zone, 'low', {'type': 'TXT', 'ttl': too_low_ttl, 'value': 'low'}
            )
        )

        processed_zone = processor.process_source_zone(zone.copy(), None)
        self.assertNotEqual(zone, processed_zone)

        processed_records = sorted(
            list(processed_zone.records), key=lambda r: r.ttl
        )
        self.assertEqual(len(processed_records), 2)

        self.assertEqual(processed_records[0].ttl, min_ttl)
        self.assertEqual(processed_records[1].ttl, max_ttl)

    def test_processor_noclamp(self):
        "Test the processor for working with TTLs not requiring any clamping"
        min_ttl = 23
        max_ttl = 4711
        processor = TtlClampProcessor('test', min_ttl=min_ttl, max_ttl=max_ttl)

        ttl = 42

        self.assertLess(min_ttl, ttl)
        self.assertLess(ttl, max_ttl)

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(zone, '', {'type': 'TXT', 'ttl': ttl, 'value': 'foo'})
        )

        processed_zone = processor.process_source_zone(zone.copy(), None)
        self.assertEqual(processed_zone.records.pop().ttl, ttl)

    def test_processor_does_not_modify_original(self):
        "Test the processor replaces clamped records rather than modifying them"
        processor = TtlClampProcessor('test', min_ttl=42, max_ttl=4711)

        zone = Zone('unit.tests.', [])
        low = Record.new(
            zone, 'low', {'type': 'TXT', 'ttl': 23, 'value': 'low'}
        )
        zone.add_record(low)
        high = Record.new(
            zone, 'high', {'type': 'TXT', 'ttl': 4712, 'value': 'high'}
        )
        zone.add_record(high)
        ok = Record.new(zone, 'ok', {'type': 'TXT', 'ttl': 300, 'value': 'ok'})
        zone.add_record(ok)

        # copy shares the Record objects with the original zone
        processed_zone = processor.process_source_zone(zone.copy(), None)

        # the original record objects are untouched
        self.assertEqual(low.ttl, 23)
        self.assertEqual(high.ttl, 4712)
        self.assertEqual(ok.ttl, 300)
        # as is the zone they came from
        self.assertEqual(
            {'low': 23, 'high': 4712, 'ok': 300},
            {r.name: r.ttl for r in zone.records},
        )

        # the processed zone has the clamped values
        processed = {r.name: r for r in processed_zone.records}
        self.assertEqual(
            {'low': 42, 'high': 4711, 'ok': 300},
            {n: r.ttl for n, r in processed.items()},
        )
        # clamped records were replaced with copies
        self.assertIsNot(processed['low'], low)
        self.assertIsNot(processed['high'], high)
        # records that didn't need clamping are left as-is
        self.assertIs(processed['ok'], ok)

    def test_processor_only_changes_ttl(self):
        "Test the processor leaves the values of clamped records unchanged"
        processor = TtlClampProcessor('test', min_ttl=300)

        zone = Zone('unit.tests.', [])
        datas = {
            # empty and quote-wrapped values, which Record.copy has to preserve
            'empty': {'type': 'TXT', 'ttl': 60, 'value': ''},
            'some-empty': {'type': 'TXT', 'ttl': 60, 'values': ['', 'foo']},
            'quoted': {'type': 'TXT', 'ttl': 60, 'value': '""foo""'},
            'spf': {'type': 'SPF', 'ttl': 60, 'values': ['', '""foo""']},
            # multi-value and single-value records
            'a': {'type': 'A', 'ttl': 60, 'values': ['1.2.3.4', '2.3.4.5']},
            'cname': {'type': 'CNAME', 'ttl': 60, 'value': 'unit.tests.'},
        }
        originals = {}
        for name, data in datas.items():
            record = Record.new(zone, name, data, lenient=True)
            zone.add_record(record)
            originals[name] = record
        expected = {
            'empty': [''],
            'some-empty': ['', 'foo'],
            'quoted': ['"foo"'],
            'spf': ['', '"foo"'],
            'a': ['1.2.3.4', '2.3.4.5'],
        }
        # make sure we're starting with what we expect
        for name, values in expected.items():
            self.assertEqual(values, originals[name].values)

        processed_zone = processor.process_source_zone(zone.copy(), None)

        processed = {r.name: r for r in processed_zone.records}
        self.assertEqual(len(datas), len(processed))
        for name, record in processed.items():
            original = originals[name]
            self.assertIsNot(record, original)
            self.assertEqual(300, record.ttl)
            self.assertEqual(60, original.ttl)
        for name, values in expected.items():
            self.assertEqual(values, processed[name].values)
            # the list isn't shared with the original
            self.assertIsNot(processed[name].values, originals[name].values)
        self.assertEqual('unit.tests.', processed['cname'].value)
