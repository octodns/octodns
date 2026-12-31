from unittest import TestCase
from unittest.mock import MagicMock, call, patch

from octodns.processor.spf import (
    SpfDnsLookupException,
    SpfDnsLookupProcessor,
    SpfValueException,
)
from octodns.record.base import Record
from octodns.zone import Zone


class TestSpfDnsLookupProcessor(TestCase):
    def test_get_spf_from_txt_values(self):
        processor = SpfDnsLookupProcessor('test')

        # Used in logging
        record = Record.new(
            Zone('unit.tests.', []),
            '',
            {'type': 'TXT', 'ttl': 86400, 'values': ['']},
        )

        self.assertIsNone(
            processor._get_spf_from_txt_values(
                record, ['v=DMARC1\\; p=reject\\;']
            )
        )

        self.assertEqual(
            'v=spf1 include:example.com ~all',
            processor._get_spf_from_txt_values(
                record,
                ['v=DMARC1\\; p=reject\\;', 'v=spf1 include:example.com ~all'],
            ),
        )

        with self.assertRaises(SpfValueException):
            processor._get_spf_from_txt_values(
                record,
                [
                    'v=spf1 include:example.com ~all',
                    'v=spf1 include:example.com ~all',
                ],
            )

        # Missing "all" or "redirect" at the end
        self.assertEqual(
            'v=spf1 include:example.com',
            processor._get_spf_from_txt_values(
                record,
                ['v=spf1 include:example.com', 'v=DMARC1\\; p=reject\\;'],
            ),
        )

        self.assertEqual(
            'v=spf1 +mx redirect=example.com',
            processor._get_spf_from_txt_values(
                record,
                ['v=spf1 +mx redirect=example.com', 'v=DMARC1\\; p=reject\\;'],
            ),
        )

        # the version is case-insensitive and may stand alone, with no
        # mechanisms after it, but it must be a whole term
        self.assertEqual(
            'V=SPF1', processor._get_spf_from_txt_values(record, ['V=SPF1'])
        )
        self.assertIsNone(
            processor._get_spf_from_txt_values(record, ['v=spf10 -all'])
        )
        with self.assertRaises(SpfValueException):
            processor._get_spf_from_txt_values(
                record, ['V=SPF1 -all', 'v=spf1']
            )

    @patch('dns.resolver.resolve')
    def test_processor(self, resolver_mock):
        processor = SpfDnsLookupProcessor('test')
        self.assertEqual('test', processor.name)

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': ['v=DMARC1\\; p=reject\\;'],
                },
            )
        )
        zone.add_record(
            Record.new(
                zone, '', {'type': 'A', 'ttl': 86400, 'value': '1.2.3.4'}
            )
        )

        self.assertEqual(zone, processor.process_source_zone(zone, None))

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': [
                        'v=spf1 a include:example.com ~all',
                        'v=DMARC1\\; p=reject\\;',
                    ],
                },
            )
        )

        resolver_mock.reset_mock(return_value=True, side_effect=True)
        txt_value_mock = MagicMock()
        txt_value_mock.to_text.return_value = '"v=spf1 -all"'
        resolver_mock.return_value = [txt_value_mock]

        self.assertEqual(zone, processor.process_source_zone(zone, None))
        resolver_mock.assert_called_once_with('example.com', 'TXT')

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': [
                        'v=spf1 a ip4:1.2.3.4 ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334 -all',
                        'v=DMARC1\\; p=reject\\;',
                    ],
                },
            )
        )

        self.assertEqual(zone, processor.process_source_zone(zone, None))

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': [
                        'v=spf1 a mx exists:example.com a a a a a a a a ~all',
                        'v=DMARC1\\; p=reject\\;',
                    ],
                },
            )
        )

        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': [
                        'v=spf1 include:example.com -all',
                        'v=DMARC1\\; p=reject\\;',
                    ],
                },
            )
        )

        resolver_mock.reset_mock(return_value=True, side_effect=True)
        txt_value_mock = MagicMock()
        txt_value_mock.to_text.return_value = (
            '"v=spf1 a a a a a a a a a a a -all"'
        )
        resolver_mock.return_value = [txt_value_mock]

        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)
        resolver_mock.assert_called_once_with('example.com', 'TXT')

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': [
                        'v=spf1 include:example.com -all',
                        'v=DMARC1\\; p=reject\\;',
                    ],
                },
            )
        )

        resolver_mock.reset_mock(return_value=True, side_effect=True)
        txt_value_mock = MagicMock()
        txt_value_mock.to_text.return_value = (
            '"v=spf1 ip4:1.2.3.4" " ip4:4.3.2.1 -all"'
        )
        resolver_mock.return_value = [txt_value_mock]

        self.assertEqual(zone, processor.process_source_zone(zone, None))
        resolver_mock.assert_called_once_with('example.com', 'TXT')

        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': [
                        'v=spf1 include:example.com -all',
                        'v=DMARC1\\; p=reject\\;',
                    ],
                },
            )
        )

        resolver_mock.reset_mock(return_value=True, side_effect=True)
        first_txt_value_mock = MagicMock()
        first_txt_value_mock.to_text.return_value = (
            '"v=spf1 include:_spf.example.com -all"'
        )
        second_txt_value_mock = MagicMock()
        second_txt_value_mock.to_text.return_value = '"v=spf1 a -all"'
        resolver_mock.side_effect = [
            [first_txt_value_mock],
            [second_txt_value_mock],
        ]

        self.assertEqual(zone, processor.process_source_zone(zone, None))
        resolver_mock.assert_has_calls(
            [call('example.com', 'TXT'), call('_spf.example.com', 'TXT')]
        )

    def test_processor_with_long_txt_value(self):
        processor = SpfDnsLookupProcessor('test')
        zone = Zone('unit.tests.', [])

        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'value': (
                        'v=spf1 ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334 ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334'
                        ' ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334 ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334'
                        ' ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334 ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334'
                        ' ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334 ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334'
                        ' ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334 ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334'
                        ' ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334 ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334'
                        ' ip6:2001:0db8:85a3:0000:0000:8a2e:0370:7334 ~all'
                    ),
                },
            )
        )

        self.assertEqual(zone, processor.process_source_zone(zone, None))

    @patch('dns.resolver.resolve')
    def test_processor_with_lenient_record(self, resolver_mock):
        processor = SpfDnsLookupProcessor('test')
        zone = Zone('unit.tests.', [])

        lenient = Record.new(
            zone,
            'lenient',
            {
                'type': 'TXT',
                'ttl': 86400,
                'value': 'v=spf1 a a a a a a a a a a a ~all',
                'octodns': {'lenient': True},
            },
        )
        zone.add_record(lenient)

        self.assertEqual(zone, processor.process_source_zone(zone, None))
        resolver_mock.assert_not_called()

    @patch('dns.resolver.resolve')
    def test_processor_errors_on_too_many_spf_values(self, resolver_mock):
        processor = SpfDnsLookupProcessor('test')
        zone = Zone('unit.tests.', [])

        record = Record.new(
            zone,
            '',
            {
                'type': 'TXT',
                'ttl': 86400,
                'values': [
                    'v=spf1 include:_spf.google.com ~all',
                    'v=spf1 include:mailgun.org ~all',
                ],
            },
        )
        zone.add_record(record)

        with self.assertRaises(SpfValueException):
            processor.process_source_zone(zone, None)
        resolver_mock.assert_not_called()

    @patch('dns.resolver.resolve')
    def test_processor_errors_ptr_mechanisms(self, resolver_mock):
        processor = SpfDnsLookupProcessor('test')
        zone = Zone('unit.tests.', [])

        zone.add_record(
            Record.new(
                zone,
                '',
                {'type': 'TXT', 'ttl': 86400, 'values': ['v=spf1 ptr ~all']},
            )
        )

        with self.assertRaises(SpfValueException) as context:
            processor.process_source_zone(zone, None)
        self.assertEqual(
            'unit.tests. uses the deprecated ptr mechanism',
            str(context.exception),
        )
        resolver_mock.assert_not_called()

        zone = Zone('unit.tests.', [])

        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': ['v=spf1 ptr:example.com ~all'],
                },
            )
        )

        resolver_mock.reset_mock(return_value=True, side_effect=True)

        with self.assertRaises(SpfValueException) as context:
            processor.process_source_zone(zone, None)
        self.assertEqual(
            'unit.tests. uses the deprecated ptr mechanism',
            str(context.exception),
        )
        resolver_mock.assert_not_called()

        zone = Zone('unit.tests.', [])

        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': ['v=spf1 include:example.com ~all'],
                },
            )
        )

        resolver_mock.reset_mock(return_value=True, side_effect=True)
        txt_value_mock = MagicMock()
        txt_value_mock.to_text.return_value = '"v=spf1 ptr -all"'
        resolver_mock.return_value = [txt_value_mock]

        with self.assertRaises(SpfValueException) as context:
            processor.process_source_zone(zone, None)
        self.assertEqual(
            'unit.tests. uses the deprecated ptr mechanism',
            str(context.exception),
        )
        resolver_mock.assert_called_once_with('example.com', 'TXT')

    @patch('dns.resolver.resolve')
    def test_processor_errors_on_recursive_include_mechanism(
        self, resolver_mock
    ):
        processor = SpfDnsLookupProcessor('test')
        zone = Zone('unit.tests.', [])

        zone.add_record(
            Record.new(
                zone,
                '',
                {
                    'type': 'TXT',
                    'ttl': 86400,
                    'values': ['v=spf1 include:example.com ~all'],
                },
            )
        )

        txt_value_mock = MagicMock()
        txt_value_mock.to_text.return_value = (
            '"v=spf1 include:example.com ~all"'
        )
        resolver_mock.return_value = [txt_value_mock]

        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)
        resolver_mock.assert_called_with('example.com', 'TXT')

    @patch('dns.resolver.resolve')
    def test_processor_with_qualifiers(self, resolver_mock):
        processor = SpfDnsLookupProcessor('test')

        def build_zone(value):
            zone = Zone('unit.tests.', [])
            zone.add_record(
                Record.new(
                    zone, '', {'type': 'TXT', 'ttl': 86400, 'value': value}
                )
            )
            return zone

        txt_value_mock = MagicMock()
        for qualifier in ('+', '-', '~', '?'):
            # 10 lookups is fine
            mechanisms = f'{qualifier}a {qualifier}mx:example.com ' * 5
            zone = build_zone(f'v=spf1 {mechanisms}~all')
            self.assertEqual(zone, processor.process_source_zone(zone, None))

            # 11 is too many
            zone = build_zone(
                f'v=spf1 {mechanisms}{qualifier}exists:example.com ~all'
            )
            with self.assertRaises(SpfDnsLookupException):
                processor.process_source_zone(zone, None)

            # ptr is deprecated
            zone = build_zone(f'v=spf1 {qualifier}ptr ~all')
            with self.assertRaises(SpfValueException):
                processor.process_source_zone(zone, None)

            # includes are followed
            zone = build_zone(f'v=spf1 {qualifier}include:example.com ~all')
            resolver_mock.reset_mock()
            txt_value_mock.to_text.return_value = f'"v=spf1 {mechanisms}-all"'
            resolver_mock.return_value = [txt_value_mock]
            with self.assertRaises(SpfDnsLookupException):
                processor.process_source_zone(zone, None)
            resolver_mock.assert_called_once_with('example.com', 'TXT')

    @patch('dns.resolver.resolve')
    def test_processor_ignores_case(self, resolver_mock):
        processor = SpfDnsLookupProcessor('test')

        def build_zone(value):
            zone = Zone('unit.tests.', [])
            zone.add_record(
                Record.new(
                    zone, '', {'type': 'TXT', 'ttl': 86400, 'value': value}
                )
            )
            return zone

        # 10 lookups is fine
        mechanisms = 'A MX:example.com ' * 5
        zone = build_zone(f'v=spf1 {mechanisms}IP4:192.0.2.0/24 -ALL')
        self.assertEqual(zone, processor.process_source_zone(zone, None))

        # 11 is too many
        zone = build_zone(f'v=spf1 {mechanisms}Exists:example.com -ALL')
        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)

        # ptr is deprecated
        zone = build_zone('v=spf1 PTR ~all')
        with self.assertRaises(SpfValueException):
            processor.process_source_zone(zone, None)

        # the version itself is case-insensitive too
        zone = build_zone('V=SPF1 PTR ~all')
        with self.assertRaises(SpfValueException):
            processor.process_source_zone(zone, None)

        # includes and redirects are followed
        txt_value_mock = MagicMock()
        txt_value_mock.to_text.return_value = f'"v=spf1 {mechanisms}-all"'
        resolver_mock.return_value = [txt_value_mock]
        for value in (
            'v=spf1 Include:example.com ~all',
            'v=spf1 REDIRECT=example.com',
        ):
            resolver_mock.reset_mock()
            zone = build_zone(value)
            with self.assertRaises(SpfDnsLookupException):
                processor.process_source_zone(zone, None)
            resolver_mock.assert_called_once_with('example.com', 'TXT')

        # a redirect is ignored when there's an all
        resolver_mock.reset_mock()
        zone = build_zone('v=spf1 Redirect=example.com -ALL')
        self.assertEqual(zone, processor.process_source_zone(zone, None))
        resolver_mock.assert_not_called()

    @patch('dns.resolver.resolve')
    def test_processor_include_with_macro(self, resolver_mock):
        processor = SpfDnsLookupProcessor('test')

        def build_zone(value):
            zone = Zone('unit.tests.', [])
            zone.add_record(
                Record.new(
                    zone, '', {'type': 'TXT', 'ttl': 86400, 'value': value}
                )
            )
            return zone

        # Macros are expanded for each message, so there's nothing to resolve
        zone = build_zone(
            'v=spf1 include:%{ir}.example.com ?include:%{d}.example.com ~all'
        )
        self.assertEqual(zone, processor.process_source_zone(zone, None))
        resolver_mock.assert_not_called()

        # They still count as a lookup each, 10 lookups is fine
        mechanisms = 'a mx ' * 4 + 'a '
        zone = build_zone(
            f'v=spf1 {mechanisms}include:%{{ir}}.example.com ~all'
        )
        self.assertEqual(zone, processor.process_source_zone(zone, None))
        # 11 is too many
        zone = build_zone(
            f'v=spf1 {mechanisms}include:%{{ir}}.example.com mx ~all'
        )
        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)
        resolver_mock.assert_not_called()

    @patch('dns.resolver.resolve')
    def test_processor_limit_on_last_term(self, resolver_mock):
        processor = SpfDnsLookupProcessor('test')

        def build_zone(value):
            zone = Zone('unit.tests.', [])
            zone.add_record(
                Record.new(
                    zone, '', {'type': 'TXT', 'ttl': 86400, 'value': value}
                )
            )
            return zone

        nine = ' '.join(['a'] * 9)
        for term in (
            'a',
            'mx',
            'exists:example.com',
            'redirect=%{d}.example.com',
            'include:%{ir}.example.com',
        ):
            # 10 lookups is fine
            zone = build_zone(f'v=spf1 {nine} {term}')
            self.assertEqual(zone, processor.process_source_zone(zone, None))

            # 11 is too many, even when nothing follows the last one
            zone = build_zone(f'v=spf1 {nine} a {term}')
            with self.assertRaises(SpfDnsLookupException):
                processor.process_source_zone(zone, None)

        # An include that's over the limit isn't resolved
        zone = build_zone(f'v=spf1 {nine} a include:example.com')
        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)
        resolver_mock.assert_not_called()

        # The last term of an included record can be the one over the limit
        txt_value_mock = MagicMock()
        resolver_mock.return_value = [txt_value_mock]
        zone = build_zone('v=spf1 include:example.com')
        txt_value_mock.to_text.return_value = f'"v=spf1 {nine}"'
        self.assertEqual(zone, processor.process_source_zone(zone, None))
        txt_value_mock.to_text.return_value = f'"v=spf1 {nine} a"'
        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)

    @patch('dns.resolver.resolve')
    def test_processor_redirect(self, resolver_mock):
        processor = SpfDnsLookupProcessor('test')

        def build_zone(value):
            zone = Zone('unit.tests.', [])
            zone.add_record(
                Record.new(
                    zone, '', {'type': 'TXT', 'ttl': 86400, 'value': value}
                )
            )
            return zone

        txt_value_mock = MagicMock()
        resolver_mock.return_value = [txt_value_mock]
        nine = ' '.join(['a'] * 9)

        # The redirect and the lookups of its target add up to 10
        zone = build_zone('v=spf1 redirect=example.com')
        txt_value_mock.to_text.return_value = f'"v=spf1 {nine} -all"'
        self.assertEqual(zone, processor.process_source_zone(zone, None))
        resolver_mock.assert_called_once_with('example.com', 'TXT')

        # 11 is too many
        txt_value_mock.to_text.return_value = f'"v=spf1 {nine} mx -all"'
        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)

        # A redirect to itself hits the limit
        txt_value_mock.to_text.return_value = '"v=spf1 redirect=example.com"'
        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)

        # A redirect that's over the limit isn't resolved
        resolver_mock.reset_mock()
        zone = build_zone(f'v=spf1 {nine} a redirect=example.com')
        with self.assertRaises(SpfDnsLookupException):
            processor.process_source_zone(zone, None)
        resolver_mock.assert_not_called()

        # A redirect is ignored when there's an all, wherever it is
        for value in (
            f'v=spf1 {nine} a redirect=example.com ~all',
            f'v=spf1 {nine} a all redirect=example.com',
        ):
            zone = build_zone(value)
            self.assertEqual(zone, processor.process_source_zone(zone, None))
        resolver_mock.assert_not_called()

    def test_all_is_not_a_lookup(self):
        processor = SpfDnsLookupProcessor('test')
        record = Record.new(
            Zone('unit.tests.', []),
            '',
            {'type': 'TXT', 'ttl': 86400, 'value': 'v=spf1 a mx all'},
        )

        for term in ('all', '+all', '-all', '~all', '?all'):
            self.assertEqual(
                2, processor._check_dns_lookups(record, [f'v=spf1 a mx {term}'])
            )
