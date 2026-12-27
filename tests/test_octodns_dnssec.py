#
#
#

from unittest import TestCase
from unittest.mock import patch

import dns.exception
import dns.rdata
import dns.resolver
from helpers import ds_no_answer

from octodns.dnssec import DsLookupError, parent_ds, resolver_parent_ds
from octodns.idna import idna_encode


class TestResolverParentDs(TestCase):

    @patch('dns.resolver.resolve')
    def test_ds_found(self, resolve_mock):
        # rdata, as dnspython's Answer yields
        ds = dns.rdata.from_text('IN', 'DS', '12345 13 2 ' + 'ab' * 32)
        resolve_mock.return_value = [ds]
        with self.assertLogs('Dnssec', level='INFO') as logs:
            self.assertEqual(
                [f'12345 13 2 {"ab" * 32}'], resolver_parent_ds('unit.tests.')
            )
        resolve_mock.assert_called_once_with('unit.tests.', 'DS')
        self.assertEqual(
            [
                'INFO:Dnssec:resolver_parent_ds: zone=unit.tests., found DS '
                f"records: ['12345 13 2 {'ab' * 32}']"
            ],
            logs.output,
        )

    @patch('dns.resolver.resolve')
    def test_nxdomain(self, resolve_mock):
        resolve_mock.side_effect = ds_no_answer('unit.tests.', nxdomain=True)
        with self.assertLogs('Dnssec', level='INFO') as logs:
            self.assertEqual([], resolver_parent_ds('unit.tests.'))
        self.assertEqual(
            [
                'INFO:Dnssec:resolver_parent_ds: zone=unit.tests., no DS '
                "records found (NXDOMAIN), this is one resolver's view, "
                'confirm removal at the parent and let the old DS TTL expire '
                'before signing stops'
            ],
            logs.output,
        )

    @patch('dns.resolver.resolve')
    def test_nxdomain_not_from_parent(self, resolve_mock):
        # an NXDOMAIN is only trusted with an ancestor's SOA, like any other
        # answer with no DS records
        for exc, expected in (
            (
                ds_no_answer('unit.tests.', soa_owner=False, nxdomain=True),
                'no SOA in its authority section',
            ),
            (
                ds_no_answer(
                    'unit.tests.', soa_owner='unit.tests.', nxdomain=True
                ),
                'came from the child side',
            ),
            (
                ds_no_answer(
                    'unit.tests.', soa_owner='other.example.', nxdomain=True
                ),
                'not one of the zone\'s ancestors',
            ),
            # no response at all to check
            (
                dns.resolver.NXDOMAIN(qnames=['unit.tests.']),
                'no SOA in its authority section',
            ),
        ):
            resolve_mock.side_effect = exc
            with self.assertLogs('Dnssec', level='INFO') as logs:
                with self.assertRaises(DsLookupError) as ctx:
                    resolver_parent_ds('unit.tests.')
            self.assertIn(expected, str(ctx.exception))
            self.assertEqual(1, len(logs.output))
            self.assertIn('DS lookup failed', logs.output[0])

    @patch('dns.resolver.resolve')
    def test_no_answer_parent_soa(self, resolve_mock):
        # the parent's SOA, the answer came from the parent side
        for soa_owner in (None, 'tests.', 'TESTS.', '.'):
            resolve_mock.side_effect = ds_no_answer(
                'unit.tests.', soa_owner=soa_owner
            )
            with self.assertLogs('Dnssec', level='INFO') as logs:
                self.assertEqual([], resolver_parent_ds('unit.tests.'))
            self.assertEqual(
                [
                    'INFO:Dnssec:resolver_parent_ds: zone=unit.tests., no DS '
                    "records found (NoAnswer), this is one resolver's view, "
                    'confirm removal at the parent and let the old DS TTL '
                    'expire before signing stops'
                ],
                logs.output,
            )

    def assert_refused(self, resolve_mock, answer, why):
        resolve_mock.side_effect = answer
        with self.assertLogs('Dnssec', level='INFO') as logs:
            with self.assertRaises(DsLookupError) as ctx:
                resolver_parent_ds('unit.tests.')
        msg = str(ctx.exception)
        self.assertIn(why, msg)
        # it's a DNSException, a failed lookup to the callers
        self.assertIsInstance(ctx.exception, dns.exception.DNSException)
        self.assertIs(answer, ctx.exception.__cause__)
        self.assertEqual(
            [
                'INFO:Dnssec:resolver_parent_ds: zone=unit.tests., DS lookup '
                f'failed: {msg}'
            ],
            logs.output,
        )

    @patch('dns.resolver.resolve')
    def test_no_answer_own_soa(self, resolve_mock):
        # split DNS, a server authoritative for the zone answered
        for soa_owner in ('unit.tests.', 'Unit.Tests.'):
            self.assert_refused(
                resolve_mock,
                ds_no_answer('unit.tests.', soa_owner=soa_owner),
                'the answer with no DS records came from the child side of the '
                f'delegation, its authority section has the SOA of {soa_owner} '
                "rather than the parent's",
            )

    @patch('dns.resolver.resolve')
    def test_no_answer_soa_below_zone(self, resolve_mock):
        self.assert_refused(
            resolve_mock,
            ds_no_answer('unit.tests.', soa_owner='sub.unit.tests.'),
            'came from the child side of the delegation, its authority '
            'section has the SOA of sub.unit.tests.',
        )

    @patch('dns.resolver.resolve')
    def test_no_answer_unrelated_soa(self, resolve_mock):
        self.assert_refused(
            resolve_mock,
            ds_no_answer('unit.tests.', soa_owner='other.tests.'),
            'the answer with no DS records has the SOA of other.tests. in its '
            "authority section, not one of the zone's ancestors, can't "
            'confirm it came from the parent',
        )

    @patch('dns.resolver.resolve')
    def test_no_answer_no_soa(self, resolve_mock):
        why = (
            'the answer with no DS records has no SOA in its authority '
            "section, can't confirm it came from the parent"
        )
        self.assert_refused(
            resolve_mock, ds_no_answer('unit.tests.', soa_owner=False), why
        )
        # and one without a response at all
        self.assert_refused(resolve_mock, dns.resolver.NoAnswer(), why)

    @patch('dns.resolver.resolve')
    def test_lookup_fails(self, resolve_mock):
        for exc in (
            dns.resolver.NoNameservers(),
            dns.exception.Timeout(timeout=5.0),
        ):
            resolve_mock.side_effect = exc
            with self.assertLogs('Dnssec', level='INFO') as logs:
                with self.assertRaises(type(exc)) as ctx:
                    resolver_parent_ds('unit.tests.')
            self.assertIs(exc, ctx.exception)
            self.assertEqual(
                [
                    'INFO:Dnssec:resolver_parent_ds: zone=unit.tests., DS '
                    f'lookup failed: {exc}'
                ],
                logs.output,
            )

    @patch('dns.resolver.resolve')
    def test_idna(self, resolve_mock):
        resolve_mock.side_effect = ds_no_answer('xn--dj-kia8a.vu.')
        with self.assertLogs('Dnssec', level='INFO') as logs:
            self.assertEqual([], resolver_parent_ds(idna_encode('déjà.vu.')))
        # the query uses the encoded name, the logs the decoded one
        resolve_mock.assert_called_once_with('xn--dj-kia8a.vu.', 'DS')
        self.assertIn('zone=déjà.vu.', logs.output[0])


class TestParentDs(TestCase):

    @patch('dns.resolver.resolve')
    def test_resolver(self, resolve_mock):
        resolve_mock.side_effect = ds_no_answer('unit.tests.')
        for kwargs in ({}, {'method': 'resolver'}):
            resolve_mock.reset_mock()
            with self.assertLogs('Dnssec', level='INFO') as logs:
                self.assertEqual([], parent_ds('unit.tests.', **kwargs))
            resolve_mock.assert_called_once_with('unit.tests.', 'DS')
            self.assertEqual(
                'INFO:Dnssec:parent_ds: zone=unit.tests., method=resolver, '
                'making a live DNS query for its DS records as a safety check '
                'before DNSSEC signing stops',
                logs.output[0],
            )
            self.assertIn(
                'resolver_parent_ds: zone=unit.tests., no DS', logs.output[1]
            )

    @patch('dns.resolver.resolve')
    def test_unknown_method(self, resolve_mock):
        with self.assertRaises(ValueError) as ctx:
            parent_ds('unit.tests.', method='nope')
        self.assertEqual('Unknown DS lookup method: nope', str(ctx.exception))
        resolve_mock.assert_not_called()
