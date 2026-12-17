#
#
#

from ipaddress import IPv4Address, IPv6Address
from unittest import TestCase
from unittest.mock import patch

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.resolver
from helpers import (
    FakeAuthoritativeServers,
    dns_referral,
    dns_soa,
    ds_no_answer,
    rrset,
)

from octodns.dnssec import (
    EDNS_PAYLOAD,
    ROOT_SERVERS,
    DsLookupError,
    _IterativeLookup,
    authoritative_parent_ds,
    parent_ds,
    resolver_parent_ds,
)
from octodns.idna import idna_encode

# two root servers, IPv4 and IPv6
ROOTS = (('a.root.', '10.0.0.1', 'fd00::1'), ('b.root.', '10.0.0.2', 'fd00::2'))
DS = f'12345 13 2 {"ab" * 32}'
DS2 = f'23456 13 2 {"cd" * 32}'
# the tests. TLD's server
TLD = '10.1.0.1'
# unit.tests.'s server
UNIT = '10.2.0.1'


def to_tests(name, rdtype='DS', address='10.0.0.1'):
    # the root refers name to the tests. TLD
    return {
        (address, name, rdtype): dns_referral(
            'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
        )
    }


def nodata(*soa_owners, **kwargs):
    return {
        'aa': True,
        'authority': [dns_soa(owner) for owner in soa_owners],
        **kwargs,
    }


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
                'making a live DNS query for its DS records',
                logs.output[0],
            )
            self.assertIn(
                'resolver_parent_ds: zone=unit.tests., no DS', logs.output[1]
            )

    @patch('octodns.dnssec.ROOT_SERVERS', ROOTS)
    @patch('dns.resolver.resolve')
    def test_authoritative(self, resolve_mock):
        servers = FakeAuthoritativeServers(
            {
                **to_tests('unit.tests.'),
                (TLD, 'unit.tests.', 'DS'): {
                    'aa': True,
                    'answer': [rrset('unit.tests.', 'DS', DS)],
                },
            }
        )
        with servers.patch():
            with self.assertLogs('Dnssec', level='INFO') as logs:
                self.assertEqual(
                    [DS], parent_ds('unit.tests.', method='authoritative')
                )
        # the system resolver isn't used at all
        resolve_mock.assert_not_called()
        self.assertEqual(
            'INFO:Dnssec:parent_ds: zone=unit.tests., method=authoritative, '
            'making a live DNS query for its DS records',
            logs.output[0],
        )

    @patch('dns.resolver.resolve')
    def test_unknown_method(self, resolve_mock):
        with self.assertRaises(ValueError) as ctx:
            parent_ds('unit.tests.', method='nope')
        self.assertEqual('Unknown DS lookup method: nope', str(ctx.exception))
        resolve_mock.assert_not_called()


class TestRootServers(TestCase):

    def test_root_servers(self):
        roots = ROOT_SERVERS
        self.assertEqual(13, len(roots))
        self.assertEqual(
            [f'{c}.root-servers.net.' for c in 'abcdefghijklm'],
            [name for name, _, _ in roots],
        )
        for _, v4, v6 in roots:
            IPv4Address(v4)
            IPv6Address(v6)
        self.assertEqual(
            ('a.root-servers.net.', '198.41.0.4', '2001:503:ba3e::2:30'),
            roots[0],
        )
        self.assertEqual(
            ('b.root-servers.net.', '170.247.170.2', '2801:1b8:10::b'), roots[1]
        )


@patch('octodns.dnssec.ROOT_SERVERS', ROOTS)
class TestAuthoritativeParentDs(TestCase):

    def lookup(self, replies, zone_name='unit.tests.'):
        servers = FakeAuthoritativeServers(replies)
        with servers.patch():
            with self.assertLogs('Dnssec', level='INFO') as logs:
                ds = authoritative_parent_ds(zone_name)
        return ds, servers, logs.output

    def assert_fails(self, replies, why, zone_name='unit.tests.'):
        servers = FakeAuthoritativeServers(replies)
        with servers.patch():
            with self.assertLogs('Dnssec', level='INFO') as logs:
                with self.assertRaises(DsLookupError) as ctx:
                    authoritative_parent_ds(zone_name)
        msg = str(ctx.exception)
        self.assertIn(why, msg)
        # a DNSException, a failed lookup to the callers
        self.assertIsInstance(ctx.exception, dns.exception.DNSException)
        decoded = zone_name.encode().decode('idna')
        self.assertEqual(
            f'INFO:Dnssec:authoritative_parent_ds: zone={decoded}, DS lookup '
            f'failed: {msg}',
            logs.output[-1],
        )
        return servers, logs.output

    def test_found(self):
        ds, servers, logs = self.lookup(
            {
                **to_tests('unit.tests.'),
                (TLD, 'unit.tests.', 'DS'): {
                    'aa': True,
                    'answer': [rrset('unit.tests.', 'DS', DS, DS2)],
                },
            }
        )
        self.assertEqual([DS, DS2], ds)
        self.assertEqual(
            [
                ('udp', '10.0.0.1', 'unit.tests.', 'DS'),
                ('udp', TLD, 'unit.tests.', 'DS'),
            ],
            servers.asked,
        )
        # no recursion, EDNS so large answers fit, no DNSSEC records
        for query in servers.queries:
            self.assertFalse(query.flags & dns.flags.RD)
            self.assertEqual(0, query.edns)
            self.assertEqual(EDNS_PAYLOAD, query.payload)
            self.assertFalse(query.ednsflags & dns.flags.DO)
        self.assertEqual(
            [
                'INFO:Dnssec:authoritative_parent_ds: zone=unit.tests., '
                '10.0.0.1, for ., referred unit.tests. DS to tests.: '
                'ns.tests.',
                'INFO:Dnssec:authoritative_parent_ds: zone=unit.tests., '
                f'{TLD}, for tests., answered unit.tests. DS: NOERROR',
                'INFO:Dnssec:authoritative_parent_ds: zone=unit.tests., '
                f"found DS records: ['{DS}', '{DS2}']",
            ],
            logs,
        )

    def test_no_ds(self):
        ds, _, logs = self.lookup(
            {
                **to_tests('unit.tests.'),
                (TLD, 'unit.tests.', 'DS'): nodata('tests.'),
            }
        )
        self.assertEqual([], ds)
        self.assertEqual(
            'INFO:Dnssec:authoritative_parent_ds: zone=unit.tests., no DS '
            'records found by the authoritative servers for tests., '
            'resolvers may still have the old DS cached, let its TTL expire '
            'before signing stops',
            logs[-1],
        )

    def test_nxdomain(self):
        # an authoritative NXDOMAIN from the public parent means the zone
        # isn't delegated in public DNS, e.g. its parent only exists in
        # internal DNS, it's never "no DS"
        for authority in (
            [dns_soa('tests.')],
            [],  # no SOA
            [dns_soa('unit.tests.')],  # the child's own
            [dns_soa('other.tests.')],  # unrelated
            [dns_soa('.')],  # the root's
        ):
            _, logs = self.assert_fails(
                {
                    **to_tests('unit.tests.'),
                    (TLD, 'unit.tests.', 'DS'): {
                        'aa': True,
                        'rcode': dns.rcode.NXDOMAIN,
                        'authority': authority,
                    },
                },
                'the authoritative servers for tests. say unit.tests. '
                "doesn't exist, it isn't delegated in public DNS, a zone "
                "whose parent only exists in internal DNS can't be checked "
                'with the authoritative lookup',
            )
            self.assertFalse(
                [line for line in logs if 'no DS records found' in line]
            )

        # the root says a TLD doesn't exist
        self.assert_fails(
            {
                ('10.0.0.1', 'nonexistent.', 'DS'): {
                    'aa': True,
                    'rcode': dns.rcode.NXDOMAIN,
                    'authority': [dns_soa('.')],
                }
            },
            'the authoritative servers for . say nonexistent. doesn\'t exist',
            'nonexistent.',
        )

    def test_nxdomain_nameserver_address(self):
        # a nameserver whose name doesn't exist has no addresses, it isn't
        # an error in itself
        nxdomain = {
            'aa': True,
            'rcode': dns.rcode.NXDOMAIN,
            'authority': [dns_soa('.')],
        }
        servers, logs = self.assert_fails(
            {
                **to_tests('sub.unit.tests.'),
                (TLD, 'sub.unit.tests.', 'DS'): dns_referral(
                    'unit.tests.',
                    ['ns.unit.tests.', 'ns1.gone.'],
                    {'ns.unit.tests.': ['10.9.9.9']},
                ),
                ('10.0.0.1', 'ns1.gone.', 'A'): nxdomain,
                ('10.0.0.1', 'ns1.gone.', 'AAAA'): nxdomain,
            },
            'no usable response from the servers for unit.tests. to '
            'sub.unit.tests. DS',
            'sub.unit.tests.',
        )
        self.assertEqual(
            [
                ('udp', '10.9.9.9', 'sub.unit.tests.', 'DS'),
                ('udp', '10.0.0.1', 'ns1.gone.', 'A'),
                ('udp', '10.0.0.1', 'ns1.gone.', 'AAAA'),
            ],
            servers.asked[2:],
        )

    def test_glue_must_be_for_referral_nameservers(self):
        # glue for an in bailiwick name that isn't one of the referral's
        # nameservers is ignored
        replies = {
            **to_tests('sub.unit.tests.'),
            (TLD, 'sub.unit.tests.', 'DS'): dns_referral(
                'unit.tests.',
                ['ns.unit.tests.'],
                {'evil.unit.tests.': ['10.6.6.6'], 'ns.unit.tests.': [UNIT]},
            ),
            ('10.6.6.6', 'sub.unit.tests.', 'DS'): nodata('unit.tests.'),
            (UNIT, 'sub.unit.tests.', 'DS'): {
                'aa': True,
                'answer': [rrset('sub.unit.tests.', 'DS', DS)],
            },
        }
        ds, servers, _ = self.lookup(replies, 'sub.unit.tests.')
        self.assertEqual([DS], ds)
        self.assertNotIn('10.6.6.6', [a for _, a, _, _ in servers.asked])

    def test_referral_needs_noerror_and_no_answer(self):
        # an otherwise valid referral isn't followed from a non-authoritative
        # NXDOMAIN, or one with an answer section
        for reply in (
            {
                'rcode': dns.rcode.NXDOMAIN,
                **dns_referral(
                    'unit.tests.',
                    ['ns.unit.tests.'],
                    {'ns.unit.tests.': [UNIT]},
                ),
            },
            {
                'answer': [rrset('unit.tests.', 'DS', DS2)],
                **dns_referral(
                    'unit.tests.',
                    ['ns.unit.tests.'],
                    {'ns.unit.tests.': [UNIT]},
                ),
            },
        ):
            servers, logs = self.assert_fails(
                {
                    **to_tests('sub.unit.tests.'),
                    (TLD, 'sub.unit.tests.', 'DS'): reply,
                    (UNIT, 'sub.unit.tests.', 'DS'): {
                        'aa': True,
                        'answer': [rrset('sub.unit.tests.', 'DS', DS)],
                    },
                },
                'no usable response from the servers for tests.',
                'sub.unit.tests.',
            )
            self.assertNotIn(UNIT, [a for _, a, _, _ in servers.asked])
            self.assertIn(
                f'unusable response from {TLD}, for tests., to '
                'sub.unit.tests. DS: not a referral',
                '\n'.join(logs),
            )

    def test_two_referrals(self):
        replies = {
            **to_tests('sub.unit.tests.'),
            (TLD, 'sub.unit.tests.', 'DS'): dns_referral(
                'unit.tests.',
                ['ns1.unit.tests.', 'ns2.unit.tests.'],
                {'ns1.unit.tests.': [UNIT], 'ns2.unit.tests.': ['fd02::1']},
            ),
            (UNIT, 'sub.unit.tests.', 'DS'): {
                'aa': True,
                'answer': [rrset('sub.unit.tests.', 'DS', DS)],
            },
        }
        ds, servers, logs = self.lookup(replies, 'sub.unit.tests.')
        self.assertEqual([DS], ds)
        self.assertEqual(
            [
                '10.0.0.1, for ., referred sub.unit.tests. DS to tests.: '
                'ns.tests.',
                f'{TLD}, for tests., referred sub.unit.tests. DS to '
                'unit.tests.: ns1.unit.tests., ns2.unit.tests.',
                f'{UNIT}, for unit.tests., answered sub.unit.tests. DS: '
                'NOERROR',
            ],
            [line.split(', ', 1)[1] for line in logs[:3]],
        )

        # no DS, the parent's SOA
        replies[(UNIT, 'sub.unit.tests.', 'DS')] = nodata('unit.tests.')
        ds, _, logs = self.lookup(replies, 'sub.unit.tests.')
        self.assertEqual([], ds)
        self.assertIn('by the authoritative servers for unit.tests.', logs[-1])

    def test_parent_and_child_on_one_server(self):
        # the TLD's server is also authoritative for unit.tests., it answers
        # the DS query for its child sub.unit.tests. itself, from the parent
        # side, rather than referring it
        ds, _, logs = self.lookup(
            {
                **to_tests('sub.unit.tests.'),
                (TLD, 'sub.unit.tests.', 'DS'): nodata('unit.tests.'),
            },
            'sub.unit.tests.',
        )
        self.assertEqual([], ds)
        self.assertIn('by the authoritative servers for tests.', logs[-1])

        # and for its direct child, here unit.tests. with a DS
        ds, _, _ = self.lookup(
            {
                **to_tests('unit.tests.'),
                (TLD, 'unit.tests.', 'DS'): {
                    'aa': True,
                    'answer': [rrset('unit.tests.', 'DS', DS)],
                },
            }
        )
        self.assertEqual([DS], ds)

    def test_glueless(self):
        replies = {
            **to_tests('a.unit.tests.'),
            # unit.tests.'s servers are glued ns.unit.tests., which doesn't
            # answer, and ns1.other. and ns2.other., out of the TLD's
            # bailiwick, whose glue is ignored
            (TLD, 'a.unit.tests.', 'DS'): dns_referral(
                'unit.tests.',
                ['ns.unit.tests.', 'ns1.other.', 'ns2.other.'],
                {
                    'ns.unit.tests.': ['10.9.9.9'],
                    'ns1.other.': ['6.6.6.6'],
                    'ns2.other.': ['6.6.6.7'],
                },
            ),
            # ns1.other. has no A records, the root's server doesn't answer
            # for ns2.other. A
            ('10.0.0.1', 'ns1.other.', 'A'): dns_referral(
                'other.', ['ns.other.'], {'ns.other.': ['10.3.0.1']}
            ),
            ('10.3.0.1', 'ns1.other.', 'A'): nodata('other.'),
            ('10.0.0.1', 'ns2.other.', 'A'): {'rcode': dns.rcode.REFUSED},
            ('10.0.0.2', 'ns2.other.', 'A'): {'rcode': dns.rcode.REFUSED},
            ('fd00::1', 'ns2.other.', 'A'): {'rcode': dns.rcode.REFUSED},
            ('fd00::2', 'ns2.other.', 'A'): {'rcode': dns.rcode.REFUSED},
            # its AAAA is found
            ('10.0.0.1', 'ns1.other.', 'AAAA'): dns_referral(
                'other.', ['ns.other.'], {'ns.other.': ['10.3.0.1']}
            ),
            ('10.3.0.1', 'ns1.other.', 'AAAA'): {
                'aa': True,
                'answer': [rrset('ns1.other.', 'AAAA', 'fd03::1')],
            },
            ('fd03::1', 'a.unit.tests.', 'DS'): {
                'aa': True,
                'answer': [rrset('a.unit.tests.', 'DS', DS)],
            },
        }
        ds, servers, logs = self.lookup(replies, 'a.unit.tests.')
        self.assertEqual([DS], ds)
        addresses = {address for _, address, _, _ in servers.asked}
        self.assertNotIn('6.6.6.6', addresses)
        self.assertNotIn('6.6.6.7', addresses)
        self.assertEqual(
            [
                ('udp', '10.9.9.9', 'a.unit.tests.', 'DS'),
                ('udp', '10.0.0.1', 'ns1.other.', 'A'),
                ('udp', '10.3.0.1', 'ns1.other.', 'A'),
                ('udp', '10.0.0.1', 'ns2.other.', 'A'),
                ('udp', '10.0.0.2', 'ns2.other.', 'A'),
                ('udp', 'fd00::1', 'ns2.other.', 'A'),
                ('udp', 'fd00::2', 'ns2.other.', 'A'),
                ('udp', '10.0.0.1', 'ns1.other.', 'AAAA'),
                ('udp', '10.3.0.1', 'ns1.other.', 'AAAA'),
                ('udp', 'fd03::1', 'a.unit.tests.', 'DS'),
            ],
            servers.asked[2:],
        )
        self.assertIn(
            'INFO:Dnssec:authoritative_parent_ds: zone=a.unit.tests., '
            "couldn't look up nameserver ns2.other. A: no usable response "
            'from the servers for . to ns2.other. A',
            logs,
        )

    def test_truncated(self):
        ds, servers, logs = self.lookup(
            {
                **to_tests('unit.tests.'),
                (TLD, 'unit.tests.', 'DS'): {
                    'aa': True,
                    'tc': True,
                    'answer': [rrset('unit.tests.', 'DS', DS)],
                },
            }
        )
        self.assertEqual([DS], ds)
        self.assertEqual(
            [
                ('udp', TLD, 'unit.tests.', 'DS'),
                ('tcp', TLD, 'unit.tests.', 'DS'),
            ],
            servers.asked[1:],
        )
        self.assertIn(
            'INFO:Dnssec:authoritative_parent_ds: zone=unit.tests., '
            f'{TLD} truncated its UDP response, retrying over TCP',
            logs,
        )

    def test_server_fails_next_answers(self):
        for failure in (
            None,  # times out
            dns.query.BadResponse(),  # mismatched id or question
            EOFError('connection closed'),
            dns.message.Truncated(),  # and then TCP times out
        ):
            replies = {
                **to_tests('unit.tests.'),
                ('10.0.0.1', 'unit.tests.', 'DS'): failure,
                ('10.0.0.2', 'unit.tests.', 'DS'): dns_referral(
                    'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
                ),
                (TLD, 'unit.tests.', 'DS'): {
                    'aa': True,
                    'answer': [rrset('unit.tests.', 'DS', DS)],
                },
            }
            ds, servers, logs = self.lookup(replies)
            self.assertEqual([DS], ds)
            self.assertIn(
                'INFO:Dnssec:authoritative_parent_ds: zone=unit.tests., no '
                'usable response from 10.0.0.1: ',
                '\n'.join(logs),
            )

    def test_unreachable_skipped(self):
        # no IPv4 route, the IPv6 servers are still tried, and the
        # unreachable ones don't count against the servers tried per step
        replies = {
            ('10.0.0.1', 'unit.tests.', 'DS'): OSError('Network unreachable'),
            ('10.0.0.2', 'unit.tests.', 'DS'): OSError('Network unreachable'),
            ('fd00::1', 'unit.tests.', 'DS'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': ['fd01::1', TLD]}
            ),
            (TLD, 'unit.tests.', 'DS'): OSError('Network unreachable'),
            ('fd01::1', 'unit.tests.', 'DS'): nodata('tests.'),
        }
        with patch('octodns.dnssec.MAX_SERVERS_PER_STEP', 1):
            ds, servers, logs = self.lookup(replies)
        self.assertEqual([], ds)
        self.assertEqual(
            ['10.0.0.1', '10.0.0.2', 'fd00::1', TLD, 'fd01::1'],
            [address for _, address, _, _ in servers.asked],
        )
        self.assertIn(
            'INFO:Dnssec:authoritative_parent_ds: zone=unit.tests., skipping '
            "10.0.0.1, it can't be reached: Network unreachable",
            logs,
        )

    def test_all_fail(self):
        # nothing answers
        servers, logs = self.assert_fails(
            {}, 'no usable response from the servers for . to unit.tests. DS'
        )
        self.assertEqual(4, len(servers.asked))

        # the servers tried per step are capped
        with patch('octodns.dnssec.MAX_SERVERS_PER_STEP', 2):
            servers, _ = self.assert_fails(
                {}, 'no usable response from the servers for .'
            )
        self.assertEqual(
            ['10.0.0.1', '10.0.0.2'], [a for _, a, _, _ in servers.asked]
        )

        # nothing can be reached
        unreachable = OSError('Network unreachable')
        self.assert_fails(
            {
                (address, 'unit.tests.', 'DS'): unreachable
                for address in ('10.0.0.1', '10.0.0.2', 'fd00::1', 'fd00::2')
            },
            'no usable response from the servers for . to unit.tests. DS',
        )

        # the TLD's servers don't answer
        self.assert_fails(
            to_tests('unit.tests.'),
            'no usable response from the servers for tests. to unit.tests. DS',
        )

    def test_errors_everywhere(self):
        for rcode in (dns.rcode.SERVFAIL, dns.rcode.REFUSED):
            for aa in (True, False):
                why = (
                    f'authoritative {dns.rcode.to_text(rcode)}'
                    if aa
                    else 'not a referral'
                )
                _, logs = self.assert_fails(
                    {
                        **to_tests('unit.tests.'),
                        (TLD, 'unit.tests.', 'DS'): {'rcode': rcode, 'aa': aa},
                    },
                    'no usable response from the servers for tests.',
                )
                self.assertIn(
                    'INFO:Dnssec:authoritative_parent_ds: zone=unit.tests., '
                    f'unusable response from {TLD}, for tests., to '
                    f'unit.tests. DS: {why}',
                    logs,
                )

    def test_not_authoritative(self):
        for reply in (
            # a "no DS" answer without AA, e.g. from a cache
            {'authority': [dns_soa('tests.')]},
            {'rcode': dns.rcode.NXDOMAIN, 'authority': [dns_soa('tests.')]},
            # and an answer with DS records
            {'answer': [rrset('unit.tests.', 'DS', DS)]},
            # an NS RRset for each of two cuts
            {
                'authority': [
                    rrset('unit.tests.', 'NS', 'ns.unit.tests.'),
                    rrset('a.unit.tests.', 'NS', 'ns.unit.tests.'),
                ]
            },
        ):
            _, logs = self.assert_fails(
                {**to_tests('unit.tests.'), (TLD, 'unit.tests.', 'DS'): reply},
                'no usable response from the servers for tests.',
            )
            self.assertIn(
                f'unusable response from {TLD}, for tests., to unit.tests. '
                'DS: not a referral',
                '\n'.join(logs),
            )

    def test_child_side(self):
        for owner in ('unit.tests.', 'sub.unit.tests.'):
            self.assert_fails(
                {
                    **to_tests('unit.tests.'),
                    (TLD, 'unit.tests.', 'DS'): nodata(owner),
                },
                'the answer with no DS records came from the child side of '
                f'the delegation, its authority section has the SOA of {owner}',
            )

    def test_untrusted_no_ds(self):
        for reply, why in (
            (
                nodata(),
                'the answer with no DS records has no SOA in its authority '
                'section',
            ),
            (
                nodata('other.tests.'),
                'the answer with no DS records has the SOA of other.tests. in '
                "its authority section, not one of the zone's ancestors",
            ),
            # an ancestor, but above the servers' zone
            (
                nodata('.'),
                'the answer with no DS records from the servers for tests. '
                'has records for . in its authority section, outside of '
                'their zone',
            ),
            # records other than the DS asked for
            (
                nodata(
                    'tests.',
                    answer=[rrset('unit.tests.', 'CNAME', 'other.tests.')],
                ),
                'the servers for tests. answered with records other than the '
                'DS records asked for',
            ),
            (
                nodata(
                    'tests.',
                    rcode=dns.rcode.NXDOMAIN,
                    answer=[rrset('unit.tests.', 'CNAME', 'other.tests.')],
                ),
                'answered with records other than the DS records asked for',
            ),
            (
                nodata(
                    rcode=dns.rcode.NXDOMAIN,
                    answer=[rrset('unit.tests.', 'DS', DS)],
                ),
                'answered with records other than the DS records asked for',
            ),
        ):
            self.assert_fails(
                {**to_tests('unit.tests.'), (TLD, 'unit.tests.', 'DS'): reply},
                why,
            )

    def test_referral_to_own_nameservers(self):
        # RFC 4035 section 3.1.4.1, the parent's servers answer DS queries
        # for a delegation themselves, a referral to the zone's own servers
        # is never "no DS"
        _, logs = self.assert_fails(
            {
                **to_tests('unit.tests.'),
                (TLD, 'unit.tests.', 'DS'): dns_referral(
                    'unit.tests.',
                    ['ns.unit.tests.'],
                    {'ns.unit.tests.': [UNIT]},
                ),
                (UNIT, 'unit.tests.', 'DS'): nodata('tests.'),
            },
            'no usable response from the servers for tests. to unit.tests. DS',
        )
        self.assertIn(
            f'unusable response from {TLD}, for tests., to unit.tests. DS: a '
            "referral to unit.tests.'s own nameservers rather than an answer "
            'from its parent',
            '\n'.join(logs),
        )

    def test_bad_referrals(self):
        for cut, why in (
            # a loop, back to the same zone
            ('tests.', "a referral to tests. isn't closer to unit.tests."),
            # upward
            ('.', "a referral to . isn't below tests."),
            # sideways
            ('other.tests.', "a referral to other.tests. isn't closer"),
            # below the zone
            ('a.unit.tests.', "a referral to a.unit.tests. isn't closer"),
        ):
            _, logs = self.assert_fails(
                {
                    **to_tests('unit.tests.'),
                    (TLD, 'unit.tests.', 'DS'): dns_referral(
                        cut, ['ns.tests.'], {'ns.tests.': [TLD]}
                    ),
                },
                'no usable response from the servers for tests.',
            )
            self.assertIn(
                f'unusable response from {TLD}, for tests., to unit.tests. '
                f'DS: {why}',
                '\n'.join(logs),
            )

    def test_caps(self):
        replies = {
            **to_tests('sub.unit.tests.'),
            (TLD, 'sub.unit.tests.', 'DS'): dns_referral(
                'unit.tests.', ['ns.unit.tests.'], {'ns.unit.tests.': [UNIT]}
            ),
            (UNIT, 'sub.unit.tests.', 'DS'): nodata('unit.tests.'),
        }
        with patch('octodns.dnssec.MAX_REFERRALS', 1):
            self.assert_fails(
                replies,
                'gave up on sub.unit.tests. DS after 1 referrals',
                'sub.unit.tests.',
            )
        with patch('octodns.dnssec.MAX_QUERIES', 2):
            servers, _ = self.assert_fails(
                replies,
                'gave up after 2 queries to authoritative servers',
                'sub.unit.tests.',
            )
        self.assertEqual(2, len(servers.asked))

        # nameserver lookups nest at most MAX_NAMESERVER_DEPTH deep, here
        # ns.a. is served by ns.b., ns.b. by ns.a., a loop
        replies = {
            ('10.0.0.1', 'unit.tests.', 'DS'): dns_referral(
                'tests.', ['ns.a.']
            ),
            ('10.0.0.1', 'ns.a.', 'A'): dns_referral('a.', ['ns.b.']),
            ('10.0.0.1', 'ns.b.', 'A'): dns_referral('b.', ['ns.a.']),
        }
        with patch('octodns.dnssec.MAX_SERVERS_PER_STEP', 1):
            servers, logs = self.assert_fails(
                replies,
                'no usable response from the servers for tests. to '
                'unit.tests. DS',
            )
        self.assertIn(
            "couldn't look up nameserver ns.b. A: gave up looking up "
            'nameserver ns.b., its lookup nested more than 3 deep',
            '\n'.join(logs),
        )
        self.assertEqual(
            [
                ('unit.tests.', 'DS'),
                ('ns.a.', 'A'),
                ('ns.b.', 'A'),
                ('ns.a.', 'A'),
                ('ns.a.', 'AAAA'),
                ('ns.b.', 'AAAA'),
                ('ns.a.', 'AAAA'),
            ],
            [(qname, rdtype) for _, _, qname, rdtype in servers.asked],
        )

        # running out of queries in a nameserver lookup fails the lookup
        with (
            patch('octodns.dnssec.MAX_QUERIES', 3),
            patch('octodns.dnssec.MAX_SERVERS_PER_STEP', 1),
        ):
            self.assert_fails(
                replies, 'gave up after 3 queries to authoritative servers'
            )

    def test_idna(self):
        ds, servers, logs = self.lookup(
            {
                **to_tests('xn--dj-kia8a.tests.'),
                (TLD, 'xn--dj-kia8a.tests.', 'DS'): nodata('tests.'),
            },
            idna_encode('déjà.tests.'),
        )
        self.assertEqual([], ds)
        # the queries use the encoded name, the logs the decoded one
        self.assertEqual(
            {'xn--dj-kia8a.tests.'}, {qname for _, _, qname, _ in servers.asked}
        )
        for line in logs:
            self.assertIn('zone=déjà.tests.', line)


@patch('octodns.dnssec.ROOT_SERVERS', ROOTS)
class TestDelegation(TestCase):

    def test_delegation(self):
        name = dns.name.from_text('unit.tests.')
        referral = dns_referral(
            'unit.tests.',
            ['ns1.unit.tests.', 'ns2.other.tests.', 'ns3.example.'],
            {
                'ns1.unit.tests.': ['10.2.0.1', 'fd00::2:1'],
                'ns2.other.tests.': ['10.2.0.2'],
                # out of the parent's bailiwick, not used
                'ns3.example.': ['10.2.0.3'],
                # not one of the nameservers, not used
                'other.unit.tests.': ['10.2.0.4'],
            },
        )
        servers = FakeAuthoritativeServers(
            {
                **to_tests('unit.tests.', rdtype='NS'),
                (TLD, 'unit.tests.', 'NS'): referral,
            }
        )
        lookup = _IterativeLookup('unit.tests.', context='verify')
        with servers.patch():
            with self.assertLogs('Dnssec', level='INFO') as logs:
                zone, ns_names, glue, shared = lookup.delegation(name)
        self.assertEqual('tests.', zone.to_text())
        self.assertEqual(
            ['ns3.example.', 'ns2.other.tests.', 'ns1.unit.tests.'],
            [n.to_text() for n in ns_names],
        )
        self.assertEqual(
            {
                dns.name.from_text('ns1.unit.tests.'): [
                    '10.2.0.1',
                    'fd00::2:1',
                ],
                dns.name.from_text('ns2.other.tests.'): ['10.2.0.2'],
            },
            glue,
        )
        self.assertFalse(shared)
        # the zone's own servers weren't asked
        self.assertEqual(
            [('10.0.0.1', 'NS'), (TLD, 'NS')],
            [(address, rdtype) for _, address, _, rdtype in servers.asked],
        )
        # the context names the caller
        self.assertTrue(logs.output[0].startswith('INFO:Dnssec:verify: '))

        # starting at the parent's servers
        servers = FakeAuthoritativeServers(
            {(TLD, 'unit.tests.', 'NS'): referral}
        )
        start = (dns.name.from_text('tests.'), [TLD])
        with servers.patch():
            with self.assertLogs('Dnssec', level='INFO'):
                zone, ns_names, glue, shared = lookup.delegation(
                    name, start=start
                )
        self.assertEqual('tests.', zone.to_text())
        self.assertEqual(3, len(ns_names))
        self.assertEqual([TLD], [address for _, address, _, _ in servers.asked])
