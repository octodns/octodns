#
#
#

import hashlib
import itertools
import re
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

import dns.exception
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.DNSKEY
import dns.resolver
from helpers import (
    DNSKEY_RRSIG_KSK,
    DNSKEY_RRSIG_ZSK,
    KSK_TEXT,
    SIGNED_SOA,
    SOA_RRSIG_ZSK,
    ZSK_TEXT,
    FakeAuthoritativeServers,
    dns_referral,
    fake_resolve,
    needs_cryptography,
    rrset,
    zone_server_replies,
)

from octodns import dnssec_verify
from octodns.dnssec_verify import (
    _gloss,
    _load_dnssec,
    _probe,
    _resolver_parent_servers,
    _untrusted,
    evaluate,
    observe,
    verify_zone,
)
from octodns.record.dnskey import DnskeyValue
from octodns.record.ds import DsValue

ZONE = 'signed.tests.'

# the signature with one character of its signature changed
SOA_RRSIG_BAD = SOA_RRSIG_ZSK.replace('XYjG', 'XYjH')

KSK = DnskeyValue(DnskeyValue.from_rdata_text(KSK_TEXT))
ZSK = DnskeyValue(DnskeyValue.from_rdata_text(ZSK_TEXT))
KSK_DS = KSK.ds(ZONE)
KSK_SHA1 = DsValue(
    DsValue.from_rdata_text(
        '64661 13 1 ' + KSK._digest(ZONE, DnskeyValue.MATCH_DS_DIGEST_TYPES[1])
    )
)
ZSK_DS = ZSK.ds(ZONE)
OTHER_DS = DsValue(DsValue.from_rdata_text(f'12345 13 2 {"ab" * 32}'))
# a stale DS for another key tag of a digest type that can't be checked
OBSOLETE_DS = DsValue(DsValue.from_rdata_text(f'12346 13 3 {"cd" * 32}'))
GOST_DS = DsValue(DsValue.from_rdata_text(f'64661 13 3 {"cd" * 32}'))

# within the signatures' validity period
NOW = int(datetime(2026, 1, 15, tzinfo=timezone.utc).timestamp())
DAY = 24 * 60 * 60
EXPIRATION = int(datetime(2026, 1, 31, tzinfo=timezone.utc).timestamp())
INCEPTION = int(datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())

NS = ('ns1.signed.tests.', 'ns2.signed.tests.')


def server(
    name='ns1.signed.tests.',
    address='10.3.0.1',
    status='ok',
    error=None,
    soa=SIGNED_SOA,
    soa_rrsigs=(SOA_RRSIG_ZSK,),
    dnskeys=(KSK_TEXT, ZSK_TEXT),
    dnskey_rrsigs=(DNSKEY_RRSIG_KSK, DNSKEY_RRSIG_ZSK),
    ns=NS,
    in_parent=True,
):
    # what observe records for one nameserver address
    def rr(rdtype, values):
        if status != 'ok' or not values:
            return None
        return rrset(ZONE, rdtype, *values)

    return {
        'name': name,
        'address': address,
        'in_parent': in_parent,
        'status': status,
        'error': error,
        'soa': rr('SOA', [soa] if soa else []),
        'soa_rrsig': rr('RRSIG', soa_rrsigs),
        'dnskey': rr('DNSKEY', dnskeys),
        'dnskey_rrsig': rr('RRSIG', dnskey_rrsigs),
        'ns': rr('NS', ns),
    }


def unsigned(**kwargs):
    return server(dnskeys=(), dnskey_rrsigs=(), soa_rrsigs=(), **kwargs)


def ns2(**kwargs):
    return server(name='ns2.signed.tests.', address='10.3.0.2', **kwargs)


def observed(
    *servers, nameservers=NS, error=None, shared=False, nameserver_errors=None
):
    if not servers and not error:
        servers = (server(), ns2())
    return {
        'delegation': (
            None
            if error
            else {
                'parent': 'tests.',
                'nameservers': list(nameservers),
                'shared': shared,
            }
        ),
        'delegation_error': error,
        'not_delegated': None,
        'nameserver_errors': nameserver_errors or {},
        'servers': [s for s in servers if s is not None],
    }


def key(value, role, state='active', ds=None):
    return {
        'dnskey': value,
        'key_tag': value.key_tag,
        'algorithm': value.algorithm,
        'role': role,
        'state': state,
        'ds': [value.ds(ZONE)] if ds is None and value.sep else ds or [],
    }


def keys(ksk_state='active', zsk_state='active'):
    return [key(KSK, 'ksk', ksk_state), key(ZSK, 'zsk', zsk_state)]


def run(obs=None, **kwargs):
    if obs is None:
        obs = observed()
    kwargs.setdefault('now', NOW)
    checks, verdict = evaluate(ZONE, obs, **kwargs)
    return {c['id']: c for c in checks}, verdict, checks


def statuses(checks):
    return {id: check['status'] for id, check in checks.items()}


class TestGloss(TestCase):
    def test_gloss(self):
        seen = set()
        self.assertIsNone(_gloss(None, seen))
        self.assertEqual(
            'A DS record (the record in the parent zone that tells validating '
            'resolvers which of the zone\'s keys to trust), and DS records',
            _gloss('A [[ds]], and [[dss]]', seen),
        )
        # explained once per zone
        self.assertEqual('DS records', _gloss('[[dss]]', seen))
        self.assertEqual({'ds'}, seen)
        # a term that starts a sentence starts with a capital
        self.assertEqual(
            'Validating resolvers ask. Validating resolvers, then validating '
            'resolvers',
            _gloss(
                '[[validating]] ask. [[validating]], then [[validating]]',
                {'validating'},
            ),
        )


class TestEvaluateSecure(TestCase):
    @needs_cryptography
    def test_secure_without_provider_keys(self):
        # a provider that signs but doesn't expose its keys, e.g. DNSimple,
        # the comparisons with them are skipped and the DNS side decides
        checks, verdict, _ = run(parent_ds=[KSK_DS], keys=[], signing=True)
        self.assertEqual(
            {
                'parent-ds': 'ok',
                'delegation': 'ok',
                'nameservers-answer': 'ok',
                'nameservers-signed': 'ok',
                'chain': 'ok',
                'dnskey-signature': 'ok',
                'soa-signature': 'ok',
                'signature-validity': 'ok',
                'dnskey-consistent': 'ok',
                'dnskey-provider': 'skipped',
                'parent-ds-keys': 'skipped',
                'parent-ds-digest': 'ok',
            },
            statuses(checks),
        )
        self.assertEqual('secure', verdict['status'])

        # its advice on publishing a DS points at the provider's console
        # without cryptography the key can't be verified, nor named
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            checks, _, _ = run(parent_ds=[], keys=[], signing=True)
        self.assertIn(
            'publish a DS record for the zone\'s key signing key, from the '
            'provider\'s console as the provider reports no keys, at the '
            'parent',
            checks['parent-ds']['detail'],
        )
        checks, _, _ = run(parent_ds=[], keys=keys(), signing=True)
        self.assertIn(
            'publish the DS records that octodns-dnssec --output-format '
            'records shows, at the parent',
            checks['parent-ds']['detail'],
        )
        # a SHA-256 DS would make validators ignore the SHA-1 one, which a
        # rollover may still need without the provider's keys to rule one
        # out: none's added
        checks, _, _ = run(parent_ds=[KSK_SHA1], keys=[], signing=True)
        self.assertIn(
            'Adding a DS record with a stronger digest type would stop '
            f'validators using {KSK_SHA1.to_rdata_text()}, which a key '
            'rollover may still need',
            checks['parent-ds-digest']['detail'],
        )
        # the DS records to publish are named, computed from the served
        # key that's shown to sign
        for keys_ in ([], keys()):
            checks, _, _ = run(parent_ds=[OTHER_DS], keys=keys_, signing=True)
            self.assertIn(
                f'Publish {KSK_DS.to_rdata_text()} (key tag 64661) at the '
                f'parent, then remove {OTHER_DS.to_rdata_text()} once the new '
                'one is there',
                checks['chain']['detail'],
            )

    @needs_cryptography
    def test_secure(self):
        checks, verdict, ordered = run(
            parent_ds=[KSK_DS], keys=keys(), signing=True
        )
        self.assertEqual(
            {
                'parent-ds': 'ok',
                'delegation': 'ok',
                'nameservers-answer': 'ok',
                'nameservers-signed': 'ok',
                'chain': 'ok',
                'dnskey-signature': 'ok',
                'soa-signature': 'ok',
                'signature-validity': 'ok',
                'dnskey-consistent': 'ok',
                'dnskey-provider': 'ok',
                'parent-ds-keys': 'ok',
                'parent-ds-key-state': 'ok',
                'parent-ds-digest': 'ok',
            },
            statuses(checks),
        )
        self.assertEqual('secure', verdict['status'])
        # the verdict explains the terms it uses, the checks after it don't
        # explain them again
        self.assertEqual(
            'Secure: the zone is signed and the chain of trust (the DS record '
            'at the parent vouches for one of the zone\'s keys, and that key '
            'signs the zone\'s other keys) from the parent to its keys checks '
            'out on every nameserver that answered, so validating resolvers '
            '(DNS resolvers that check DNSSEC, used by a large share of '
            'internet users) should accept its answers.',
            verdict['summary'],
        )
        # the first check to use a term explains it
        self.assertEqual(
            'The parent has 1 DS record (the record in the parent zone that '
            'tells validating resolvers which of the zone\'s keys to trust) '
            'for the zone, found with the system\'s resolver, which may answer '
            'from its cache',
            checks['parent-ds']['summary'],
        )
        self.assertEqual(
            'Every DS record at the parent matches a key the nameservers '
            'serve, so the chain of trust holds',
            checks['chain']['summary'],
        )
        self.assertEqual(
            'The parent\'s delegation (the NS records at the parent that say '
            'which nameservers serve the zone) matches the zone\'s own NS '
            'records, 2 nameservers',
            checks['delegation']['summary'],
        )
        self.assertIn(
            'the first expires 2026-01-31 00:00 UTC',
            checks['signature-validity']['summary'],
        )
        self.assertEqual(
            'All nameservers serve the same DNSKEY records, key tags 56390, '
            '64661',
            checks['dnskey-consistent']['summary'],
        )
        for check in ordered:
            self.assertIsNone(check['detail'], check['id'])

        # authoritative, more than one DS, the config check
        checks, verdict, _ = run(
            parent_ds=[KSK_DS, KSK.ds(ZONE, 4)],
            method='authoritative',
            configured=True,
            enabled=True,
        )
        self.assertEqual(
            'The parent has 2 DS records for the zone, found with the parent\'s '
            'nameservers',
            checks['parent-ds']['summary'],
        )
        self.assertEqual(
            'dnssec.enabled (true) is consistent with what the nameservers '
            'serve',
            checks['config']['summary'],
        )
        self.assertEqual('secure', verdict['status'])
        # without keys the comparisons with them are skipped, the verdict
        # doesn't depend on them
        self.assertEqual('skipped', checks['parent-ds-keys']['status'])
        self.assertEqual('skipped', checks['dnskey-provider']['status'])
        self.assertIn(
            'The provider\'s keys aren\'t available',
            checks['dnskey-provider']['detail'],
        )

    @needs_cryptography
    def test_text_parent_ds(self):
        # parent DS as RDATA text
        checks, verdict, _ = run(parent_ds=[KSK_DS.to_rdata_text()])
        self.assertEqual('secure', verdict['status'])

    @needs_cryptography
    def test_ordering(self):
        # most severe first, then the rest in check order
        _, _, ordered = run(
            observed(server(), ns2(dnskey_rrsigs=(DNSKEY_RRSIG_ZSK,))),
            parent_ds=[KSK_DS, OTHER_DS],
            keys=keys(),
        )
        self.assertEqual(
            [
                ('chain', 'problem'),
                ('dnskey-signature', 'problem'),
                ('parent-ds-keys', 'warning'),
                ('parent-ds', 'ok'),
            ],
            [(c['id'], c['status']) for c in ordered][:4],
        )


class TestEvaluateParentDs(TestCase):
    def test_lookup_failed(self):
        for method, hint in (
            ('resolver', 'set manager.dnssec.ds_lookup to authoritative'),
            ('authoritative', 'reach nameservers on port 53'),
        ):
            checks, verdict, _ = run(parent_ds_error='it broke', method=method)
            check = checks['parent-ds']
            self.assertEqual('skipped', check['status'])
            # the verdict explained the term
            self.assertEqual(
                'Couldn\'t look up the zone\'s DS records at the parent',
                check['summary'],
            )
            self.assertIn('The lookup failed: it broke. ', check['detail'])
            self.assertIn(hint, check['detail'])
            self.assertEqual('unverified', verdict['status'])
            self.assertTrue(
                verdict['summary'].startswith(
                    'Couldn\'t be verified: Couldn\'t look up the zone\'s DS '
                    'records (the record'
                )
            )
            # nothing depending on the DS is checked
            for id in ('chain', 'parent-ds-keys', 'parent-ds-digest'):
                self.assertNotIn(id, checks)

    @needs_cryptography
    def test_no_ds(self):
        # signed, no DS yet
        checks, verdict, _ = run(parent_ds=[])
        check = checks['parent-ds']
        self.assertEqual('info', check['status'])
        self.assertIn('--output-format records', check['detail'])
        self.assertEqual('pending', verdict['status'])
        self.assertTrue(
            verdict['summary'].startswith(
                'Signed, but not validated yet: there\'s no DS record'
            )
        )
        self.assertIn('Next step: publish the DS record', verdict['summary'])
        for id in ('chain', 'parent-ds-keys', 'parent-ds-digest'):
            self.assertNotIn(id, checks)
        self.assertEqual('ok', checks['dnskey-signature']['status'])
        self.assertIn(
            'one of the zone\'s keys', checks['dnskey-signature']['summary']
        )

        # the provider is signing but the nameservers don't serve it yet
        checks, verdict, _ = run(
            observed(unsigned(), unsigned(name=NS[1], address='10.3.0.2')),
            parent_ds=[],
            signing=True,
        )
        self.assertEqual('info', checks['parent-ds']['status'])
        self.assertEqual('warning', checks['nameservers-signed']['status'])
        self.assertEqual('insecure', verdict['status'])

        # neither signed nor a DS
        checks, verdict, _ = run(
            observed(unsigned(), unsigned(name=NS[1], address='10.3.0.2')),
            parent_ds=[],
        )
        self.assertEqual(
            {
                'parent-ds': 'ok',
                'delegation': 'ok',
                'nameservers-answer': 'ok',
                'nameservers-signed': 'info',
            },
            statuses(checks),
        )
        self.assertIn(
            'as expected while it isn\'t signed', checks['parent-ds']['summary']
        )
        self.assertEqual('insecure', verdict['status'])
        self.assertEqual(
            'Not signed and no DS record (the record in the parent zone that '
            'tells validating resolvers which of the zone\'s keys to trust) at '
            'the parent: the zone is insecure (resolvers accept its answers '
            'without checking signatures), which is fine if you don\'t want '
            'DNSSEC.',
            verdict['summary'],
        )

    def test_digest(self):
        checks, _, _ = run(parent_ds=[KSK_DS, KSK_SHA1])
        check = checks['parent-ds-digest']
        self.assertEqual('warning', check['status'])
        self.assertTrue(
            check['summary'].startswith('The parent has a DS record'), check
        )
        self.assertIn('with a SHA-1 digest', check['summary'])
        self.assertTrue(
            check['detail'].startswith(KSK_SHA1.to_rdata_text() + '. SHA-1')
        )

        checks, _, _ = run(parent_ds=[KSK_DS, KSK_SHA1, GOST_DS])
        self.assertIn(
            'with an unsuitable digest type',
            checks['parent-ds-digest']['summary'],
        )
        self.assertIn(
            GOST_DS.to_rdata_text(), checks['parent-ds-digest']['detail']
        )

    def test_keys(self):
        # none of the parent's DS match a reported key
        checks, verdict, _ = run(parent_ds=[OTHER_DS], keys=keys())
        check = checks['parent-ds-keys']
        self.assertEqual('problem', check['status'])
        self.assertIn('None of the parent\'s DS records', check['summary'])
        self.assertTrue(check['detail'].startswith(OTHER_DS.to_rdata_text()))
        self.assertNotIn('parent-ds-key-state', checks)
        self.assertEqual('broken', verdict['status'])
        # the chain's the first problem
        self.assertTrue(
            verdict['summary'].startswith(
                'Broken: None of the parent\'s DS records'
            )
        )

        # one of them doesn't
        checks, _, _ = run(parent_ds=[KSK_DS, OTHER_DS], keys=keys())
        check = checks['parent-ds-keys']
        self.assertEqual('warning', check['status'])
        self.assertIn('1 of the parent\'s DS records', check['summary'])
        self.assertEqual('ok', checks['parent-ds-key-state']['status'])

        # one can't be checked
        checks, _, _ = run(parent_ds=[KSK_DS, GOST_DS], keys=keys())
        check = checks['parent-ds-keys']
        self.assertEqual('warning', check['status'])
        self.assertIn('can\'t be checked', check['summary'])
        self.assertTrue(check['detail'].startswith(GOST_DS.to_rdata_text()))

        # a key reported only by its DS records
        ds_only = [
            {
                'dnskey': None,
                'key_tag': KSK.key_tag,
                'algorithm': 13,
                'role': 'ksk',
                'state': None,
                'ds': [KSK_DS],
            }
        ]
        checks, _, _ = run(parent_ds=[KSK_DS], keys=ds_only)
        self.assertEqual('ok', checks['parent-ds-keys']['status'])
        self.assertEqual('ok', checks['parent-ds-key-state']['status'])
        # it's matched to the served KSK, the served ZSK isn't reported, but
        # the provider doesn't report any ZSK, so that's not a mismatch
        check = checks['dnskey-provider']
        self.assertEqual('ok', check['status'])
        self.assertTrue(
            check['summary'].endswith('zone signing keys, key tags 56390')
        )

        # no keys reported at all while it's signing and settled, it
        # doesn't expose them, there's nothing to compare with
        checks, _, _ = run(
            parent_ds=[KSK_DS], keys=[], signing=True, in_progress=False
        )
        for id in ('parent-ds-keys', 'dnskey-provider'):
            self.assertEqual('skipped', checks[id]['status'], id)
            self.assertEqual(
                'The provider reports no keys for the zone, so there\'s '
                'nothing to compare with. Some providers don\'t expose their '
                'keys, the checks against what the nameservers serve still '
                'apply.',
                checks[id]['detail'],
            )
        self.assertNotIn('parent-ds-key-state', checks)
        # while it isn't signing, or isn't done, they aren't there yet
        for kwargs in ({}, {'signing': True, 'in_progress': True}):
            checks, _, _ = run(parent_ds=[KSK_DS], keys=[], **kwargs)
            for id in ('parent-ds-keys', 'dnskey-provider'):
                self.assertEqual('skipped', checks[id]['status'], id)
                self.assertTrue(
                    checks[id]['detail'].startswith(
                        'The provider reports no keys for the zone, they '
                        'aren\'t available yet'
                    ),
                    kwargs,
                )
        # it's the same without the provider's keys, just why differs
        checks, _, _ = run(parent_ds=[KSK_DS], keys=None)
        for id in ('parent-ds-keys', 'dnskey-provider'):
            self.assertEqual('skipped', checks[id]['status'], id)
            self.assertTrue(
                checks[id]['detail'].startswith(
                    'The provider\'s keys aren\'t available'
                )
            )

    def test_key_state_unvalidated(self):
        # the only DS is for a retired or unpublished key, and the served zone
        # couldn't show it's harmless, signatures weren't checked
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            for state in ('retired', 'unpublished'):
                checks, verdict, _ = run(
                    parent_ds=[KSK_DS], keys=keys(ksk_state=state)
                )
                check = checks['parent-ds-key-state']
                self.assertEqual('problem', check['status'])
                self.assertTrue(
                    check['summary'].endswith(
                        ' only point at keys the provider is retiring or '
                        'doesn\'t publish'
                    )
                )
                self.assertIn(KSK_DS.to_rdata_text(), check['detail'])
                self.assertEqual('broken', verdict['status'])
            # nor does a DS that matches none of the provider's keys
            checks, verdict, _ = run(parent_ds=[KSK_DS], keys=[key(ZSK, 'zsk')])
            check = checks['parent-ds-keys']
            self.assertEqual('problem', check['status'])
            # without cryptography no change can be shown safe
            self.assertIn('Install it and run --verify again', check['detail'])

    @needs_cryptography
    def test_key_state(self):
        # the only DS is for a retired or unpublished key, but the nameservers
        # serve and sign with it, the provider's list and what's served
        # disagree, it's not for the DS to change
        for state in ('retired', 'unpublished'):
            checks, verdict, _ = run(
                parent_ds=[KSK_DS], keys=keys(ksk_state=state)
            )
            check = checks['parent-ds-key-state']
            self.assertEqual('warning', check['status'])
            self.assertTrue(
                check['summary'].endswith(
                    ' only point at keys the provider is retiring or doesn\'t '
                    'publish, though the zone validates'
                )
            )
            self.assertIn(KSK_DS.to_rdata_text(), check['detail'])
            self.assertIn(
                'The nameservers serve and sign with these keys and the zone '
                'validates, so the provider\'s key list and what\'s served '
                'disagree',
                check['detail'],
            )
            self.assertIn('Work out which is right', check['detail'])
            self.assertNotIn('Publish the DS', check['detail'])
            self.assertEqual('secure', verdict['status'])

        # a DS that matches none of the provider's keys, the same
        checks, verdict, _ = run(parent_ds=[KSK_DS], keys=[key(ZSK, 'zsk')])
        check = checks['parent-ds-keys']
        self.assertEqual('warning', check['status'])
        self.assertTrue(
            check['summary'].endswith(
                ' match a key the provider reports, though the zone validates'
            )
        )
        self.assertIn(
            'The nameservers serve a key these match', check['detail']
        )
        self.assertEqual('secure', verdict['status'])

        # a key the provider only reports by a SHA-256 DS, the parent has a
        # SHA-384 one for it: the served key links them
        ds_only = {**key(KSK, 'ksk'), 'dnskey': None}
        checks, verdict, _ = run(
            parent_ds=[KSK.ds(ZONE, 4)], keys=[ds_only, key(ZSK, 'zsk')]
        )
        self.assertEqual('ok', checks['parent-ds-keys']['status'])
        self.assertEqual('secure', verdict['status'])
        # without the served key it can't be checked, it's no mismatch
        checks, verdict, _ = run(
            parent_ds=[KSK.ds(ZONE, 4)],
            keys=[ds_only, key(ZSK, 'zsk')],
            obs=observed(server(dnskeys=(ZSK_TEXT,)), ns2(dnskeys=(ZSK_TEXT,))),
        )
        check = checks['parent-ds-keys']
        self.assertEqual('warning', check['status'])
        self.assertTrue(
            check['summary'].endswith(
                ' can\'t be checked against the provider\'s keys'
            )
        )
        self.assertIn('only reports the key by DS records', check['detail'])

        checks, _, _ = run(parent_ds=[KSK_DS], keys=keys(ksk_state='retired'))
        self.assertIn(
            'for retired keys', checks['parent-ds-key-state']['detail']
        )
        checks, _, _ = run(
            parent_ds=[KSK_DS], keys=keys(ksk_state='unpublished')
        )
        self.assertIn(
            'for keys that aren\'t in the zone\'s DNSKEY set',
            checks['parent-ds-key-state']['detail'],
        )

        # another DS points at a key in use, a pre-published one counts
        for zsk_state in ('active', 'published', None):
            checks, _, _ = run(
                parent_ds=[KSK_DS, ZSK_DS],
                keys=[
                    key(KSK, 'ksk', 'retired'),
                    key(ZSK, 'zsk', zsk_state, ds=[ZSK_DS]),
                ],
            )
            check = checks['parent-ds-key-state']
            self.assertEqual('warning', check['status'])
            self.assertIn('Another DS points at a key in use', check['detail'])

        # a retired and an unpublished one, both listed
        checks, _, _ = run(
            parent_ds=[KSK_DS, ZSK_DS],
            keys=[
                key(KSK, 'ksk', 'retired'),
                key(ZSK, 'zsk', 'unpublished', ds=[ZSK_DS]),
            ],
        )
        check = checks['parent-ds-key-state']
        self.assertEqual('warning', check['status'])
        self.assertIn('for retired keys', check['detail'])
        self.assertIn('; for keys that aren\'t in', check['detail'])


class TestEvaluateDelegation(TestCase):
    def test_case_insensitive(self):
        # DNS names aren't case sensitive, a zone NS record spelled
        # differently from the parent's matches it
        checks, verdict, _ = run(
            observed(
                server(ns=('NS1.Signed.Tests.', 'ns2.signed.tests.')),
                ns2(ns=(NS[0], 'NS2.SIGNED.TESTS.')),
                nameservers=('ns1.signed.TESTS.', NS[1]),
            ),
            parent_ds=[KSK_DS],
        )
        check = checks['delegation']
        self.assertEqual('ok', check['status'])
        self.assertIn('2 nameservers', check['summary'])

    def test_failed(self):
        checks, verdict, _ = run(
            observed(error='no usable response'), parent_ds=[KSK_DS]
        )
        check = checks['delegation']
        self.assertEqual('skipped', check['status'])
        self.assertIn(
            'The lookup failed: no usable response. ', check['detail']
        )
        self.assertIn('port 53', check['detail'])
        # nothing about the servers
        self.assertEqual(
            {'parent-ds', 'delegation', 'parent-ds-keys', 'parent-ds-digest'},
            set(checks),
        )
        self.assertEqual('unverified', verdict['status'])
        self.assertTrue(
            verdict['summary'].startswith(
                'Couldn\'t be verified: Couldn\'t find the zone\'s delegation'
            )
        )

    def test_undelegated(self):
        def undelegated(exists=True):
            obs = observed(error='not delegated')
            obs['not_delegated'] = {'parent': 'tests.', 'exists': exists}
            return obs

        skipped = {
            'nameservers-answer': 'The zone\'s nameservers weren\'t checked',
            'nameservers-signed': 'Whether the nameservers serve the zone '
            'signed wasn\'t checked',
        }

        # a DS at the parent, a name inside it
        checks, verdict, _ = run(
            undelegated(), parent_ds=[KSK_DS], keys=keys(), signing=True
        )
        self.assertEqual(
            {
                'parent-ds': 'ok',
                'delegation': 'warning',
                'nameservers-answer': 'skipped',
                'nameservers-signed': 'skipped',
                'chain': 'skipped',
                'parent-ds-keys': 'ok',
                'parent-ds-key-state': 'ok',
                'parent-ds-digest': 'ok',
            },
            statuses(checks),
        )
        check = checks['delegation']
        self.assertEqual(
            # the verdict explains what a DS record is, it's first
            'The parent has a DS record for the zone but doesn\'t delegate it',
            check['summary'],
        )
        self.assertTrue(
            check['detail'].startswith(
                'The nameservers for tests. answer for signed.tests. '
                'themselves and have no NS records for it, so resolvers never '
                'reach the zone\'s nameservers and answer from tests. instead.'
            )
        )
        self.assertIn(
            'If tests. is managed with octoDNS, they go in its zone config as '
            'an NS record named signed, next to the DS record.',
            check['detail'],
        )
        self.assertIn('remove the DS record instead', check['detail'])
        self.assertNotIn('port 53', check['detail'])
        for id, summary in skipped.items():
            self.assertEqual(summary, checks[id]['summary'])
            self.assertEqual(
                'The zone isn\'t delegated, so there are no nameservers to '
                'check from the parent\'s side. Run --verify again once it is.',
                checks[id]['detail'],
            )
        self.assertEqual('undelegated', verdict['status'])
        self.assertEqual(
            'Not delegated: the parent zone has no NS records for the zone, '
            'so resolvers don\'t use it. The DS record (the record in the '
            'parent zone that tells validating resolvers which of the zone\'s '
            'keys to trust) at the parent has no effect until it\'s delegated. '
            'Next step: add the NS records at the parent.',
            verdict['summary'],
        )

        # without a DS, the provider's signing
        checks, verdict, _ = run(
            undelegated(), parent_ds=[], keys=keys(), signing=True
        )
        self.assertEqual(
            {
                'parent-ds': 'ok',
                'delegation': 'info',
                'nameservers-answer': 'skipped',
                'nameservers-signed': 'skipped',
            },
            statuses(checks),
        )
        self.assertEqual(
            'The parent has no DS record (the record in the parent zone that '
            'tells validating resolvers which of the zone\'s keys to trust) '
            'for the zone, as expected while it isn\'t delegated',
            checks['parent-ds']['summary'],
        )
        check = checks['delegation']
        self.assertEqual(
            'The zone isn\'t delegated from its parent', check['summary']
        )
        self.assertIn(
            'Publish a DS record only once the delegation', check['detail']
        )
        self.assertNotIn('port 53', check['detail'])
        self.assertEqual('undelegated', verdict['status'])

        # the parent says it doesn't exist, so it has no DS for it either,
        # even though the DS lookup failed
        checks, verdict, _ = run(
            undelegated(exists=False),
            parent_ds_error='the authoritative servers say it doesn\'t exist',
        )
        self.assertEqual('ok', checks['parent-ds']['status'])
        self.assertEqual('info', checks['delegation']['status'])
        self.assertTrue(
            checks['delegation']['detail'].startswith(
                'The nameservers for tests. say signed.tests. doesn\'t exist, '
                'there are no NS records for it, so resolvers don\'t use'
            )
        )
        self.assertEqual('undelegated', verdict['status'])

        # a DS that matches none of the provider's keys is still reported,
        # as a warning, no nameserver was asked for the zone's keys
        checks, verdict, _ = run(
            undelegated(), parent_ds=[OTHER_DS], keys=keys(), signing=True
        )
        self.assertEqual('warning', checks['parent-ds-keys']['status'])
        self.assertEqual('undelegated', verdict['status'])
        self.assertTrue(
            verdict['summary'].endswith(
                'Next step: add the NS records at the parent.'
            )
        )

    def test_shared(self):
        checks, _, _ = run(observed(shared=True), parent_ds=[KSK_DS])
        check = checks['delegation']
        self.assertEqual('info', check['status'])
        self.assertIn(', '.join(NS), check['detail'])

    def test_mismatch(self):
        # only at the parent, only in the zone
        checks, _, _ = run(
            observed(nameservers=(NS[0], 'old.example.')), parent_ds=[KSK_DS]
        )
        check = checks['delegation']
        self.assertEqual('warning', check['status'])
        self.assertIn('Only at the parent: old.example.', check['detail'])
        self.assertIn('Only in the zone: ns2.signed.tests.', check['detail'])

        # the nameservers disagree
        checks, _, _ = run(
            observed(server(), ns2(ns=NS + ('ns3.signed.tests.',))),
            parent_ds=[KSK_DS],
        )
        check = checks['delegation']
        self.assertEqual('warning', check['status'])
        self.assertIn('Only in the zone: ns3.signed.tests.', check['detail'])
        self.assertIn(
            'The nameservers disagree about the zone\'s NS records: '
            'ns1.signed.tests. (10.3.0.1) have ns1.signed.tests., '
            'ns2.signed.tests.; ns2.signed.tests. (10.3.0.2) have '
            'ns1.signed.tests., ns2.signed.tests., ns3.signed.tests..',
            check['detail'],
        )

    def test_no_apex_ns(self):
        checks, _, _ = run(
            observed(server(ns=()), ns2(ns=())), parent_ds=[KSK_DS]
        )
        self.assertEqual('skipped', checks['delegation']['status'])
        self.assertIn(
            'own NS records from its nameservers',
            checks['delegation']['summary'],
        )


class TestEvaluateNameservers(TestCase):
    def test_none_answered(self):
        obs = observed(
            server(status='no-answer', error='SOA query: no answer'),
            ns2(status='unreachable', error='can\'t be reached from here'),
            nameserver_errors={'ns3.example.': 'it has no addresses'},
        )
        checks, verdict, _ = run(obs, parent_ds=[KSK_DS], configured=True)
        check = checks['nameservers-answer']
        self.assertEqual('skipped', check['status'])
        self.assertTrue(
            check['detail'].startswith(
                'ns1.signed.tests. (10.3.0.1): SOA query: no answer; '
                'ns2.signed.tests. (10.3.0.2): can\'t be reached from here; '
                'ns3.example.: it has no addresses. '
            )
        )
        self.assertIn('port 53', check['detail'])
        for id in ('nameservers-signed', 'chain', 'config'):
            self.assertNotIn(id, checks)
        self.assertEqual('skipped', checks['delegation']['status'])
        self.assertEqual('unverified', verdict['status'])

    def test_some_failed(self):
        obs = observed(
            server(),
            ns2(status='lame', error='answered with REFUSED'),
            server(
                name='ns3.signed.tests.',
                address='10.3.0.3',
                status='no-answer',
                error='SOA query: no answer, timed out',
            ),
            # only unreachable addresses, never checked
            server(
                name='ns4.signed.tests.',
                address='fd00::4',
                status='unreachable',
                error='can\'t be reached from here',
            ),
            # unreachable at one address, answered at another
            server(address='fd00::1', status='unreachable', error='nope'),
            # unreachable at one address, timed out at another, only listed
            # for the time out
            server(
                name='ns3.signed.tests.',
                address='fd00::3',
                status='unreachable',
                error='nope',
            ),
            nameserver_errors={'ns5.example.': 'it has no addresses'},
        )
        checks, _, _ = run(obs, parent_ds=[KSK_DS])
        check = checks['nameservers-answer']
        self.assertEqual('warning', check['status'])
        self.assertEqual(
            'Some of the zone\'s nameservers didn\'t answer for it properly',
            check['summary'],
        )
        self.assertTrue(
            check['detail'].startswith(
                'ns2.signed.tests. (10.3.0.2): answered with REFUSED; '
                'ns3.signed.tests. (10.3.0.3): SOA query: no answer, timed '
                'out; ns5.example.: it has no addresses; ns4.signed.tests.: '
                'none of its addresses can be reached from here, it wasn\'t '
                'checked. '
            ),
            check['detail'],
        )

    def test_unreachable_addresses(self):
        obs = observed(
            server(),
            ns2(),
            server(address='fd00::1', status='unreachable', error='nope'),
        )
        checks, _, _ = run(obs, parent_ds=[KSK_DS])
        check = checks['nameservers-answer']
        self.assertEqual('info', check['status'])
        self.assertTrue(
            check['detail'].startswith('ns1.signed.tests. (fd00::1), often'),
            check['detail'],
        )

    def test_signed(self):
        # none signed with a DS at the parent
        obs = observed(unsigned(), unsigned(name=NS[1], address='10.3.0.2'))
        checks, verdict, _ = run(obs, parent_ds=[KSK_DS], keys=keys())
        check = checks['nameservers-signed']
        self.assertEqual('problem', check['status'])
        self.assertTrue(
            check['detail'].startswith(
                'ns1.signed.tests. (10.3.0.1) serves no DNSKEY records; '
            )
        )
        self.assertEqual('broken', verdict['status'])
        for id in ('chain', 'dnskey-signature', 'dnskey-provider'):
            self.assertNotIn(id, checks)

        # some unsigned, each reason
        obs = observed(
            server(),
            ns2(dnskey_rrsigs=()),
            server(name=NS[1], address='10.3.0.3', soa_rrsigs=()),
            unsigned(name=NS[1], address='10.3.0.4'),
        )
        checks, verdict, _ = run(obs, parent_ds=[KSK_DS])
        check = checks['nameservers-signed']
        self.assertEqual('problem', check['status'])
        self.assertEqual(
            'ns2.signed.tests. (10.3.0.2) serves DNSKEY records without '
            'signatures; ns2.signed.tests. (10.3.0.3) serves an SOA record '
            'without a signature; ns2.signed.tests. (10.3.0.4) serves no '
            'DNSKEY records. ',
            check['detail'][: check['detail'].index('Resolvers')],
        )
        self.assertIn('more than one provider serves', check['detail'])
        self.assertEqual('broken', verdict['status'])

        # without a DS it's a warning
        checks, _, _ = run(obs, parent_ds=[])
        self.assertEqual('warning', checks['nameservers-signed']['status'])
        self.assertIn(
            'before you publish a DS', checks['nameservers-signed']['detail']
        )
        # as when the lookup failed
        checks, _, _ = run(obs, parent_ds_error='nope')
        self.assertEqual('warning', checks['nameservers-signed']['status'])

    def test_consistent(self):
        # one signed server, nothing to compare
        checks, _, _ = run(observed(server()), parent_ds=[KSK_DS])
        self.assertNotIn('dnskey-consistent', checks)

        obs = observed(server(), ns2(dnskeys=(KSK_TEXT,)))
        checks, _, _ = run(obs, parent_ds=[KSK_DS])
        check = checks['dnskey-consistent']
        self.assertEqual('warning', check['status'])
        self.assertTrue(
            check['detail'].startswith(
                'ns1.signed.tests. (10.3.0.1) serve key tags 56390, 64661; '
                'ns2.signed.tests. (10.3.0.2) serve key tags 64661. '
            ),
            check['detail'],
        )

    @needs_cryptography
    def test_invalid_served_key(self):
        # a DNSKEY with a protocol other than 3 is ignored
        obs = observed(server(dnskeys=(KSK_TEXT, ZSK_TEXT, '256 4 13 AQID')))
        checks, _, _ = run(obs, parent_ds=[KSK_DS], keys=keys())
        self.assertEqual('ok', checks['dnskey-provider']['status'])
        # it's in the signed RRset, the signatures don't match it any more,
        # the DS leads to no key that signs it
        self.assertEqual('problem', checks['dnskey-signature']['status'])
        self.assertEqual(
            'None of the parent\'s DS records point at a key that signs the '
            'zone\'s keys',
            checks['chain']['summary'],
        )


class TestEvaluateProviderKeys(TestCase):
    def test_dnskey_provider(self):
        # not served
        checks, _, _ = run(
            observed(server(dnskeys=(KSK_TEXT,))),
            parent_ds=[KSK_DS],
            keys=keys(),
        )
        check = checks['dnskey-provider']
        self.assertEqual('warning', check['status'])
        self.assertTrue(
            check['detail'].startswith(
                'The provider reports keys that the nameservers don\'t serve, '
                'key tags 56390. This is usually a key rollover'
            ),
            check['detail'],
        )
        # unless it's unpublished, or retired, which may or may not still
        # be in the DNSKEY RRset
        for state in ('unpublished', 'retired'):
            checks, _, _ = run(
                observed(server(dnskeys=(KSK_TEXT,))),
                parent_ds=[KSK_DS],
                keys=keys(zsk_state=state),
            )
            self.assertEqual('ok', checks['dnskey-provider']['status'], state)

        # served but not reported, the provider reports a zsk, so the
        # served one it doesn't report is a mismatch
        other_zsk = DnskeyValue(
            DnskeyValue.from_rdata_text(ZSK_TEXT.replace('uHiS', 'uHiT'))
        )
        checks, _, _ = run(
            parent_ds=[KSK_DS],
            keys=[key(KSK, 'ksk'), key(other_zsk, 'zsk', 'unpublished')],
        )
        check = checks['dnskey-provider']
        self.assertEqual('warning', check['status'])
        self.assertIn(
            'The nameservers serve keys the provider doesn\'t report, key '
            'tags 56390.',
            check['detail'],
        )
        # also with a reported key that has no SEP flag, whatever its role
        checks, _, _ = run(
            parent_ds=[KSK_DS],
            keys=[key(KSK, 'ksk'), key(other_zsk, 'csk', 'unpublished')],
        )
        check = checks['dnskey-provider']
        self.assertEqual('warning', check['status'])
        self.assertNotIn('don\'t serve', check['detail'])
        # or a zsk role without a key
        zsk_ds_only = {**key(KSK, 'zsk'), 'dnskey': None}
        checks, _, _ = run(
            parent_ds=[KSK_DS], keys=[key(KSK, 'ksk'), zsk_ds_only]
        )
        self.assertEqual('warning', checks['dnskey-provider']['status'])

        # the provider only reports its key signing keys, e.g. Route 53, the
        # served zsk it doesn't report isn't a mismatch
        for reported in (
            [key(KSK, 'ksk')],
            # reported only by its DS
            [{**key(KSK, 'ksk'), 'dnskey': None}],
        ):
            checks, _, _ = run(parent_ds=[KSK_DS], keys=reported)
            check = checks['dnskey-provider']
            self.assertEqual('ok', check['status'])
            self.assertEqual(
                'The served DNSKEY records match the keys the provider '
                'reports, it doesn\'t report its zone signing keys, key tags '
                '56390',
                check['summary'],
            )
            self.assertIsNone(check['detail'])

        # an unreported served key with SEP set is a mismatch
        other_ksk = DnskeyValue(
            DnskeyValue.from_rdata_text(KSK_TEXT.replace('jBG8', 'jBG9'))
        )
        checks, _, _ = run(
            observed(
                server(dnskeys=(KSK_TEXT, ZSK_TEXT, other_ksk.to_rdata_text()))
            ),
            parent_ds=[KSK_DS],
            keys=[key(KSK, 'ksk')],
        )
        check = checks['dnskey-provider']
        self.assertEqual('warning', check['status'])
        self.assertIn(
            f'key tags {", ".join(str(t) for t in sorted((ZSK.key_tag, other_ksk.key_tag)))}.',
            check['detail'],
        )
        # so is a revoked one, and one that isn't a zone key
        for flags in ('384 ', '0 '):
            odd = ZSK_TEXT.replace('256 ', flags, 1)
            checks, _, _ = run(
                observed(server(dnskeys=(KSK_TEXT, ZSK_TEXT, odd))),
                parent_ds=[KSK_DS],
                keys=[key(KSK, 'ksk')],
            )
            self.assertEqual(
                'warning', checks['dnskey-provider']['status'], flags
            )

        # a key reported only by its DS that isn't served
        other = {
            'dnskey': None,
            'key_tag': 12345,
            'algorithm': 13,
            'role': 'ksk',
            'state': 'active',
            'ds': [OTHER_DS],
        }
        checks, _, _ = run(parent_ds=[KSK_DS], keys=keys() + [other])
        check = checks['dnskey-provider']
        self.assertEqual('warning', check['status'])
        self.assertIn('key tags 12345.', check['detail'])


class TestEvaluateChain(TestCase):
    @needs_cryptography
    def test_broken(self):
        # none of the DS match on any nameserver
        checks, verdict, _ = run(parent_ds=[OTHER_DS])
        check = checks['chain']
        self.assertEqual('problem', check['status'])
        self.assertIn(
            f'{OTHER_DS.to_rdata_text()} matches no key the nameservers serve',
            check['detail'],
        )
        self.assertEqual('problem', checks['dnskey-signature']['status'])
        self.assertEqual('broken', verdict['status'])
        # the served key that signs everywhere, its DS proven to fix it
        if _load_dnssec() is not None:
            self.assertIn(
                f'Publish {KSK_DS.to_rdata_text()} (key tag 64661) at the '
                'parent',
                check['detail'],
            )

        # on some nameservers
        checks, _, _ = run(
            observed(server(), ns2(dnskeys=(ZSK_TEXT,))), parent_ds=[KSK_DS]
        )
        check = checks['chain']
        self.assertEqual('problem', check['status'])
        self.assertEqual(
            'Some nameservers don\'t serve a key the parent\'s DS records '
            'match',
            check['summary'],
        )
        self.assertIn(
            'that ask ns2.signed.tests. (10.3.0.2) can\'t follow',
            check['detail'],
        )

    @needs_cryptography
    def test_stale(self):
        checks, verdict, _ = run(parent_ds=[KSK_DS, OTHER_DS])
        check = checks['chain']
        self.assertEqual('warning', check['status'])
        self.assertIn(
            f'{OTHER_DS.to_rdata_text()} matches no key the nameservers serve',
            check['detail'],
        )
        self.assertIn(
            f'Remove {OTHER_DS.to_rdata_text()} at the parent', check['detail']
        )
        self.assertNotIn('Notes:', check['detail'])
        self.assertEqual('secure', verdict['status'])

        # a DS that can't be checked isn't stale, it's judged on the one
        # that can and mentioned
        checks, verdict, _ = run(parent_ds=[KSK_DS, GOST_DS])
        check = checks['chain']
        self.assertEqual('warning', check['status'])
        self.assertTrue(check['summary'].endswith('with a caveat'))
        self.assertTrue(
            check['detail'].startswith(
                f'{GOST_DS.to_rdata_text()} can\'t be checked'
            )
        )
        self.assertEqual('secure', verdict['status'])

    def test_digest_preference(self):
        # a correct SHA-1 DS and an incorrect SHA-256 one for the same key:
        # validators ignore SHA-1 DS records when there are SHA-256 ones
        # (RFC 4509), so the SHA-1 one can't save the zone
        wrong = DsValue(DsValue.from_rdata_text(f'64661 13 2 {"ab" * 32}'))
        checks, verdict, _ = run(parent_ds=[KSK_SHA1, wrong])
        check = checks['chain']
        self.assertEqual('problem', check['status'])
        self.assertIn(
            f'{KSK_SHA1.to_rdata_text()} isn\'t used', check['detail']
        )
        self.assertEqual('broken', verdict['status'])

        # a SHA-1 DS for a key algorithm validators don't support doesn't
        # count as being there
        odd = DsValue(DsValue.from_rdata_text(f'1234 250 2 {"ab" * 32}'))
        checks, _, _ = run(parent_ds=[KSK_SHA1, odd])
        self.assertNotEqual('problem', checks['chain']['status'])

        # both right, the SHA-1 one is mentioned, it doesn't change the result
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            checks, _, _ = run(parent_ds=[KSK_SHA1, KSK_DS])
        check = checks['chain']
        self.assertEqual('ok', check['status'])
        self.assertIn(
            f'{KSK_SHA1.to_rdata_text()} isn\'t used', check['detail']
        )

    @needs_cryptography
    def test_strongest_digest(self):
        # a wrong SHA-384 DS next to a right SHA-256 one: validators that
        # only use the strongest digest type fail the zone, the rest accept
        # it, that's a warning, and the verdict says who it's secure for
        for wrong in (
            DsValue(DsValue.from_rdata_text(f'64661 13 4 {"ab" * 48}')),
            # a stale one for another key
            DsValue(DsValue.from_rdata_text(f'12345 13 4 {"ab" * 48}')),
        ):
            checks, verdict, _ = run(parent_ds=[KSK_DS, wrong], keys=keys())
            check = checks['chain']
            self.assertEqual('warning', check['status'])
            self.assertTrue(
                check['summary'].endswith(
                    'fails for validators that only use the parent\'s '
                    'strongest DS digest type'
                ),
                check['summary'],
            )
            self.assertIn(wrong.to_rdata_text(), check['detail'])
            self.assertIn('SHA-384', check['detail'])
            self.assertEqual('secure', verdict['status'])
            self.assertTrue(
                verdict['summary'].startswith(
                    'Secure for validators that use any of the parent\'s DS '
                    'digest types:'
                ),
                verdict['summary'],
            )
            # removing the wrong one is the change
            self.assertIn(
                f'Next step: remove {wrong.to_rdata_text()} at the parent.',
                check['detail'],
            )
            detail = checks['parent-ds-keys']['detail']
            self.assertIn('The zone validates without it', detail)

        # a SHA-384 DS for a key algorithm validators don't support, unknown
        # or refused (DSA, 3), is left out of choosing the strongest type
        # (RFC 6840 section 5.2)
        for algorithm in (250, 99, 3):
            odd = DsValue(
                DsValue.from_rdata_text(f'1234 {algorithm} 4 {"ab" * 48}')
            )
            checks, verdict, _ = run(parent_ds=[KSK_DS, odd], keys=keys())
            # disregarded, nothing about digest strength
            self.assertEqual('warning', checks['chain']['status'])
            self.assertTrue(
                checks['chain']['summary'].endswith('with a caveat')
            )
            self.assertIn('they disregard it', checks['chain']['detail'])
            self.assertEqual('secure', verdict['status'])
            self.assertTrue(verdict['summary'].startswith('Secure: '))
            self.assertIn(
                'The zone validates without it',
                checks['parent-ds-keys']['detail'],
            )
        # one for RSASHA1 (5) counts, some validators still support it, and
        # those that only use the strongest digest type would fail the zone,
        # it's a warning rather than a problem either way
        odd = DsValue(DsValue.from_rdata_text(f'1234 5 4 {"ab" * 48}'))
        checks, verdict, _ = run(parent_ds=[KSK_DS, odd], keys=keys())
        self.assertEqual('warning', checks['chain']['status'])
        self.assertIn('strongest', checks['chain']['summary'])
        self.assertEqual('secure', verdict['status'])

    def test_unchecked_digest(self):
        # the parent's only DS is of a digest type that can't be checked,
        # nothing was matched, so the chain isn't called broken
        checks, verdict, _ = run(parent_ds=[GOST_DS])
        check = checks['chain']
        self.assertEqual('skipped', check['status'])
        self.assertIn(
            'None of them uses a digest type octoDNS can check', check['detail']
        )
        self.assertIn(GOST_DS.to_rdata_text(), check['detail'])
        self.assertEqual('warning', checks['parent-ds-digest']['status'])
        self.assertEqual('unverified', verdict['status'])
        self.assertTrue(
            verdict['summary'].startswith(
                'Couldn\'t be verified: The parent\'s DS records'
            )
        )

    @needs_cryptography
    def test_flags(self):
        # a DS for the ZSK, which doesn't have the SEP flag, still anchors the
        # chain, with a caveat
        checks, verdict, _ = run(parent_ds=[ZSK_DS])
        check = checks['chain']
        self.assertEqual('warning', check['status'])
        self.assertEqual(
            'The parent\'s DS records (the record in the parent zone that '
            'tells validating resolvers which of the zone\'s keys to trust) '
            'match served keys, with a caveat',
            check['summary'],
        )
        self.assertIn(
            'which doesn\'t have the SEP flag (Secure Entry Point',
            check['detail'],
        )
        self.assertEqual('ok', checks['dnskey-signature']['status'])
        self.assertEqual('secure', verdict['status'])

        # a revoked key and one that isn't a zone key don't
        public_key = KSK_TEXT.split(' ', 3)[3]
        for flags, why in ((385, 'which is revoked'), (1, 'isn\'t a zone key')):
            value = DnskeyValue(
                DnskeyValue.from_rdata_text(f'{flags} 3 13 {public_key}')
            )
            checks, _, _ = run(
                observed(server(dnskeys=(value.to_rdata_text(), ZSK_TEXT))),
                parent_ds=[value.ds(ZONE)],
            )
            check = checks['chain']
            self.assertEqual('problem', check['status'])
            self.assertIn(why, check['detail'])


def make_key(algorithm=13, flags=257):
    # a new key pair, needs cryptography: the private key and the DNSKEY
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    dnssec = _load_dnssec()
    if algorithm == 13:
        private = ec.generate_private_key(ec.SECP256R1())
    elif algorithm == 15:
        private = ed25519.Ed25519PrivateKey.generate()
    else:
        private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    return private, dnssec.make_dnskey(private.public_key(), algorithm, flags)


def colliding_keys():
    # two key signing keys with the same algorithm and key tag, RFC 4034
    # appendix B allows that, a few hundred keys find a pair
    dnssec = _load_dnssec()
    seen = {}
    while True:
        new = make_key()
        tag = dnssec.key_id(new[1])
        if tag in seen:
            return seen[tag], new
        seen[tag] = new


def ds_for(key, digest_type=2):
    value = DnskeyValue(DnskeyValue.from_rdata_text(key[1].to_text()))
    return value.ds(ZONE, digest_type)


def signed_by(served, dnskey_signers, soa_signers, expired=()):
    # server() arguments for a zone serving these keys, its DNSKEY and SOA
    # records signed by the given ones, those by the keys in expired with
    # signatures that expired before NOW
    dnssec = _load_dnssec()
    origin = dns.name.from_text(ZONE)
    dnskeys = tuple(key[1].to_text() for key in served)

    def sign(rrset_, key):
        old = any(key is k for k in expired)
        return dnssec.sign(
            rrset_,
            key[0],
            origin,
            key[1],
            inception=INCEPTION - 30 * DAY if old else INCEPTION,
            expiration=INCEPTION + DAY if old else EXPIRATION,
        ).to_text()

    dnskey_rrset = rrset(ZONE, 'DNSKEY', *dnskeys)
    soa_rrset = rrset(ZONE, 'SOA', SIGNED_SOA)
    return {
        'dnskeys': dnskeys,
        'dnskey_rrsigs': tuple(sign(dnskey_rrset, k) for k in dnskey_signers),
        'soa_rrsigs': tuple(sign(soa_rrset, k) for k in soa_signers),
    }


@needs_cryptography
class TestEvaluateAnchors(TestCase):
    def test_key_tag_collision(self):
        # the DS matches key a, key b has the same algorithm and key tag and
        # it alone signs the DNSKEY records, resolvers only use a
        a, b = colliding_keys()
        zsk = make_key(flags=256)
        kwargs = signed_by((a, b, zsk), (b,), (zsk,))
        checks, verdict, _ = run(
            observed(server(**kwargs), ns2(**kwargs)), parent_ds=[ds_for(a)]
        )
        self.assertEqual('problem', checks['dnskey-signature']['status'])
        self.assertEqual('broken', verdict['status'])
        # signed by a it's fine
        kwargs = signed_by((a, b, zsk), (a,), (zsk,))
        checks, verdict, _ = run(
            observed(server(**kwargs), ns2(**kwargs)), parent_ds=[ds_for(a)]
        )
        self.assertEqual('ok', checks['dnskey-signature']['status'])
        self.assertEqual('secure', verdict['status'])

    def test_anchored_on_different_servers(self):
        # mid rollover, each server serves and signs with a different key
        # signing key and the parent has a DS for each: neither DS is stale
        k1 = make_key()
        k2 = make_key()
        zsk = make_key(flags=256)
        obs = observed(
            server(**signed_by((k1, zsk), (k1,), (zsk,))),
            ns2(**signed_by((k2, zsk), (k2,), (zsk,))),
        )
        checks, verdict, _ = run(obs, parent_ds=[ds_for(k1), ds_for(k2)])
        self.assertEqual('ok', checks['chain']['status'])
        self.assertEqual('warning', checks['dnskey-consistent']['status'])
        self.assertEqual('secure', verdict['status'])

        # only k1's DS at the parent, ns2 is broken, but k1's DS is what ns1
        # needs, it mustn't be called old
        checks, verdict, _ = run(obs, parent_ds=[ds_for(k1)])
        check = checks['chain']
        self.assertEqual('problem', check['status'])
        self.assertIn('ns2.signed.tests. (10.3.0.2)', check['detail'])
        self.assertNotIn('remove the old', check['detail'])
        self.assertIn('Don\'t remove', check['detail'])
        self.assertEqual('broken', verdict['status'])


# a DSA (algorithm 3) key, which dnspython's policy refuses, and a signature
# by it
DSA_KEY = '256 3 3 ' + 'A' * 86 + '=='


def dsa_rrsig(type_covered):
    tag = DnskeyValue(DnskeyValue.from_rdata_text(DSA_KEY)).key_tag
    return (
        f'{type_covered} 3 2 3600 20260131000000 20260101000000 {tag} '
        f'signed.tests. {"A" * 86}=='
    )


@needs_cryptography
class TestEvaluateCurrentAndValid(TestCase):
    def test_expired_valid_and_current_unsupported(self):
        # the SOA's algorithm 13 signature is valid but expired, its
        # algorithm 3 one is current but can't be checked: no signature is
        # both, the zone's bogus
        dnssec = _load_dnssec()
        ksk = make_key()
        zsk = make_key(flags=256)
        dnskeys = (ksk[1].to_text(), zsk[1].to_text(), DSA_KEY)
        origin = dns.name.from_text(ZONE)
        dnskey_rrsig = dnssec.sign(
            rrset(ZONE, 'DNSKEY', *dnskeys),
            ksk[0],
            origin,
            ksk[1],
            inception=INCEPTION,
            expiration=EXPIRATION,
        ).to_text()
        expired = dnssec.sign(
            rrset(ZONE, 'SOA', SIGNED_SOA),
            zsk[0],
            origin,
            zsk[1],
            inception=INCEPTION - 30 * DAY,
            expiration=INCEPTION + DAY,
        ).to_text()
        kwargs = {
            'dnskeys': dnskeys,
            'dnskey_rrsigs': (dnskey_rrsig,),
            'soa_rrsigs': (expired, dsa_rrsig('SOA')),
        }
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, verdict, _ = run(obs, parent_ds=[ds_for(ksk)])
        self.assertEqual('problem', checks['signature-validity']['status'])
        self.assertIn(
            f'SOA signature by key tag {DnskeyValue(DnskeyValue.from_rdata_text(zsk[1].to_text())).key_tag} expired',
            checks['signature-validity']['detail'],
        )
        self.assertEqual('broken', verdict['status'])

        # the algorithm 3 signature alone, current, can't be checked
        kwargs['soa_rrsigs'] = (dsa_rrsig('SOA'),)
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, verdict, _ = run(obs, parent_ds=[ds_for(ksk)])
        self.assertEqual('skipped', checks['soa-signature']['status'])
        # the DNSKEY records' signature is the one judged, the SOA's aren't,
        # it doesn't say they all are in their validity period
        check = checks['signature-validity']
        self.assertEqual('ok', check['status'])
        self.assertTrue(
            check['summary'].startswith(
                'The signatures that check out are in their validity period'
            ),
            check['summary'],
        )
        self.assertIn(
            'SOA on ns1.signed.tests. (10.3.0.1), SOA on ns2.signed.tests. '
            '(10.3.0.2)',
            check['detail'],
        )
        self.assertEqual('unverified', verdict['status'])

        # nothing that counts can be checked anywhere, the validity periods
        # aren't judged either
        dnssec = _load_dnssec()
        fake = SimpleNamespace(
            validate_rrsig=dnssec.validate_rrsig,
            UnsupportedAlgorithm=dnssec.UnsupportedAlgorithm,
            ValidationFailure=dnssec.ValidationFailure,
            default_policy=SimpleNamespace(ok_to_validate=lambda key: False),
        )
        with patch('octodns.dnssec_verify._load_dnssec', return_value=fake):
            checks, verdict, _ = run(parent_ds=[KSK_DS])
        self.assertEqual('skipped', checks['signature-validity']['status'])
        self.assertEqual('unverified', verdict['status'])


@needs_cryptography
class TestEvaluateAlgorithms(TestCase):
    def test_sha1_algorithms(self):
        # RSASHA1 and RSASHA1-NSEC3-SHA1: RFC 9905 has resolver operators
        # treat them as unsupported, a zone only signed with them is insecure
        # under current guidance, though many resolvers still validate it
        for algorithm, name in ((5, 'RSASHA1'), (7, 'RSASHA1-NSEC3-SHA1')):
            ksk = make_key(algorithm)
            zsk = make_key(algorithm, flags=256)
            kwargs = signed_by((ksk, zsk), (ksk,), (zsk,))
            obs = observed(server(**kwargs), ns2(**kwargs))
            checks, verdict, _ = run(obs, parent_ds=[ds_for(ksk)])
            self.assertEqual('ok', checks['dnskey-signature']['status'])
            check = checks['signature-algorithm']
            self.assertEqual('warning', check['status'])
            self.assertIn(f'{name} (algorithm {algorithm})', check['detail'])
            self.assertIn('algorithm 13', check['detail'])
            self.assertEqual('insecure', verdict['status'])
            self.assertTrue(
                verdict['summary'].startswith(
                    'Insecure under current guidance: the zone\'s chain of '
                    'trust'
                ),
                verdict['summary'],
            )
            self.assertIn('some deployed resolvers', verdict['summary'])
            # without a DS, it's not ready for one
            checks, verdict, _ = run(obs, parent_ds=[])
            self.assertEqual('warning', checks['signature-algorithm']['status'])
            self.assertIs(False, verdict['publish_ds'])

        # signed with algorithm 13 as well, and the DS points at that key,
        # there's a path that doesn't rely on SHA-1
        ksk5 = make_key(5)
        ksk13 = make_key()
        kwargs = signed_by((ksk5, ksk13), (ksk5, ksk13), (ksk5, ksk13))
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, verdict, _ = run(obs, parent_ds=[ds_for(ksk13)])
        self.assertNotIn('signature-algorithm', checks)
        self.assertTrue(verdict['summary'].startswith('Secure: '))
        # the DS points at the RSASHA1 key, the DNSKEY records' path does
        checks, _, _ = run(obs, parent_ds=[ds_for(ksk5)])
        self.assertEqual('warning', checks['signature-algorithm']['status'])

    def test_no_sha1_algorithm_ds(self):
        # signed with algorithm 5 or 7 and 13, every signature current, no
        # DS at the parent: only the algorithm 13 key's DS is offered, RFC
        # 9905 says not to create DS records for the SHA-1 algorithms
        for algorithm in (5, 7):
            legacy = make_key(algorithm)
            modern = make_key()
            kwargs = signed_by(
                (legacy, modern), (legacy, modern), (legacy, modern)
            )
            obs = observed(server(**kwargs), ns2(**kwargs))
            # from the served keys
            checks, verdict, _ = run(obs, parent_ds=[])
            self.assertNotIn('signature-algorithm', checks)
            self.assertIs(True, verdict['publish_ds'])
            tag = ds_for(modern).key_tag
            self.assertTrue(
                checks['proposed-ds']['summary'].endswith(f'key tag {tag}'),
                checks['proposed-ds']['summary'],
            )
            # from the provider's keys
            provider_keys = [
                {
                    'key_tag': key_tag,
                    'state': 'active',
                    'dnskey': value,
                    'ds': [value.ds(ZONE)],
                }
                for key_tag, value in (
                    (v.key_tag, v)
                    for v in (
                        DnskeyValue(DnskeyValue.from_rdata_text(k[1].to_text()))
                        for k in (legacy, modern)
                    )
                )
            ]
            checks, verdict, _ = run(
                obs,
                parent_ds=[],
                keys=provider_keys,
                signing=True,
                configured=True,
                enabled=True,
            )
            self.assertIs(True, verdict['publish_ds'])
            self.assertEqual(
                [ds_for(modern).to_rdata_text()], verdict['publishable_ds']
            )

        # only algorithm 5 keys: nothing to offer, it's not ready for a DS
        ksk, zsk = make_key(5), make_key(5, flags=256)
        kwargs = signed_by((ksk, zsk), (ksk,), (zsk,))
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, verdict, _ = run(obs, parent_ds=[])
        check = checks['proposed-ds']
        self.assertEqual('warning', check['status'])
        self.assertEqual(
            'None of the served keys can have a DS record', check['summary']
        )
        self.assertIn('RFC 9905', check['detail'])
        self.assertIs(False, verdict['publish_ds'])
        self.assertEqual([], verdict['publishable_ds'])

    def test_expired_modern_signatures(self):
        # current algorithm 5 signatures, and algorithm 13 ones that are
        # valid but expired, DS records for both: validators that treat the
        # SHA-1 algorithms as unsupported use the algorithm 13 DS, its key's
        # signature has expired, they treat the zone as bogus
        ksk5, zsk5 = make_key(5), make_key(5, flags=256)
        ksk13, zsk13 = make_key(), make_key(flags=256)
        kwargs = signed_by(
            (ksk5, zsk5, ksk13, zsk13),
            (ksk5, ksk13),
            (zsk5, zsk13),
            expired=(ksk13, zsk13),
        )
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, verdict, _ = run(obs, parent_ds=[ds_for(ksk5), ds_for(ksk13)])
        self.assertEqual('problem', checks['signature-algorithm']['status'])
        self.assertEqual('warning', checks['signature-validity']['status'])
        self.assertEqual('broken', verdict['status'])
        # only the algorithm 5 DS: insecure for them
        checks, verdict, _ = run(obs, parent_ds=[ds_for(ksk5)])
        self.assertEqual('warning', checks['signature-algorithm']['status'])
        self.assertEqual('insecure', verdict['status'])


@needs_cryptography
class TestEvaluateProposedDs(TestCase):
    def verify(self, obs=None, **kwargs):
        kwargs.setdefault('keys', keys())
        kwargs.setdefault('signing', True)
        kwargs.setdefault('configured', True)
        kwargs.setdefault('enabled', True)
        return run(obs, parent_ds=[], **kwargs)

    def zsk_signed(self):
        # the DNSKEY records are only signed by the ZSK
        return observed(
            server(dnskey_rrsigs=(DNSKEY_RRSIG_ZSK,)),
            ns2(dnskey_rrsigs=(DNSKEY_RRSIG_ZSK,)),
        )

    def test_replacement(self):
        # a DS at the parent for KSK a, which the provider has as published,
        # KSK b's active but only a signs the DNSKEY records: the provider's
        # DS for b would replace a's, and that would break the zone
        a, b, zsk = make_key(), make_key(), make_key(flags=256)

        def provider_key(key, state):
            value = DnskeyValue(DnskeyValue.from_rdata_text(key[1].to_text()))
            return {
                'key_tag': value.key_tag,
                'state': state,
                'dnskey': value,
                'ds': [value.ds(ZONE)] if value.sep else [],
            }

        def verify(dnskey_signers, states):
            kwargs = signed_by((a, b, zsk), dnskey_signers, (zsk,))
            return run(
                observed(server(**kwargs), ns2(**kwargs)),
                parent_ds=[ds_for(a)],
                keys=[
                    provider_key(key, state)
                    for key, state in zip((a, b, zsk), states)
                ],
                signing=True,
                configured=True,
                enabled=True,
            )

        checks, verdict, _ = verify((a,), ('published', 'active', 'active'))
        check = checks['proposed-ds']
        self.assertEqual('warning', check['status'])
        self.assertIn(
            f'key tag {ds_for(b).key_tag} doesn\'t sign the DNSKEY records',
            check['detail'],
        )
        self.assertIn('Keep the DS records at the parent', check['detail'])
        self.assertEqual('secure', verdict['status'])
        self.assertIsNone(verdict['publish_ds'])
        # the records output holds b's DS back
        self.assertEqual([], verdict['publishable_ds'])

        # b signs them too: its DS can be published
        checks, verdict, _ = verify((a, b), ('published', 'active', 'active'))
        self.assertEqual('ok', checks['proposed-ds']['status'])
        self.assertEqual([ds_for(b).to_rdata_text()], verdict['publishable_ds'])

        # the provider's DS is the one at the parent: nothing new to check,
        # no proposed-ds check, and it's publishable
        checks, verdict, _ = verify((a,), ('active', 'published', 'active'))
        self.assertNotIn('proposed-ds', checks)
        self.assertEqual([ds_for(a).to_rdata_text()], verdict['publishable_ds'])

        # no DS the provider would publish, a's retiring and b's only
        # published: nothing to check or present
        checks, verdict, _ = verify((a,), ('retired', 'published', 'active'))
        self.assertNotIn('proposed-ds', checks)
        self.assertEqual([], verdict['publishable_ds'])

    def test_ready(self):
        checks, verdict, _ = self.verify()
        check = checks['proposed-ds']
        self.assertEqual('ok', check['status'])
        self.assertIn('key tag 64661', check['summary'])
        self.assertEqual([KSK_DS.to_rdata_text()], verdict['publishable_ds'])
        self.assertIs(True, verdict['publish_ds'])
        # SHA-256 and SHA-384 DS records for the same key, both fine
        sha384 = KSK.ds(ZONE, 4)
        checks, verdict, _ = self.verify(
            keys=[key(KSK, 'ksk', ds=[KSK_DS, sha384]), key(ZSK, 'zsk')]
        )
        self.assertTrue(
            checks['proposed-ds']['summary'].endswith(', key tag 64661')
        )
        self.assertEqual(
            [KSK_DS.to_rdata_text(), sha384.to_rdata_text()],
            verdict['publishable_ds'],
        )

    def test_key_doesnt_sign(self):
        # the DS the provider reports points at the KSK, which doesn't sign
        # the DNSKEY records: publishing it would break the zone
        checks, verdict, _ = self.verify(self.zsk_signed())
        check = checks['proposed-ds']
        self.assertEqual('warning', check['status'])
        self.assertTrue(
            check['summary'].endswith(
                'would point at doesn\'t sign the zone\'s keys'
            ),
            check['summary'],
        )
        self.assertIn(
            f'{KSK_DS.to_rdata_text()}: key tag 64661 doesn\'t sign the '
            'DNSKEY records on ns1.signed.tests. (10.3.0.1), '
            'ns2.signed.tests. (10.3.0.2)',
            check['detail'],
        )
        self.assertEqual([], verdict['publishable_ds'])
        self.assertIs(False, verdict['publish_ds'])
        self.assertIn('not ready for a DS record', verdict['summary'])

    def test_hidden_keys(self):
        # the provider shows no keys, the served key signing keys are the
        # candidates
        checks, verdict, _ = self.verify(keys=[])
        self.assertEqual('ok', checks['proposed-ds']['status'])
        self.assertIn('key tag 64661', checks['proposed-ds']['summary'])
        # computed from the served key
        self.assertEqual([KSK_DS.to_rdata_text()], verdict['publishable_ds'])
        self.assertIs(True, verdict['publish_ds'])
        checks, verdict, _ = self.verify(self.zsk_signed(), keys=[])
        check = checks['proposed-ds']
        self.assertEqual('warning', check['status'])
        self.assertIn('key tag 64661 doesn\'t sign', check['detail'])
        self.assertIs(False, verdict['publish_ds'])
        # no key signing key at all, any zone key will do
        obs = observed(
            server(dnskeys=(ZSK_TEXT,), dnskey_rrsigs=(DNSKEY_RRSIG_ZSK,))
        )
        checks, _, _ = self.verify(obs, keys=[])
        # the ZSK's signature covered the set with the KSK too, it's no
        # longer valid, but the ZSK is what's checked
        self.assertIn('key tag 56390', checks['proposed-ds']['detail'])

    def test_hidden_keys_named(self):
        # the parent-ds advice names the verified served key's DS
        checks, _, _ = run(parent_ds=[], keys=[], signing=True)
        self.assertIn(
            'publish a DS record for key tag 64661, from the provider\'s '
            'console as the provider reports no keys, computed from the '
            f'served key it\'s {KSK_DS.to_rdata_text()}, at the parent',
            checks['parent-ds']['detail'],
        )

    def test_unserved_key(self):
        # the provider reports another key signing key the nameservers don't
        # serve, its DS is left out, the KSK's is fine
        other = make_key()
        value = DnskeyValue(DnskeyValue.from_rdata_text(other[1].to_text()))
        checks, verdict, _ = self.verify(keys=[*keys(), key(value, 'ksk')])
        check = checks['proposed-ds']
        self.assertEqual('info', check['status'])
        self.assertIn(
            f'{value.ds(ZONE).to_rdata_text()}: key tag {value.key_tag} isn\'t '
            'served as a usable key by ns1.signed.tests. (10.3.0.1), '
            'ns2.signed.tests. (10.3.0.2)',
            check['detail'],
        )
        self.assertEqual([KSK_DS.to_rdata_text()], verdict['publishable_ds'])
        # the provider reporting a key that isn't served is a warning of its
        # own, which holds publishing back too
        self.assertEqual('warning', checks['dnskey-provider']['status'])
        self.assertIs(False, verdict['publish_ds'])

    def test_two_signers(self):
        # each nameserver serves and signs with only its own key signing key,
        # the zone looks like it has two signers, no one DS works for both
        k1, k2 = make_key(), make_key()
        z1, z2 = make_key(flags=256), make_key(flags=256)
        obs = observed(
            server(**signed_by((k1, z1), (k1,), (z1,))),
            ns2(**signed_by((k2, z2), (k2,), (z2,))),
        )
        v1 = DnskeyValue(DnskeyValue.from_rdata_text(k1[1].to_text()))
        for provider_keys in ([], [key(v1, 'ksk')]):
            checks, verdict, _ = self.verify(obs, keys=provider_keys)
            check = checks['proposed-ds']
            self.assertEqual('warning', check['status'])
            self.assertIn('more than one signer', check['detail'])
            self.assertIn('doesn\'t support that yet', check['detail'])
            self.assertIs(False, verdict['publish_ds'])

    def test_some_served_keys_dont_sign(self):
        # the provider shows no keys, of the two served key signing keys only
        # one signs the DNSKEY records
        k1, k2 = make_key(), make_key()
        zsk = make_key(flags=256)
        kwargs = signed_by((k1, k2, zsk), (k1,), (zsk,))
        checks, _, _ = self.verify(
            observed(server(**kwargs), ns2(**kwargs)), keys=[]
        )
        check = checks['proposed-ds']
        self.assertEqual('info', check['status'])
        self.assertTrue(
            check['summary'].endswith(
                'some of the served key signing keys don\'t'
            ),
            check['summary'],
        )
        self.assertNotIn('more than one signer', check['detail'])

    def test_nothing_to_publish(self):
        # the provider's only key signing key is retired, it reports nothing
        # to publish
        checks, verdict, _ = self.verify(keys=keys(ksk_state='retired'))
        check = checks['proposed-ds']
        self.assertEqual('warning', check['status'])
        self.assertIn('no DS record to publish', check['summary'])
        self.assertIs(False, verdict['publish_ds'])

    def test_not_made(self):
        # a DS at the parent, the chain check covers it
        checks, _, _ = run(parent_ds=[KSK_DS], keys=keys())
        self.assertNotIn('proposed-ds', checks)
        # while the provider is changing things, publishing isn't advised
        checks, _, _ = self.verify(in_progress=True)
        self.assertNotIn('proposed-ds', checks)
        # without cryptography the signature checks are skipped already
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            checks, verdict, _ = self.verify()
        self.assertNotIn('proposed-ds', checks)
        # nothing verified, nothing at the parent
        self.assertEqual([], verdict['publishable_ds'])
        self.assertIs(False, verdict['ds_checked'])

    def test_ds_blocker(self):
        # the provider's state stands in the way, e.g. a DS withdrawal it
        # was asked for, the parent-ds check and the verdict agree
        checks, verdict, _ = self.verify(ds_blocker='DS withdrawal requested')
        self.assertIs(False, verdict['publish_ds'])
        self.assertIn(
            'Don\'t publish a DS record, the provider\'s state says: DS '
            'withdrawal requested.',
            verdict['summary'],
        )
        detail = checks['parent-ds']['detail']
        self.assertIn('DS withdrawal requested', detail)
        self.assertNotIn('Next step: once', detail)


class TestEvaluateChangingDs(TestCase):
    WAIT = (
        'The provider is still applying a DNSSEC change: wait for it to '
        'finish, then run --verify again before changing DS records at the '
        'parent.'
    )

    def changing(self, **kwargs):
        kwargs.setdefault('keys', keys())
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            return run(
                signing=True,
                enabled=True,
                configured=True,
                in_progress=True,
                **kwargs,
            )

    WAY_OUT = (
        ' If the zone has to resolve before then, removing the DS at the '
        'parent is the way out.'
    )

    def assertWaits(self, check):
        detail = check['detail'].replace(self.WAY_OUT, '')
        self.assertTrue(detail.endswith(self.WAIT), check['detail'])
        check = {**check, 'detail': detail}
        for advice in (
            'Publish',
            'publish a',
            'publish the',
            'remove',
            'Remove',
            'replace',
        ):
            self.assertNotIn(
                advice, check['detail'].replace(self.WAIT, ''), check['id']
            )

    def test_old_ds(self):
        # an old DS that matches nothing: still broken, but no instructions
        # to change the DS records while the provider's changing things
        checks, verdict, _ = self.changing(parent_ds=[OTHER_DS])
        self.assertEqual('broken', verdict['status'])
        self.assertEqual('problem', checks['chain']['status'])
        self.assertWaits(checks['chain'])
        self.assertEqual('problem', checks['parent-ds-keys']['status'])
        self.assertWaits(checks['parent-ds-keys'])

    def test_stale_and_unmatched(self):
        checks, _, _ = self.changing(parent_ds=[KSK_DS, OTHER_DS])
        self.assertEqual('warning', checks['chain']['status'])
        self.assertWaits(checks['chain'])
        self.assertEqual('warning', checks['parent-ds-keys']['status'])
        self.assertWaits(checks['parent-ds-keys'])

    def test_digest(self):
        checks, _, _ = self.changing(parent_ds=[KSK_SHA1])
        self.assertEqual('warning', checks['parent-ds-digest']['status'])
        self.assertWaits(checks['parent-ds-digest'])

    def test_key_state(self):
        for ds, state in (([KSK_DS], 'retired'), ([KSK_DS, ZSK_DS], 'retired')):
            checks, _, _ = self.changing(
                parent_ds=ds, keys=keys(ksk_state=state, zsk_state='active')
            )
            self.assertWaits(checks['parent-ds-key-state'])

    @needs_cryptography
    def test_not_changing(self):
        # settled, the advice is there
        checks, _, _ = run(parent_ds=[OTHER_DS], keys=keys())
        self.assertIn(
            f'Publish {KSK_DS.to_rdata_text()}', checks['chain']['detail']
        )


# An instruction to publish, replace or remove a DS record: an imperative
# publish, remove or replace of a record, not "Don't publish a DS",
# "publishing one" or "removing the DS ... is the way out".
_DS_MUTATION = re.compile(
    r"(?<!n't )\b(?:[Pp]ublish|[Rr]emove|[Rr]eplace) "
    r"(?:a|the|it|these|this|them|one|\d+)\b"
)
_DS_REMOVAL = re.compile(r"(?<!n't )\b[Rr]emove (?:it|these|the DS|\d+)\b")


class TestEvaluateDsGuard(TestCase):
    # while the provider's applying a DNSSEC change, or its state holds DS
    # records back, no check or verdict says to publish, replace or remove
    # one. The exception: a removal when the provider's own state says the
    # DS should go, DS withdrawal requested, or that it isn't signing.
    REMOVAL_OK = ('DS withdrawal requested', 'the target isn\'t signing')

    def scenarios(self):
        undelegated = observed()
        undelegated['not_delegated'] = {'parent': 'tests.', 'exists': True}
        mixed = observed(
            server(), ns2(dnskeys=(), dnskey_rrsigs=(), soa_rrsigs=())
        )
        all_unsigned = observed(
            unsigned(), unsigned(name=NS[1], address='10.3.0.2')
        )
        for obs in (observed(), undelegated, mixed, all_unsigned):
            for parent_ds in (
                [],
                [KSK_DS],
                [OTHER_DS],
                [KSK_DS, OTHER_DS],
                [KSK_SHA1],
                [ZSK_DS],
                [KSK_DS, ZSK_DS],
                [
                    KSK_DS,
                    DsValue(DsValue.from_rdata_text(f'12345 13 4 {"ab" * 48}')),
                ],
                [GOST_DS],
            ):
                for ksk_state in ('active', 'retired', 'published'):
                    for enabled in (True, False, None):
                        yield obs, parent_ds, ksk_state, enabled

    def guarded(self, in_progress, ds_blocker):
        found = []
        for obs, parent_ds, ksk_state, enabled in self.scenarios():
            for signing in (True, False):
                with patch(
                    'octodns.dnssec_verify._load_dnssec', return_value=None
                ):
                    _, verdict, checks = run(
                        obs,
                        parent_ds=parent_ds,
                        keys=keys(ksk_state=ksk_state),
                        signing=signing,
                        enabled=enabled,
                        configured=True,
                        in_progress=in_progress,
                        ds_blocker=ds_blocker,
                    )
                texts = [
                    (check['id'], check['detail'] or '') for check in checks
                ]
                texts += [(check['id'], check['summary']) for check in checks]
                texts.append(('verdict', verdict['summary']))
                for id, text in texts:
                    for sentence in re.split(r'(?<=\.) ', text):
                        if not _DS_MUTATION.search(sentence):
                            continue
                        if (
                            not in_progress
                            and ds_blocker in self.REMOVAL_OK
                            and _DS_REMOVAL.search(sentence)
                            and not re.search(
                                r'[Pp]ublish |[Rr]eplace ', sentence
                            )
                        ):
                            continue
                        found.append((ds_blocker, id, sentence))
        return found

    def test_in_progress(self):
        self.assertEqual(
            [], self.guarded(True, 'a DNSSEC operation is in progress')
        )

    def test_blockers(self):
        for blocker in (
            'DS withdrawal requested',
            'the target isn\'t signing',
            'the target\'s signing state is unknown',
        ):
            self.assertEqual([], self.guarded(None, blocker))

    def test_unguarded(self):
        # without either, the advice is there, the sweep sees it
        found = []
        for obs, parent_ds, ksk_state, enabled in self.scenarios():
            with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
                _, verdict, checks = run(
                    obs,
                    parent_ds=parent_ds,
                    keys=keys(ksk_state=ksk_state),
                    signing=True,
                    enabled=enabled,
                    configured=True,
                )
            found += [
                check['id']
                for check in checks
                if _DS_MUTATION.search(check['detail'] or '')
            ]
        # without cryptography no change to specific DS records is proven,
        # the others are there
        for id in ('config', 'delegation', 'nameservers-signed', 'parent-ds'):
            self.assertIn(id, found)

    def test_emergency(self):
        # the zone's bogus and removing the DS is the way out, that's said
        # after the wait
        obs = observed(unsigned(), unsigned(name=NS[1], address='10.3.0.2'))
        checks, _, _ = run(
            obs,
            parent_ds=[KSK_DS],
            signing=True,
            enabled=True,
            configured=True,
            in_progress=True,
        )
        detail = checks['nameservers-signed']['detail']
        self.assertEqual('problem', checks['nameservers-signed']['status'])
        self.assertIn(TestEvaluateChangingDs.WAIT, detail)
        self.assertTrue(
            detail.endswith(
                'If the zone has to resolve before then, removing the DS at '
                'the parent is the way out.'
            ),
            detail,
        )
        # a withdrawal requested: removing it is what the provider wants
        checks, _, _ = run(
            obs,
            parent_ds=[KSK_DS],
            signing=True,
            enabled=False,
            configured=True,
            ds_blocker='DS withdrawal requested',
        )
        self.assertIn(
            'remove the DS at the parent',
            checks['nameservers-signed']['detail'],
        )
        self.assertIn('Remove the DS at the parent', checks['config']['detail'])


class TestEvaluateUnusableKeys(TestCase):
    def test_empty_public_key(self):
        # a served DNSKEY with an empty public key field, wire 01 01 03 0d,
        # dnspython accepts it but it isn't a usable key
        empty = dns.rdtypes.ANY.DNSKEY.DNSKEY(
            dns.rdataclass.IN, dns.rdatatype.DNSKEY, 257, 3, 13, b''
        )
        self.assertEqual(b'\x01\x01\x03\x0d', empty.to_wire())
        bad = server()
        bad['dnskey'].add(empty)
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            checks, verdict, _ = run(
                observed(bad, ns2()), parent_ds=[KSK_DS], keys=keys()
            )
        check = checks['dnskey-unusable']
        self.assertEqual('warning', check['status'])
        self.assertIn(
            'ns1.signed.tests. (10.3.0.1): 257 3 13 (an empty public key)',
            check['detail'],
        )
        # the usable keys still count
        self.assertEqual('ok', checks['chain']['status'])
        self.assertEqual('ok', checks['dnskey-provider']['status'])
        self.assertEqual('ok', checks['dnskey-consistent']['status'])

    @needs_cryptography
    def test_empty_public_key_validated(self):
        # the RRset with it is still what's validated, the signatures don't
        # cover the added key, so they fail on that server, without a crash
        empty = dns.rdtypes.ANY.DNSKEY.DNSKEY(
            dns.rdataclass.IN, dns.rdatatype.DNSKEY, 257, 3, 13, b''
        )
        bad = server()
        bad['dnskey'].add(empty)
        checks, verdict, _ = run(observed(bad, ns2()), parent_ds=[KSK_DS])
        self.assertEqual('problem', checks['dnskey-signature']['status'])
        self.assertIn('ns1.signed.tests.', checks['dnskey-signature']['detail'])
        self.assertEqual('warning', checks['dnskey-unusable']['status'])

    def test_other_protocol(self):
        # a key with a protocol other than 3, resolvers ignore it
        other = KSK_TEXT.replace('257 3 13', '257 2 13')
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            checks, _, _ = run(
                observed(server(dnskeys=(KSK_TEXT, ZSK_TEXT, other)), ns2()),
                parent_ds=[KSK_DS],
            )
        check = checks['dnskey-unusable']
        self.assertEqual('warning', check['status'])
        self.assertIn('(protocol 2, not 3)', check['detail'])


class TestEvaluateSignatures(TestCase):
    @needs_cryptography
    def test_dnskey_signature(self):
        # the DNSKEY set is only signed by the ZSK, the DS is for the KSK
        obs = observed(server(dnskey_rrsigs=(DNSKEY_RRSIG_ZSK,)))
        checks, verdict, _ = run(obs, parent_ds=[KSK_DS])
        check = checks['dnskey-signature']
        self.assertEqual('problem', check['status'])
        self.assertIn(
            'aren\'t validly signed by the key the parent\'s', check['summary']
        )
        self.assertTrue(
            check['detail'].startswith('On ns1.signed.tests. (10.3.0.1). ')
        )
        self.assertEqual('broken', verdict['status'])
        # without a DS any of the zone's keys will do
        checks, _, _ = run(obs, parent_ds=[])
        self.assertEqual('ok', checks['dnskey-signature']['status'])

        # a signature that doesn't verify, without a DS it's a warning
        obs = observed(server(soa_rrsigs=(SOA_RRSIG_BAD,)))
        checks, _, _ = run(obs, parent_ds=[])
        check = checks['soa-signature']
        self.assertEqual('warning', check['status'])
        self.assertIn('once a DS record is published', check['detail'])
        checks, _, _ = run(obs, parent_ds=[KSK_DS])
        self.assertEqual('problem', checks['soa-signature']['status'])

        # signed by a key that isn't served
        obs = observed(server(dnskeys=(KSK_TEXT,), soa_rrsigs=(SOA_RRSIG_ZSK,)))
        checks, _, _ = run(obs, parent_ds=[KSK_DS])
        self.assertEqual('problem', checks['soa-signature']['status'])
        # the DNSKEY set it signed had the ZSK in it
        self.assertEqual('problem', checks['dnskey-signature']['status'])

    def test_no_cryptography(self):
        # dns.dnssec can't be imported
        with patch.dict('sys.modules', {'dns.dnssec': None}):
            self.assertIsNone(_load_dnssec())
            checks, verdict, _ = run(parent_ds=[KSK_DS])
        for id in ('dnskey-signature', 'soa-signature'):
            check = checks[id]
            self.assertEqual('skipped', check['status'])
            self.assertIn(
                'the optional cryptography package isn\'t installed',
                check['summary'],
            )
            self.assertIn('pip install \'dnspython[dnssec]\'', check['detail'])
        # everything else is still checked
        self.assertEqual('ok', checks['chain']['status'])
        self.assertEqual('ok', checks['signature-validity']['status'])
        self.assertEqual('unverified', verdict['status'])
        self.assertTrue(
            verdict['summary'].startswith(
                'Not fully verified: the parent\'s DS records (the record'
            )
        )
        self.assertIn(
            'match the served keys, but the signatures (RRSIG records',
            verdict['summary'],
        )

        # dns.dnssec imports but can't validate without cryptography
        def need_cryptography(*args, **kwargs):
            raise ImportError('DNSSEC validation requires python cryptography')

        fake = SimpleNamespace(
            validate_rrsig=need_cryptography,
            UnsupportedAlgorithm=LookupError,
            ValidationFailure=LookupError,
        )
        with patch('octodns.dnssec_verify._load_dnssec', return_value=fake):
            checks, verdict, _ = run(parent_ds=[])
        self.assertEqual('skipped', checks['dnskey-signature']['status'])
        self.assertEqual('skipped', checks['soa-signature']['status'])
        # without a DS that doesn't stand in the way of the verdict
        self.assertEqual('pending', verdict['status'])

    def test_unsupported_algorithm(self):
        dnssec = _load_dnssec()

        class Unsupported(Exception):
            pass

        def unsupported(*args, **kwargs):
            raise Unsupported()

        fake = SimpleNamespace(
            validate_rrsig=unsupported,
            UnsupportedAlgorithm=Unsupported,
            ValidationFailure=dnssec.ValidationFailure,
        )
        with patch('octodns.dnssec_verify._load_dnssec', return_value=fake):
            checks, verdict, _ = run(parent_ds=[KSK_DS])
        for id, summary in (
            ('dnskey-signature', 'signatures use an algorithm'),
            ('soa-signature', 'signature uses an algorithm'),
        ):
            self.assertEqual('skipped', checks[id]['status'])
            self.assertIn(summary, checks[id]['summary'])
            self.assertTrue(
                checks[id]['detail'].startswith(
                    'On ns1.signed.tests. (10.3.0.1), ns2.signed.tests. '
                    '(10.3.0.2).'
                )
            )
        self.assertEqual('unverified', verdict['status'])

        # a policy that won't validate with the keys' algorithm
        policy = SimpleNamespace(ok_to_validate=lambda key: False)
        fake = SimpleNamespace(
            validate_rrsig=dnssec.validate_rrsig,
            UnsupportedAlgorithm=dnssec.UnsupportedAlgorithm,
            ValidationFailure=dnssec.ValidationFailure,
            default_policy=policy,
        )
        with patch('octodns.dnssec_verify._load_dnssec', return_value=fake):
            checks, _, _ = run(parent_ds=[KSK_DS])
        self.assertEqual('skipped', checks['dnskey-signature']['status'])
        self.assertEqual('skipped', checks['soa-signature']['status'])

    @needs_cryptography
    def test_validity(self):
        # expired, with and without a DS
        for parent_ds, status, consequence in (
            ([KSK_DS], 'problem', 'so the zone is bogus for them'),
            ([], 'warning', 'so the zone would be bogus once a DS'),
        ):
            checks, _, _ = run(parent_ds=parent_ds, now=EXPIRATION + 1)
            check = checks['signature-validity']
            self.assertEqual(status, check['status'])
            self.assertIn('are expired or not valid yet', check['summary'])
            # with a DS only the signatures by the key it anchors count
            # for the DNSKEY set
            self.assertTrue(
                check['detail'].startswith(
                    (
                        ''
                        if parent_ds
                        else 'DNSKEY signature by key tag 56390 expired '
                        '2026-01-31 00:00 UTC; '
                    )
                    + 'DNSKEY signature by key tag 64661 expired 2026-01-31 '
                    '00:00 UTC; SOA signature by key tag 56390 expired '
                    '2026-01-31 00:00 UTC, with no other signature in its '
                    'validity period for the same records. '
                ),
                check['detail'],
            )
            self.assertIn(consequence, check['detail'])
            # the signatures themselves are fine
            self.assertEqual('ok', checks['dnskey-signature']['status'])

        # not valid yet
        checks, verdict, _ = run(parent_ds=[KSK_DS], now=INCEPTION - 1)
        check = checks['signature-validity']
        self.assertEqual('problem', check['status'])
        self.assertIn(
            'SOA signature by key tag 56390 only valid from 2026-01-01 00:00 '
            'UTC',
            check['detail'],
        )
        self.assertEqual('broken', verdict['status'])

        # expiring soon
        checks, verdict, _ = run(parent_ds=[KSK_DS], now=EXPIRATION - DAY)
        check = checks['signature-validity']
        self.assertEqual('warning', check['status'])
        self.assertIn('expire within 3 days', check['summary'])
        self.assertIn(
            'SOA signature by key tag 56390 expires 2026-01-31 00:00 UTC',
            check['detail'],
        )
        self.assertEqual('secure', verdict['status'])

    def fake_dnssec(self, results):
        # validates by key tag, a missing one is valid
        dnssec = _load_dnssec()

        def validate_rrsig(rrset, rrsig, keys, now=None, **kwargs):
            result = results.get(rrsig.key_tag)
            if result == 'invalid':
                raise dnssec.ValidationFailure('bad')
            if result == 'unsupported':
                raise dnssec.UnsupportedAlgorithm('nope')

        return SimpleNamespace(
            validate_rrsig=validate_rrsig,
            UnsupportedAlgorithm=dnssec.UnsupportedAlgorithm,
            ValidationFailure=dnssec.ValidationFailure,
        )

    def test_unsupported_masks_nothing(self):
        # the key the DS anchors signs invalidly, another's signature uses an
        # algorithm that can't be checked, that doesn't hide the bad one
        fake = self.fake_dnssec({64661: 'invalid', 56390: 'unsupported'})
        with patch('octodns.dnssec_verify._load_dnssec', return_value=fake):
            checks, verdict, _ = run(parent_ds=[KSK_DS])
            self.assertEqual('problem', checks['dnskey-signature']['status'])
            self.assertEqual('broken', verdict['status'])
            # the SOA's only signature can't be checked, that's skipped
            self.assertEqual('skipped', checks['soa-signature']['status'])
            # without a DS any key will do, only all of them unsupported
            # counts as unsupported
            checks, _, _ = run(parent_ds=[])
            self.assertEqual('warning', checks['dnskey-signature']['status'])

        # the anchored key's signature can't be checked, that's skipped
        fake = self.fake_dnssec({64661: 'unsupported', 56390: 'invalid'})
        with patch('octodns.dnssec_verify._load_dnssec', return_value=fake):
            checks, verdict, _ = run(parent_ds=[KSK_DS])
        self.assertEqual('skipped', checks['dnskey-signature']['status'])
        self.assertEqual('problem', checks['soa-signature']['status'])

    def test_leftover_signature(self):
        # an expired signature alongside a valid one in its validity period,
        # resolvers only need one
        expired = DNSKEY_RRSIG_KSK.replace('20260131000000', '20260110000000')
        obs = observed(
            server(dnskey_rrsigs=(DNSKEY_RRSIG_KSK, expired, DNSKEY_RRSIG_ZSK))
        )
        with patch(
            'octodns.dnssec_verify._load_dnssec',
            return_value=self.fake_dnssec({}),
        ):
            checks, verdict, _ = run(obs, parent_ds=[KSK_DS])
        check = checks['signature-validity']
        self.assertEqual('warning', check['status'])
        self.assertTrue(
            check['summary'].endswith(
                'are expired or not valid yet, alongside valid ones'
            )
        )
        self.assertTrue(
            check['detail'].startswith(
                'DNSKEY signature by key tag 64661 expired 2026-01-10 00:00 '
                'UTC. Every signed record set also has a signature in its '
                'validity period'
            )
        )
        self.assertEqual('secure', verdict['status'])

        # a valid one by a key the DS doesn't anchor doesn't count for the
        # DNSKEY set
        with patch(
            'octodns.dnssec_verify._load_dnssec',
            return_value=self.fake_dnssec({}),
        ):
            checks, _, _ = run(
                observed(server(dnskey_rrsigs=(expired, DNSKEY_RRSIG_ZSK))),
                parent_ds=[KSK_DS],
            )
        self.assertEqual('problem', checks['signature-validity']['status'])

    def test_short_validity(self):
        # an online signer's signatures, valid for 2 days, halfway through
        # them isn't expiring soon
        dnssec = _load_dnssec()
        fake = SimpleNamespace(
            validate_rrsig=lambda *args, **kwargs: None,
            UnsupportedAlgorithm=dnssec.UnsupportedAlgorithm,
            ValidationFailure=dnssec.ValidationFailure,
        )

        def rrsig(text):
            return text.replace('20260131000000', '20260116000000').replace(
                '20260101000000', '20260114000000'
            )

        obs = observed(
            server(
                soa_rrsigs=(rrsig(SOA_RRSIG_ZSK),),
                dnskey_rrsigs=(rrsig(DNSKEY_RRSIG_KSK),),
            )
        )
        with patch('octodns.dnssec_verify._load_dnssec', return_value=fake):
            checks, _, _ = run(obs, parent_ds=[KSK_DS])
            self.assertEqual('ok', checks['signature-validity']['status'])
            # in its last quarter it is
            checks, _, _ = run(obs, parent_ds=[KSK_DS], now=NOW + DAY - 3600)
            self.assertEqual('warning', checks['signature-validity']['status'])


class TestEvaluateConfig(TestCase):
    def test_config(self):
        unsigned_zone = observed(
            unsigned(), unsigned(name=NS[1], address='10.3.0.2')
        )
        # not configured, no config check
        checks, _, _ = run(parent_ds=[KSK_DS])
        self.assertNotIn('config', checks)

        # disabled or unset, a DS and unsigned
        for enabled, value in ((False, 'false'), (None, 'not set')):
            checks, _, _ = run(
                unsigned_zone,
                parent_ds=[KSK_DS],
                configured=True,
                enabled=enabled,
            )
            check = checks['config']
            self.assertEqual('problem', check['status'])
            self.assertTrue(
                check['summary'].startswith(
                    f'dnssec.enabled is {value} and the zone isn\'t signed'
                )
            )
            self.assertIn('set dnssec.enabled: true', check['detail'])

        # disabled, still signed and the DS still there
        checks, _, _ = run(parent_ds=[KSK_DS], configured=True, enabled=False)
        check = checks['config']
        self.assertEqual('warning', check['status'])
        self.assertIn('octodns-sync refuses', check['detail'])
        # unset, signed and a DS, octoDNS leaves it alone
        checks, _, _ = run(parent_ds=[KSK_DS], configured=True, enabled=None)
        self.assertEqual('ok', checks['config']['status'])
        self.assertIn('(not set)', checks['config']['summary'])

        # enabled but not signed yet
        for signing in (False, None):
            checks, _, _ = run(
                unsigned_zone,
                parent_ds=[],
                configured=True,
                enabled=True,
                signing=signing,
            )
            check = checks['config']
            self.assertEqual('info', check['status'])
            self.assertIn('run octodns-sync', check['detail'])
        # the provider says it is but nothing's served signed, the config,
        # parent-ds and the verdict agree with the nameservers-signed warning
        checks, verdict, _ = run(
            unsigned_zone,
            parent_ds=[],
            configured=True,
            enabled=True,
            signing=True,
        )
        check = checks['config']
        self.assertEqual('info', check['status'])
        self.assertEqual(
            'dnssec.enabled is true and the provider reports it\'s signing the '
            'zone, but no nameserver serves it signed yet',
            check['summary'],
        )
        self.assertIn('nameservers-signed', check['detail'])
        self.assertEqual('warning', checks['nameservers-signed']['status'])
        self.assertTrue(
            checks['parent-ds']['summary'].startswith(
                'The provider reports it\'s signing the zone, but there\'s no '
                'DS record'
            )
        )
        self.assertEqual('insecure', verdict['status'])
        self.assertTrue(
            verdict['summary'].endswith(
                'The provider reports it\'s signing the zone, but no '
                'nameserver serves signatures yet, see the nameservers-signed '
                'check.'
            )
        )
        self.assertFalse(verdict['publish_ds'])

        # nothing answered, nothing to compare with
        checks, _, _ = run(
            observed(error='nope'), parent_ds=[], configured=True
        )
        self.assertNotIn('config', checks)


# two root servers, the tests. TLD's and a server for example.
ROOTS = (('a.root.', '10.0.0.1', 'fd00::1'), ('b.root.', '10.0.0.2', 'fd00::2'))
TLD = '10.1.0.1'
EXAMPLE = '10.4.0.1'
NS1 = '10.3.0.1'
NS2 = '10.3.0.2'
DNSKEYS = (KSK_TEXT, ZSK_TEXT)
DNSKEY_RRSIGS = (DNSKEY_RRSIG_KSK, DNSKEY_RRSIG_ZSK)


def signed_server(address, ns=(NS[0], 'ns2.elsewhere.example.'), **kwargs):
    return zone_server_replies(
        address,
        ZONE,
        ns=ns,
        soa=SIGNED_SOA,
        soa_rrsigs=(SOA_RRSIG_ZSK,),
        dnskeys=DNSKEYS,
        dnskey_rrsigs=DNSKEY_RRSIGS,
        **kwargs,
    )


def delegation_replies(start=('10.0.0.1',)):
    # the root refers signed.tests. to the tests. TLD, which delegates it to
    # ns1.signed.tests., with glue, and ns2.elsewhere.example., without
    replies = {}
    for address in start:
        replies[(address, ZONE, 'NS')] = dns_referral(
            'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
        )
    replies[(TLD, ZONE, 'NS')] = dns_referral(
        ZONE, [NS[0], 'ns2.elsewhere.example.'], {NS[0]: [NS1, 'fd00::3:1']}
    )
    return replies


def elsewhere_replies():
    # ns2.elsewhere.example.'s address, from the root
    replies = {}
    for rdtype in ('A', 'AAAA'):
        replies[('10.0.0.1', 'ns2.elsewhere.example.', rdtype)] = dns_referral(
            'example.', ['ns.example.'], {'ns.example.': [EXAMPLE]}
        )
    replies[(EXAMPLE, 'ns2.elsewhere.example.', 'A')] = {
        'aa': True,
        'answer': [rrset('ns2.elsewhere.example.', 'A', NS2)],
    }
    replies[(EXAMPLE, 'ns2.elsewhere.example.', 'AAAA')] = {'aa': True}
    return replies


@patch('octodns.dnssec.ROOT_SERVERS', ROOTS)
class TestObserve(TestCase):
    def observe(self, replies, method='authoritative', resolve=None):
        servers = FakeAuthoritativeServers(replies)
        with (
            servers.patch(),
            patch(
                'dns.resolver.resolve', side_effect=resolve or fake_resolve({})
            ) as resolve_mock,
        ):
            with self.assertLogs('DnssecVerify', level='INFO') as logs:
                obs = observe(ZONE, method)
        return obs, servers, resolve_mock, logs.output

    def test_truncated_then_tcp_fails(self):
        # it answered over UDP, so it's reachable, a failing TCP retry makes
        # it a failing server, not one that can't be reached from here
        servers = FakeAuthoritativeServers(
            signed_server(
                NS1,
                tc=True,
                tcp_error=ConnectionRefusedError(111, 'Connection refused'),
            )
        )
        with servers.patch():
            with self.assertLogs('DnssecVerify', level='INFO'):
                server = _probe(
                    ZONE,
                    dns.name.from_text(ZONE),
                    dns.name.from_text(NS[0]),
                    NS1,
                    True,
                )
        self.assertEqual('no-answer', server['status'])
        self.assertEqual(
            'SOA query: its UDP answer was truncated and retrying over TCP '
            'failed: [Errno 111] Connection refused',
            server['error'],
        )

    def two_glued(self):
        # the TLD delegates to ns1 and ns2.signed.tests., with glue
        return {
            ('10.0.0.1', ZONE, 'NS'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
            ),
            (TLD, ZONE, 'NS'): dns_referral(
                ZONE, NS, {NS[0]: [NS1], NS[1]: [NS2]}
            ),
        }

    def test_names_case_insensitive(self):
        # the zone's NS records spell its nameservers differently from the
        # parent's delegation, they're the same nameservers, each address is
        # asked once and they're all in the delegation
        replies = {
            **self.two_glued(),
            **signed_server(NS1, ns=('NS1.SIGNED.TESTS.', 'Ns2.Signed.Tests.')),
            **signed_server(NS2, ns=('NS1.SIGNED.TESTS.', 'Ns2.Signed.Tests.')),
        }
        obs, _, _, _ = self.observe(replies)
        self.assertEqual(
            [(NS1, True), (NS2, True)],
            [(s['address'], s['in_parent']) for s in obs['servers']],
        )
        checks, _ = evaluate(ZONE, obs, parent_ds=[], now=NOW)
        delegation = next(c for c in checks if c['id'] == 'delegation')
        self.assertEqual('ok', delegation['status'])

    def test_later_query_fails(self):
        # ns2 answers its SOA unsigned and has no DNSKEY records, then its NS
        # query times out: what it answered still shows it serves the zone
        # unsigned
        unsigned_ns2 = zone_server_replies(NS2, ZONE, ns=NS, soa=SIGNED_SOA)
        del unsigned_ns2[(NS2, ZONE, 'NS')]
        replies = {
            **self.two_glued(),
            **signed_server(NS1, ns=NS),
            **unsigned_ns2,
        }
        obs, _, _, _ = self.observe(replies)
        ns2 = next(s for s in obs['servers'] if s['address'] == NS2)
        self.assertEqual('no-answer', ns2['status'])
        self.assertEqual('NS query: no answer, timed out', ns2['error'])
        self.assertEqual(['soa', 'dnskey'], ns2['answered'])
        self.assertIsNotNone(ns2['soa'])
        checks, verdict = evaluate(ZONE, obs, parent_ds=[KSK_DS], now=NOW)
        by_id = {c['id']: c for c in checks}
        self.assertEqual('problem', by_id['nameservers-signed']['status'])
        self.assertIn(
            'ns2.signed.tests. (10.3.0.2) serves no DNSKEY records',
            by_id['nameservers-signed']['detail'],
        )
        self.assertEqual('warning', by_id['nameservers-answer']['status'])
        self.assertEqual('broken', verdict['status'])

        # its SOA answered unsigned, then its DNSKEY query timed out, the
        # unsigned SOA is enough
        unsigned_ns2 = zone_server_replies(NS2, ZONE, ns=NS, soa=SIGNED_SOA)
        del unsigned_ns2[(NS2, ZONE, 'DNSKEY')]
        obs, _, _, _ = self.observe(
            {**self.two_glued(), **signed_server(NS1, ns=NS), **unsigned_ns2}
        )
        checks, verdict = evaluate(ZONE, obs, parent_ds=[KSK_DS], now=NOW)
        self.assertEqual('broken', verdict['status'])
        self.assertIn(
            'an SOA record without a signature',
            verdict['summary'] + ' '.join(c['detail'] or '' for c in checks),
        )

        # a signed SOA, then the DNSKEY query timed out, there's nothing to
        # go on, it's only a nameserver that didn't answer
        partial = signed_server(NS2, ns=NS)
        del partial[(NS2, ZONE, 'DNSKEY')]
        obs, _, _, _ = self.observe(
            {**self.two_glued(), **signed_server(NS1, ns=NS), **partial}
        )
        checks, _ = evaluate(ZONE, obs, parent_ds=[KSK_DS], now=NOW)
        by_id = {c['id']: c for c in checks}
        self.assertEqual('ok', by_id['nameservers-signed']['status'])
        self.assertIn('1 in all', by_id['nameservers-signed']['summary'])

    def test_addresses_beyond_glue(self):
        # the parent's glue only has ns1's IPv4 address, its own AAAA records
        # have an IPv6 one that serves the zone unsigned, it's asked too
        replies = {
            ('10.0.0.1', ZONE, 'NS'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
            ),
            (TLD, ZONE, 'NS'): dns_referral(ZONE, [NS[0]], {NS[0]: [NS1]}),
            **signed_server(NS1, ns=(NS[0],)),
            **zone_server_replies(
                'fd00::3:9', ZONE, ns=(NS[0],), soa=SIGNED_SOA
            ),
        }
        for rdtype in ('A', 'AAAA'):
            replies[('10.0.0.1', NS[0], rdtype)] = dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
            )
            replies[(TLD, NS[0], rdtype)] = dns_referral(
                ZONE, [NS[0]], {NS[0]: [NS1]}
            )
        replies[(NS1, NS[0], 'A')] = {
            'aa': True,
            'answer': [rrset(NS[0], 'A', NS1)],
        }
        replies[(NS1, NS[0], 'AAAA')] = {
            'aa': True,
            'answer': [rrset(NS[0], 'AAAA', 'fd00::3:9')],
        }
        obs, _, _, _ = self.observe(replies)
        self.assertEqual(
            [NS1, 'fd00::3:9'], [s['address'] for s in obs['servers']]
        )
        checks, verdict = evaluate(ZONE, obs, parent_ds=[KSK_DS], now=NOW)
        self.assertEqual('broken', verdict['status'])
        self.assertIn(
            'fd00::3:9',
            verdict['summary'] + ' '.join(c['detail'] or '' for c in checks),
        )

        # the lookup fails, the glue is still used, without an error
        for rdtype in ('A', 'AAAA'):
            del replies[(NS1, NS[0], rdtype)]
        obs, _, _, _ = self.observe(replies)
        self.assertEqual([NS1], [s['address'] for s in obs['servers']])
        self.assertEqual({}, obs['nameserver_errors'])

    def test_hostile_names(self):
        # names in DNS answers can hold any byte, a [[term]] marker or a
        # newline in one is shown escaped and doesn't crash or rewrite the
        # report
        hostile = '\\091\\091foo\\093\\093.elsewhere.example.'
        newline = 'a\\010\\091\\091rrsig\\093\\093.elsewhere.example.'
        replies = {
            ('10.0.0.1', ZONE, 'NS'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
            ),
            (TLD, ZONE, 'NS'): dns_referral(
                ZONE, [NS[0], hostile], {NS[0]: [NS1]}
            ),
            **signed_server(NS1, ns=(NS[0], newline)),
        }
        obs, _, _, _ = self.observe(replies)
        checks, verdict = evaluate(ZONE, obs, parent_ds=[], now=NOW)
        text = ' '.join(f'{c["summary"]} {c["detail"] or ""}' for c in checks)
        self.assertIn('\\091[foo]].elsewhere.example.', text)
        self.assertIn('a\\010\\091[rrsig]].elsewhere.example.', text)
        self.assertNotIn('\n', text)
        self.assertNotIn('[[', text + verdict['summary'])
        # the escaped name is still the name, the delegation's and the
        # zone's NS records compare
        delegation = next(c for c in checks if c['id'] == 'delegation')
        self.assertIn(
            'Only at the parent: \\091[foo]].elsewhere.example.',
            delegation['detail'],
        )

    def test_untrusted(self):
        # error messages aren't escaped by dnspython, anything unprintable is
        # escaped here, single brackets are left alone
        self.assertEqual(
            '[Errno 1] a\\010b \\u2028 \\091\\091[x',
            _untrusted('[Errno 1] a\nb \u2028 [[[x'),
        )

    def test_evaluate_escapes(self):
        # observed that didn't come from observe, its text is escaped too,
        # escaping twice changes nothing
        hostile = 'a[[rrsig]]\n.tests.'
        self.assertEqual(_untrusted(hostile), _untrusted(_untrusted(hostile)))
        obs = observed(
            server(),
            unsigned(name=hostile, address='10.3.0.9', error=None),
            nameservers=(NS[0], hostile),
            nameserver_errors={hostile: 'x[[ds]]'},
        )
        obs['delegation']['parent'] = 'te[[sts.'
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            checks, _ = evaluate(ZONE, obs, parent_ds=[], now=NOW)
        text = ' '.join(f'{c["summary"]} {c["detail"] or ""}' for c in checks)
        self.assertIn('a\\091[rrsig]]\\010.tests. (10.3.0.9)', text)
        self.assertNotIn('a[[', text)
        self.assertNotIn('signatures (RRSIG', text.split('a\\091')[0][-5:])

    def test_documented_defaults(self):
        # evaluate with only the zone and what was seen, every other argument
        # at its default: no parent DS given, the parent check is skipped
        for obs in (
            observed(),
            observed(error='nope'),
            {
                **observed(error='nd'),
                'not_delegated': {'parent': 'tests.', 'exists': True},
            },
            observed(unsigned(), ns2(status='lame', error='x')),
        ):
            checks, verdict = evaluate(ZONE, obs)
            by_id = {c['id']: c for c in checks}
            self.assertEqual('skipped', by_id['parent-ds']['status'])
            self.assertIn(
                'no parent DS records or lookup result were given',
                by_id['parent-ds']['detail'],
            )
            self.assertIn(verdict['status'], ('unverified', 'undelegated'))
        self.assertIsNone(_untrusted(None))

    def test_gloss_unknown_term(self):
        # a marker that isn't a term is left alone
        self.assertEqual('[[foo]] DS record', _gloss('[[foo]] [[ds]]', {'ds'}))

    @needs_cryptography
    def test_authoritative(self):
        replies = {
            **delegation_replies(),
            **elsewhere_replies(),
            **signed_server(NS1),
            # its UDP response is truncated, it answers over TCP
            **signed_server(NS2, tc=True),
            # the IPv6 address can't be reached from here
            ('fd00::3:1', ZONE, 'SOA'): OSError(101, 'Network is unreachable'),
        }
        obs, servers, resolve_mock, logs = self.observe(replies)
        # the system's resolver isn't used at all
        resolve_mock.assert_not_called()
        self.assertEqual(
            {
                'parent': 'tests.',
                # in DNSSEC's name order, by the labels from the right
                'nameservers': ['ns2.elsewhere.example.', NS[0]],
                'shared': False,
            },
            obs['delegation'],
        )
        self.assertIsNone(obs['delegation_error'])
        self.assertEqual({}, obs['nameserver_errors'])
        self.assertEqual(
            [
                ('ns2.elsewhere.example.', NS2, 'ok', True),
                (NS[0], NS1, 'ok', True),
                (NS[0], 'fd00::3:1', 'unreachable', True),
            ],
            [
                (s['name'], s['address'], s['status'], s['in_parent'])
                for s in obs['servers']
            ],
        )
        self.assertEqual(
            'can\'t be reached from here: [Errno 101] Network is unreachable',
            obs['servers'][2]['error'],
        )
        ns1 = obs['servers'][1]
        self.assertEqual(SIGNED_SOA, ns1['soa'][0].to_text())
        self.assertEqual(2, len(ns1['dnskey']))
        self.assertEqual(2, len(ns1['dnskey_rrsig']))
        self.assertEqual(1, len(ns1['soa_rrsig']))
        self.assertEqual(
            sorted([NS[0], 'ns2.elsewhere.example.']),
            sorted(r.target.to_text() for r in ns1['ns']),
        )
        # the zone's nameservers are asked directly, with the DO bit and
        # without recursion
        query = next(
            q
            for (_, address, qname, _), q in zip(servers.asked, servers.queries)
            if address == NS1 and qname == ZONE
        )
        self.assertFalse(query.flags & dns.flags.RD)
        self.assertTrue(query.ednsflags & dns.flags.DO)
        self.assertIn(('tcp', NS2, ZONE, 'DNSKEY'), servers.asked)
        self.assertIn(
            'INFO:DnssecVerify:verify: zone=signed.tests., ns1.signed.tests. '
            '(10.3.0.1): ok',
            logs,
        )
        self.assertIn(
            'INFO:DnssecVerify:verify: zone=signed.tests., ns1.signed.tests. '
            '(fd00::3:1): unreachable, can\'t be reached from here: [Errno '
            '101] Network is unreachable',
            logs,
        )

        # and the result checks out
        checks, verdict = evaluate(
            ZONE, obs, parent_ds=[KSK_DS], method='authoritative', now=NOW
        )
        self.assertEqual('secure', verdict['status'])

    def test_problems(self):
        replies = {
            **delegation_replies(),
            **elsewhere_replies(),
            # lame
            **signed_server(NS1, aa=False, rcode=dns.rcode.REFUSED),
            # answers SOA, then times out
            **{k: v for k, v in signed_server(NS2).items() if k[2] == 'SOA'},
            # authoritative but SERVFAIL
            ('fd00::3:1', ZONE, 'SOA'): {
                'aa': True,
                'rcode': dns.rcode.SERVFAIL,
            },
        }
        obs, _, _, _ = self.observe(replies)
        self.assertEqual(
            [
                ('no-answer', 'DNSKEY query: no answer, timed out'),
                (
                    'lame',
                    'answered the SOA query with REFUSED without authority, '
                    'it doesn\'t serve the zone',
                ),
                (
                    'lame',
                    'answered the SOA query with SERVFAIL, it doesn\'t serve '
                    'the zone',
                ),
            ],
            [(s['status'], s['error']) for s in obs['servers']],
        )
        # the one that answered SOA keeps what it answered
        self.assertIsNotNone(obs['servers'][0]['soa'])

    def test_apex_only_nameserver(self):
        # the zone's own NS records name ns3.signed.tests. too, which the
        # parent doesn't delegate to, its address lookup fails
        ns = (NS[0], 'ns2.elsewhere.example.', 'ns3.signed.tests.')
        replies = {
            **delegation_replies(),
            **elsewhere_replies(),
            **signed_server(NS1, ns=ns),
            **signed_server(NS2, ns=ns),
        }
        obs, _, _, _ = self.observe(replies)
        self.assertEqual(
            {
                'ns3.signed.tests.': 'couldn\'t look up its addresses: no '
                'usable response from the servers for . to ns3.signed.tests. '
                'AAAA'
            },
            obs['nameserver_errors'],
        )

        # it has no addresses, its lookups say so
        replies[(TLD, 'ns3.signed.tests.', 'A')] = {
            'aa': True,
            'authority': [rrset('tests.', 'SOA', SIGNED_SOA)],
        }
        for rdtype in ('A', 'AAAA'):
            replies[('10.0.0.1', 'ns3.signed.tests.', rdtype)] = dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
            )
            replies[(TLD, 'ns3.signed.tests.', rdtype)] = {'aa': True}
        obs, _, _, _ = self.observe(replies)
        self.assertEqual(
            {'ns3.signed.tests.': 'it has no addresses'},
            obs['nameserver_errors'],
        )

        # it has one, it's asked too
        replies[(TLD, 'ns3.signed.tests.', 'A')] = {
            'aa': True,
            'answer': [rrset('ns3.signed.tests.', 'A', '10.3.0.3')],
        }
        replies.update(signed_server('10.3.0.3', ns=ns))
        obs, _, _, _ = self.observe(replies)
        self.assertEqual({}, obs['nameserver_errors'])
        self.assertEqual(
            ('ns3.signed.tests.', '10.3.0.3', 'ok', False),
            tuple(
                obs['servers'][-1][k]
                for k in ('name', 'address', 'status', 'in_parent')
            ),
        )

    def test_delegation_failures(self):
        # nothing answers
        obs, _, _, logs = self.observe({})
        self.assertIsNone(obs['delegation'])
        self.assertEqual(
            'no usable response from the servers for . to signed.tests. NS',
            obs['delegation_error'],
        )
        self.assertEqual([], obs['servers'])
        self.assertEqual(
            'INFO:DnssecVerify:verify: zone=signed.tests., couldn\'t find the '
            'delegation: no usable response from the servers for . to '
            'signed.tests. NS',
            logs[-1],
        )

        root = {
            ('10.0.0.1', ZONE, 'NS'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
            )
        }
        self.assertIsNone(obs['not_delegated'])

        resolve = fake_resolve(
            {('tests.', 'NS'): ['ns.tests.'], ('ns.tests.', 'A'): [TLD]}
        )
        for method in ('authoritative', 'resolver'):
            # the parent says it doesn't exist
            obs, _, _, logs = self.observe(
                {
                    **root,
                    (TLD, ZONE, 'NS'): {
                        'aa': True,
                        'rcode': dns.rcode.NXDOMAIN,
                    },
                },
                method=method,
                resolve=resolve,
            )
            self.assertEqual(
                'the authoritative servers for tests. say signed.tests. '
                'doesn\'t exist, it isn\'t delegated in public DNS',
                obs['delegation_error'],
            )
            self.assertEqual(
                {'parent': 'tests.', 'exists': False}, obs['not_delegated']
            )
            self.assertIsNone(obs['delegation'])
            self.assertEqual([], obs['servers'])
            self.assertEqual(
                'INFO:DnssecVerify:verify: zone=signed.tests., not delegated: '
                'the authoritative servers for tests. say signed.tests. '
                'doesn\'t exist, it isn\'t delegated in public DNS',
                logs[-1],
            )

            # it's a name in the parent zone
            obs, _, _, _ = self.observe(
                {**root, (TLD, ZONE, 'NS'): {'aa': True}},
                method=method,
                resolve=resolve,
            )
            self.assertEqual(
                'the authoritative servers for tests. have no delegation for '
                'signed.tests., it\'s a name inside tests. rather than a zone '
                'of its own',
                obs['delegation_error'],
            )
            self.assertEqual(
                {'parent': 'tests.', 'exists': True}, obs['not_delegated']
            )

    def test_shared(self):
        # the parent's servers serve the zone too and answer for its apex
        replies = {
            ('10.0.0.1', ZONE, 'NS'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
            ),
            (TLD, ZONE, 'NS'): {
                'aa': True,
                'answer': [rrset(ZONE, 'NS', 'ns.tests.')],
            },
            ('10.0.0.1', 'ns.tests.', 'A'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
            ),
            (TLD, 'ns.tests.', 'A'): {
                'aa': True,
                'answer': [rrset('ns.tests.', 'A', TLD)],
            },
            **signed_server(TLD, ns=('ns.tests.',)),
        }
        obs, _, _, _ = self.observe(replies)
        self.assertEqual(
            {'parent': 'tests.', 'nameservers': ['ns.tests.'], 'shared': True},
            obs['delegation'],
        )
        self.assertEqual(['ok'], [s['status'] for s in obs['servers']])

    def test_resolver(self):
        # the system's resolver finds the parent's servers and the glueless
        # nameserver's addresses, the parent's servers are asked directly
        resolve = fake_resolve(
            {
                ('tests.', 'NS'): ['ns.tests.'],
                ('ns.tests.', 'A'): [TLD],
                ('ns2.elsewhere.example.', 'A'): [NS2],
                ('ns2.elsewhere.example.', 'AAAA'): dns.resolver.NoAnswer(),
            }
        )
        replies = {
            **delegation_replies(start=()),
            **signed_server(NS1),
            **signed_server(NS2),
        }
        obs, servers, resolve_mock, _ = self.observe(
            replies, method='resolver', resolve=resolve
        )
        self.assertEqual('tests.', obs['delegation']['parent'])
        self.assertEqual(
            [
                ('ns2.elsewhere.example.', NS2),
                (NS[0], NS1),
                (NS[0], 'fd00::3:1'),
            ],
            [(s['name'], s['address']) for s in obs['servers']],
        )
        # the root servers weren't asked
        self.assertNotIn('10.0.0.1', [a[1] for a in servers.asked])
        self.assertEqual(TLD, servers.asked[0][1])

        # a nameserver whose address lookups fail
        resolve = fake_resolve(
            {
                ('tests.', 'NS'): ['ns.tests.'],
                ('ns.tests.', 'A'): [TLD],
                ('ns2.elsewhere.example.', 'A'): dns.resolver.NoNameservers(),
                ('ns2.elsewhere.example.', 'AAAA'): dns.exception.Timeout(),
            }
        )
        obs, _, _, _ = self.observe(replies, method='resolver', resolve=resolve)
        self.assertEqual(
            {
                'ns2.elsewhere.example.': 'couldn\'t look up its addresses: '
                'no answer, timed out'
            },
            obs['nameserver_errors'],
        )

        # the parent's servers can't be found
        obs, _, _, _ = self.observe(
            replies,
            method='resolver',
            resolve=fake_resolve({('tests.', 'NS'): dns.exception.Timeout()}),
        )
        self.assertEqual('no answer, timed out', obs['delegation_error'])

    def test_resolver_parent_servers(self):
        name = dns.name.from_text('a.b.tests.')
        resolve = fake_resolve(
            {
                ('b.tests.', 'NS'): dns.resolver.NoAnswer(),
                ('tests.', 'NS'): ['ns1.tests.', 'ns2.tests.', 'ns3.tests.'],
                ('ns1.tests.', 'A'): ['10.1.0.1'],
                ('ns1.tests.', 'AAAA'): ['fd00::1:1'],
                ('ns2.tests.', 'A'): dns.resolver.NoNameservers(),
            }
        )
        with patch('dns.resolver.resolve', side_effect=resolve):
            with self.assertLogs('DnssecVerify', level='INFO') as logs:
                parent, addresses = _resolver_parent_servers(name)
        self.assertEqual('tests.', parent.to_text())
        self.assertEqual(['10.1.0.1', 'fd00::1:1'], addresses)
        self.assertEqual(
            [
                'INFO:DnssecVerify:verify: couldn\'t look up the addresses of '
                'ns2.tests.: All nameservers failed to answer the query.'
            ],
            logs.output,
        )

        # none of them have addresses
        resolve = fake_resolve({('tests.', 'NS'): ['ns1.tests.']})
        with patch('dns.resolver.resolve', side_effect=resolve):
            with self.assertRaises(dns.exception.DNSException) as ctx:
                _resolver_parent_servers(name)
        self.assertEqual(
            'the system\'s resolver found no addresses for the nameservers of '
            'the parent zone tests.',
            str(ctx.exception),
        )


@patch('octodns.dnssec.ROOT_SERVERS', ROOTS)
class TestVerifyZone(TestCase):
    def test_unknown_method(self):
        with self.assertRaises(ValueError) as ctx:
            verify_zone(ZONE, method='nope')
        self.assertEqual('Unknown DS lookup method: nope', str(ctx.exception))

    def verify(self, ds_reply, **kwargs):
        replies = {
            **delegation_replies(),
            **elsewhere_replies(),
            **signed_server(NS1),
            **signed_server(NS2),
            ('fd00::3:1', ZONE, 'SOA'): OSError(101, 'Network is unreachable'),
            ('10.0.0.1', ZONE, 'DS'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
            ),
            (TLD, ZONE, 'DS'): ds_reply,
        }
        servers = FakeAuthoritativeServers(replies)
        with servers.patch():
            with self.assertLogs('DnssecVerify', level='INFO') as logs:
                checks, verdict = verify_zone(
                    ZONE, method='authoritative', now=NOW, **kwargs
                )
        return {c['id']: c for c in checks}, verdict, logs.output

    @needs_cryptography
    def test_looks_up_parent_ds(self):
        checks, verdict, logs = self.verify(
            {'aa': True, 'answer': [rrset(ZONE, 'DS', KSK_DS.to_rdata_text())]}
        )
        self.assertEqual('secure', verdict['status'])
        self.assertEqual(
            'INFO:DnssecVerify:verify_zone: zone=signed.tests., '
            'method=authoritative, making live DNS queries',
            logs[0],
        )
        self.assertEqual('info', checks['nameservers-answer']['status'])

        # the lookup fails
        checks, verdict, _ = self.verify({'aa': True, 'rcode': 3})
        self.assertEqual('skipped', checks['parent-ds']['status'])
        self.assertIn('doesn\'t exist', checks['parent-ds']['detail'])
        self.assertEqual('unverified', verdict['status'])

        # a DS that can't be parsed
        with patch(
            'octodns.dnssec_verify.parent_ds_lookup', return_value=['1 13 2']
        ):
            checks, verdict, _ = self.verify({})
        self.assertIn(
            'The lookup failed: unparseable DS at the parent: invalid DS',
            checks['parent-ds']['detail'],
        )

    def test_given_parent_ds(self):
        # the lookup isn't made again
        with patch('octodns.dnssec_verify.parent_ds_lookup') as lookup:
            checks, verdict, _ = self.verify({}, parent_ds=[])
            self.assertEqual('pending', verdict['status'])
            checks, verdict, _ = self.verify({}, parent_ds_error='it broke')
            self.assertEqual('unverified', verdict['status'])
        lookup.assert_not_called()

    @needs_cryptography
    def test_now(self):
        # by default it's the current time
        with patch('octodns.dnssec_verify.time', return_value=NOW):
            replies = {
                **delegation_replies(),
                **elsewhere_replies(),
                **signed_server(NS1),
                **signed_server(NS2),
            }
            servers = FakeAuthoritativeServers(replies)
            with servers.patch():
                _, verdict = verify_zone(
                    ZONE, method='authoritative', parent_ds=[KSK_DS]
                )
        self.assertEqual('secure', verdict['status'])


def unsigned_observed():
    return observed(unsigned(), unsigned(name=NS[1], address='10.3.0.2'))


IN_PROGRESS = (
    'The provider is still applying a DNSSEC change, so these results may '
    'shift. Run --verify again once it\'s done.'
)


class TestEvaluateInProgress(TestCase):
    def configured(self, obs=None, **kwargs):
        kwargs.setdefault('parent_ds', [])
        kwargs.setdefault('configured', True)
        return run(obs, **kwargs)

    def assertNoAdvice(self, checks, verdict, publish=True):
        texts = [verdict['summary']]
        for check in checks.values():
            texts.extend((check['summary'], check['detail'] or ''))
        for text in texts:
            self.assertNotIn('run octodns-sync', text)
            if publish:
                self.assertNotIn('Next step: publish', text)
                self.assertNotIn('publish the DS records that', text)

    def test_enabling_nothing_served(self):
        # the provider's turning signing on, nothing's served signed yet
        checks, verdict, _ = self.configured(
            unsigned_observed(),
            keys=[],
            signing=False,
            enabled=True,
            in_progress=True,
        )
        check = checks['config']
        self.assertEqual('info', check['status'])
        self.assertEqual(
            'dnssec.enabled is true and the provider is still turning signing '
            'on',
            check['summary'],
        )
        self.assertEqual(IN_PROGRESS, check['detail'])
        self.assertEqual('insecure', verdict['status'])
        self.assertTrue(verdict['summary'].endswith(f'for now. {IN_PROGRESS}'))
        self.assertNoAdvice(checks, verdict)

        # once it's done but before a sync turned it on, sync is the next step
        checks, verdict, _ = self.configured(
            unsigned_observed(), signing=False, enabled=True, in_progress=False
        )
        self.assertIn('run octodns-sync', checks['config']['detail'])
        self.assertTrue(
            verdict['summary'].startswith(
                'Not signed yet and no DS record (the record'
            )
        )
        self.assertTrue(
            verdict['summary'].endswith(
                'until signing is turned on, see the config check.'
            )
        )

        # signing, nothing's served yet
        checks, verdict, _ = self.configured(
            unsigned_observed(),
            keys=[],
            signing=True,
            enabled=True,
            in_progress=True,
        )
        check = checks['nameservers-signed']
        self.assertEqual('info', check['status'])
        self.assertEqual(
            f'{IN_PROGRESS} Don\'t publish a DS record before then.',
            check['detail'],
        )
        self.assertNotIn('Next step', checks['parent-ds']['detail'])
        self.assertNoAdvice(checks, verdict)
        # and once it's done it's a warning
        checks, _, _ = self.configured(
            unsigned_observed(), keys=keys(), signing=True, enabled=True
        )
        self.assertEqual('warning', checks['nameservers-signed']['status'])

    @needs_cryptography
    def test_enabling_served_without_keys(self):
        # served signed, the provider hasn't got to reporting its keys
        checks, verdict, _ = self.configured(
            keys=[], signing=True, enabled=True, in_progress=True
        )
        self.assertEqual('pending', verdict['status'])
        self.assertTrue(
            verdict['summary'].endswith(
                f'{IN_PROGRESS} Don\'t publish the DS record before then.'
            )
        )
        check = checks['parent-ds']
        self.assertEqual('info', check['status'])
        self.assertTrue(
            check['detail'].endswith(
                f'{IN_PROGRESS} Don\'t publish a DS record before then.'
            )
        )
        self.assertNotIn('console', check['detail'])
        self.assertIn(
            'aren\'t available yet', checks['dnskey-provider']['detail']
        )
        self.assertNoAdvice(checks, verdict)

        # not signing, nor in progress, no keys yet: octodns-dnssec shows the
        # DS once there are keys
        checks, verdict, _ = self.configured(
            keys=[], enabled=True, signing=False
        )
        self.assertIn(
            'publish the DS records that octodns-dnssec --output-format '
            'records shows once the provider reports its keys, at the parent',
            checks['parent-ds']['detail'],
        )
        # the provider says it isn't signing, though the zone's served
        # signed, that's no time to publish
        self.assertEqual('pending', verdict['status'])
        self.assertTrue(
            verdict['summary'].endswith(
                'starting with: the provider reports it isn\'t signing the '
                'zone. Don\'t publish the DS record yet.'
            )
        )
        self.assertIs(False, verdict['publish_ds'])
        checks, _, _ = run(parent_ds=[KSK_SHA1], keys=[])
        self.assertIn(
            'Adding a DS record with a stronger digest type would stop '
            f'validators using {KSK_SHA1.to_rdata_text()}',
            checks['parent-ds-digest']['detail'],
        )

    @needs_cryptography
    def test_disabling(self):
        stopping = (
            'dnssec.enabled is false, so signing is being turned off: the next '
            'octodns-sync stops it once its safety checks pass, see Disabling '
            'DNSSEC in the docs. Don\'t publish a DS record.'
        )
        already = (
            'The provider is already stopping it, run --verify again once '
            'it\'s done. Don\'t publish a DS record.'
        )
        # the DS is gone, the zone's still served signed, the provider's
        # stopping
        checks, verdict, _ = self.configured(
            keys=keys(), signing=True, enabled=False, in_progress=True
        )
        self.assertEqual('insecure', verdict['status'])
        self.assertTrue(
            verdict['summary'].endswith(
                'signing is being turned off as dnssec.enabled is false. '
                f'{already}'
            )
        )
        check = checks['parent-ds']
        self.assertEqual('ok', check['status'])
        self.assertEqual(
            'The parent has no DS record for the zone, as expected while '
            'signing is being turned off',
            check['summary'],
        )
        self.assertEqual(already, check['detail'])
        check = checks['config']
        self.assertEqual('info', check['status'])
        self.assertEqual(
            'dnssec.enabled is false and the zone is still signed, signing is '
            'being turned off',
            check['summary'],
        )
        self.assertTrue(check['detail'].endswith(already))
        self.assertNoAdvice(checks, verdict)

        # before the sync that stops it
        checks, verdict, _ = self.configured(
            keys=keys(), signing=True, enabled=False, in_progress=False
        )
        self.assertTrue(
            verdict['summary'].endswith(
                'Next step: octodns-sync stops signing once its safety checks '
                'pass. Don\'t publish a DS record.'
            )
        )
        self.assertEqual(stopping, checks['parent-ds']['detail'])
        self.assertTrue(checks['config']['detail'].endswith(stopping))
        self.assertNoAdvice(checks, verdict)

        # the nameservers stopped, the provider still reports signing
        checks, verdict, _ = self.configured(
            unsigned_observed(),
            keys=keys(),
            signing=True,
            enabled=False,
            in_progress=False,
        )
        check = checks['nameservers-signed']
        self.assertEqual('info', check['status'])
        self.assertEqual(
            'None of the nameservers serve the zone signed, as expected while '
            'signing is being turned off',
            check['summary'],
        )
        self.assertEqual(
            f'The provider still reports it\'s signing the zone, it should '
            f'catch up. {stopping}',
            check['detail'],
        )
        self.assertEqual('ok', checks['parent-ds']['status'])
        self.assertEqual('ok', checks['config']['status'])
        self.assertEqual('insecure', verdict['status'])
        self.assertNoAdvice(checks, verdict)

        # with the DS still there it's to be removed first, as before
        checks, verdict, _ = self.configured(
            parent_ds=[KSK_DS], keys=keys(), signing=True, enabled=False
        )
        check = checks['config']
        self.assertEqual('warning', check['status'])
        self.assertIn('Remove it at the parent', check['detail'])
        self.assertEqual('secure', verdict['status'])

    def test_mixed(self):
        # some nameservers unsigned without a DS, explained by the change
        obs = observed(server(), unsigned(name=NS[1], address='10.3.0.2'))
        for kwargs, end in (
            ({'in_progress': True, 'enabled': True}, IN_PROGRESS),
            (
                {'enabled': False},
                'see Disabling DNSSEC in the docs. Don\'t publish a DS record.',
            ),
        ):
            checks, verdict, _ = self.configured(
                obs, keys=keys(), signing=True, **kwargs
            )
            check = checks['nameservers-signed']
            self.assertEqual('info', check['status'], kwargs)
            self.assertTrue(check['detail'].endswith(end), kwargs)
            self.assertNoAdvice(checks, verdict)
        # otherwise it's still a warning
        checks, _, _ = self.configured(
            obs, keys=keys(), signing=True, enabled=True
        )
        self.assertEqual('warning', checks['nameservers-signed']['status'])
        # and a problem with a DS, whatever's in progress
        checks, verdict, _ = self.configured(
            obs,
            parent_ds=[KSK_DS],
            keys=keys(),
            signing=True,
            enabled=True,
            in_progress=True,
        )
        self.assertEqual('problem', checks['nameservers-signed']['status'])
        self.assertEqual('broken', verdict['status'])

    def test_unconfigured(self):
        # enabled only counts from a config, direct callers stay neutral
        checks, verdict, _ = run(
            parent_ds=[], keys=keys(), signing=True, enabled=False
        )
        self.assertEqual('info', checks['parent-ds']['status'])
        self.assertEqual('pending', verdict['status'])


class TestEvaluatePublishReady(TestCase):
    NOT_READY = (
        'Signed, but not ready for a DS record (the record in the parent zone '
        'that tells validating resolvers which of the zone\'s keys to trust) '
        'yet: there\'s none at the parent, so resolvers treat the zone as '
        'insecure (resolvers accept its answers without checking signatures), '
        'and publishing one now could break it. Fix what\'s listed first, '
        'starting with: '
    )

    def verify(self, obs=None, **kwargs):
        kwargs.setdefault('keys', keys())
        kwargs.setdefault('signing', True)
        kwargs.setdefault('configured', True)
        kwargs.setdefault('enabled', True)
        return run(obs, parent_ds=[], **kwargs)

    def assertNotReady(self, verdict, first):
        self.assertEqual('pending', verdict['status'])
        self.assertEqual(
            f'{self.NOT_READY}{first}. Don\'t publish the DS record yet.',
            verdict['summary'],
        )
        self.assertIs(False, verdict['publish_ds'])

    @needs_cryptography
    def test_ready(self):
        # nothing stands in the way
        checks, verdict, _ = self.verify()
        self.assertEqual('pending', verdict['status'])
        self.assertTrue(
            verdict['summary'].endswith(
                'Next step: publish the DS record at the parent.'
            )
        )
        self.assertIs(True, verdict['publish_ds'])
        # a provider that doesn't expose its keys doesn't stand in the way
        checks, verdict, _ = self.verify(keys=[])
        self.assertEqual('skipped', checks['dnskey-provider']['status'])
        self.assertIs(True, verdict['publish_ds'])
        # nor do addresses that can't be reached from here
        checks, verdict, _ = self.verify(
            observed(
                server(),
                server(address='fd00::3:1', status='unreachable', error='x'),
                ns2(),
            )
        )
        self.assertEqual('info', checks['nameservers-answer']['status'])
        self.assertIs(True, verdict['publish_ds'])

    def test_not_ready(self):
        # a nameserver serves it unsigned
        _, verdict, _ = self.verify(
            observed(server(), unsigned(name=NS[1], address='10.3.0.2'))
        )
        self.assertNotReady(verdict, 'Some nameservers serve the zone unsigned')

        # its signatures have expired
        _, verdict, _ = self.verify(now=EXPIRATION + 1)
        self.assertNotReady(
            verdict,
            'Some of the zone\'s signatures (RRSIG records, which let '
            'resolvers check that an answer came from the key holder '
            'unchanged) are expired or not valid yet',
        )

        # a nameserver doesn't answer properly
        _, verdict, _ = self.verify(
            observed(server(), ns2(status='lame', error='REFUSED'))
        )
        self.assertNotReady(
            verdict,
            'Some of the zone\'s nameservers didn\'t answer for it properly',
        )

        # the signatures weren't checked
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            _, verdict, _ = self.verify()
        self.assertNotReady(
            verdict,
            'The signatures (RRSIG records, which let resolvers check that an '
            'answer came from the key holder unchanged) weren\'t checked, the '
            'optional cryptography package isn\'t installed',
        )

    @needs_cryptography
    def test_not_ready_signatures(self):
        # a bad SOA signature
        _, verdict, _ = self.verify(
            observed(server(soa_rrsigs=(SOA_RRSIG_BAD,)))
        )
        self.assertNotReady(
            verdict,
            'The SOA record isn\'t validly signed by one of the zone\'s keys',
        )
        # the provider's state isn't known
        _, verdict, _ = self.verify(signing=None)
        self.assertNotReady(
            verdict, 'the provider\'s signing state isn\'t known'
        )
        # directly, without octoDNS's config, there's no state to know
        _, verdict, _ = run(parent_ds=[])
        self.assertIs(True, verdict['publish_ds'])

    def test_publish_ds(self):
        # only said when there's no DS at the parent
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            _, verdict, _ = run(parent_ds=[KSK_DS])
        self.assertIsNone(verdict['publish_ds'])
        # not signed, nothing to publish
        _, verdict, _ = run(unsigned_observed(), parent_ds=[])
        self.assertIs(False, verdict['publish_ds'])


def sha1_ds(key):
    value = DnskeyValue(DnskeyValue.from_rdata_text(key[1].to_text()))
    digest = value._digest(ZONE, DnskeyValue.MATCH_DS_DIGEST_TYPES[1])
    return DsValue(
        DsValue.from_rdata_text(f'{value.key_tag} {value.algorithm} 1 {digest}')
    )


def provider_key(key_, state):
    value = DnskeyValue(DnskeyValue.from_rdata_text(key_[1].to_text()))
    return key(value, 'ksk' if value.sep else 'zsk', state)


def ds_only_key(key_, state='active', digest_type=4):
    # a key the provider only reports by one DS record, no DNSKEY
    value = DnskeyValue(DnskeyValue.from_rdata_text(key_[1].to_text()))
    return {
        'dnskey': None,
        'key_tag': value.key_tag,
        'algorithm': value.algorithm,
        'role': 'ksk',
        'state': state,
        'ds': [value.ds(ZONE, digest_type)],
    }


def _sentences(text):
    return re.split(r'(?<=\.) ', text or '')


_RDATA_RE = re.compile(r'\b(\d+ \d+ \d+ [0-9a-f]+)\b')


@needs_cryptography
class TestEvaluateReportedCases(TestCase):
    # the cases review turned up, each falls out of the eligibility filter,
    # the validation simulation, the proof required for advice and the
    # records output failing closed

    def test_unsupported_algorithm_ds(self):
        # the only DS matches an algorithm 3 key: validators disregard it,
        # the zone's insecure for them, no crash
        dsa = DnskeyValue(
            DnskeyValue.from_rdata_text('257 3 3 ' + 'A' * 86 + '==')
        )
        kwargs = {'dnskeys': (KSK_TEXT, ZSK_TEXT, dsa.to_rdata_text())}
        obs = observed(server(**kwargs), ns2(**kwargs))
        for load in (_load_dnssec(), None):
            with patch('octodns.dnssec_verify._load_dnssec', return_value=load):
                checks, verdict, _ = run(obs, parent_ds=[dsa.ds(ZONE)])
            check = checks['chain']
            self.assertEqual('warning', check['status'])
            self.assertEqual(
                'No DS record at the parent is for a key algorithm validators '
                'support',
                check['summary'],
            )
            self.assertIn('(algorithm 3)', check['detail'])
            self.assertEqual('insecure', verdict['status'])
            self.assertTrue(verdict['summary'].startswith('Insecure: '))

    def test_strongest_anchor_must_sign(self):
        # both serve KSKs a and b, only a signs, the parent has a's SHA-256
        # DS and b's SHA-384 one: validators that only use SHA-384 fail
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        kwargs = signed_by((a, b, zsk), (a,), (zsk,))
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, verdict, _ = run(obs, parent_ds=[ds_for(a), ds_for(b, 4)])
        self.assertEqual('warning', checks['chain']['status'])
        self.assertIn('strongest DS digest type', checks['chain']['summary'])
        self.assertTrue(
            verdict['summary'].startswith('Secure for validators that use any')
        )
        # b's DS leads nowhere, removing it is the change, with the caveat
        # as the provider's keys aren't known
        self.assertIn(
            f'Next step: remove {ds_for(b, 4).to_rdata_text()} at the parent '
            'unless a key rollover that needs it is under way.',
            checks['chain']['detail'],
        )

    def test_split_strong_anchor(self):
        # ns1 relies on a's SHA-256 DS, ns2 on b's SHA-384 one: the servers
        # disagree, no change is given until they agree
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        obs = observed(
            server(**signed_by((a, zsk), (a,), (zsk,))),
            ns2(**signed_by((b, zsk), (b,), (zsk,))),
        )
        checks, verdict, _ = run(obs, parent_ds=[ds_for(a), ds_for(b, 4)])
        detail = checks['chain']['detail']
        self.assertEqual('warning', checks['chain']['status'])
        self.assertEqual([], _changes_advised(checks.values()))
        self.assertIn(
            'Don\'t change the DS records at the parent until they agree',
            detail,
        )

    def test_working_anchor_kept(self):
        # both serve a and b, only b signs, the parent has a's SHA-256 DS
        # and b's SHA-384 one, the provider reports a active alone: neither
        # removing b nor replacing it with a is advised, both break the zone
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        kwargs = signed_by((a, b, zsk), (b,), (zsk,))
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, verdict, _ = run(
            obs,
            parent_ds=[ds_for(a), ds_for(b, 4)],
            keys=[provider_key(a, 'active'), provider_key(zsk, 'active')],
            signing=True,
            configured=True,
            enabled=True,
        )
        self.assertEqual('secure', verdict['status'])
        for check in checks.values():
            for sentence in _sentences(check['detail']):
                self.assertIsNone(_DS_MUTATION.search(sentence), sentence)
        self.assertIn(
            'can\'t show the zone validates without it',
            checks['parent-ds-keys']['detail'],
        )
        self.assertIn(
            'No single change to the parent\'s DS records',
            checks['chain']['detail'],
        )

    def test_replacement_fails_closed(self):
        # a DS at the parent for KSK a, the provider has a published and b
        # active, only a signs: when the check can't run b isn't verified,
        # only what's at the parent already is publishable
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        kwargs = signed_by((a, b, zsk), (a,), (zsk,))
        obs = observed(server(**kwargs), ns2(**kwargs))
        keys_ = [
            provider_key(a, 'published'),
            provider_key(b, 'active'),
            provider_key(zsk, 'active'),
        ]
        for enabled, load in ((False, _load_dnssec()), (True, None)):
            with patch('octodns.dnssec_verify._load_dnssec', return_value=load):
                _, verdict, _ = run(
                    obs,
                    parent_ds=[ds_for(a)],
                    keys=keys_,
                    signing=True,
                    configured=True,
                    enabled=enabled,
                )
            self.assertEqual(
                [ds_for(a).to_rdata_text()], verdict['publishable_ds']
            )
            self.assertIs(False, verdict['ds_checked'])

        # a revoked b that signs can't anchor the zone
        revoked = make_key(flags=257 | DnskeyValue.REVOKE_FLAG)
        kwargs = signed_by((a, revoked, zsk), (a, revoked), (zsk,))
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, verdict, _ = run(
            obs,
            parent_ds=[ds_for(a)],
            keys=[
                provider_key(a, 'published'),
                provider_key(revoked, 'active'),
                provider_key(zsk, 'active'),
            ],
            signing=True,
            configured=True,
            enabled=True,
        )
        self.assertEqual([], verdict['publishable_ds'])
        self.assertIs(True, verdict['ds_checked'])
        self.assertIn(
            'isn\'t served as a usable key', checks['proposed-ds']['detail']
        )

    def test_no_new_ds_for_sha1_algorithm(self):
        # a matching SHA-1 DS for an algorithm 5 key: no SHA-256 DS for the
        # same key is advised, moving to another algorithm is
        ksk, zsk = make_key(5), make_key(5, flags=256)
        kwargs = signed_by((ksk, zsk), (ksk,), (zsk,))
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, _, _ = run(obs, parent_ds=[sha1_ds(ksk)])
        detail = checks['parent-ds-digest']['detail']
        self.assertIn('move the zone to algorithm 13', detail)
        self.assertNotIn('Publish', detail)

    def test_bogus_for_current_validators(self):
        k13, z13, k5, z5 = (
            make_key(),
            make_key(flags=256),
            make_key(5),
            make_key(5, flags=256),
        )
        summary = (
            'The zone is bogus for validators that treat SHA-1 signing '
            'algorithms as unsupported'
        )
        for name, kwargs, parent_ds, what in (
            # the DS is for the algorithm 13 KSK, the SOA's only signed by an
            # algorithm 5 ZSK
            (
                'soa by 5 only',
                signed_by((k13, z5), (k13,), (z5,)),
                [ds_for(k13)],
                'the SOA record on',
            ),
            # its algorithm 13 signature expired
            (
                'soa by 13 expired',
                signed_by((k13, z5, z13), (k13,), (z5, z13), expired=(z13,)),
                [ds_for(k13)],
                'the SOA record on',
            ),
            # DS records for both, only algorithm 5 keys served
            (
                'only 5 served',
                signed_by((k5, z5), (k5,), (z5,)),
                [ds_for(k5), ds_for(k13)],
                'the DNSKEY records',
            ),
            # DS records for both, the algorithm 13 KSK's signature over the
            # DNSKEY records expired, the algorithm 5 one's current
            (
                'dnskey by 13 expired',
                signed_by(
                    (k13, z13, k5, z5), (k13, k5), (z13, z5), expired=(k13,)
                ),
                [ds_for(k13), ds_for(k5)],
                'the DNSKEY records',
            ),
        ):
            obs = observed(server(**kwargs), ns2(**kwargs))
            checks, verdict, _ = run(obs, parent_ds=parent_ds)
            check = checks['signature-algorithm']
            self.assertEqual('problem', check['status'], name)
            self.assertEqual(summary, check['summary'], name)
            self.assertIn(what, check['detail'], name)
            self.assertEqual('broken', verdict['status'], name)

    def test_way_out_when_withdrawal_requested(self):
        # the chain's broken and a DS withdrawal was requested: removing the
        # DS is what resolves it, only publishing waits
        checks, _, _ = run(
            parent_ds=[OTHER_DS],
            keys=keys(),
            ds_blocker='DS withdrawal requested',
        )
        detail = checks['chain']['detail']
        self.assertIn(
            'The provider\'s state says DS withdrawal requested, so don\'t '
            'publish a DS record at the parent now. Removing the DS at the '
            'parent is what resolves it.',
            detail,
        )
        self.assertNotIn('until that\'s resolved', detail)
        # any other reason: wait, with the way out
        checks, _, _ = run(
            parent_ds=[OTHER_DS],
            keys=keys(),
            ds_blocker='the target\'s signing state is unknown',
        )
        self.assertIn(
            'If the zone has to resolve before then, removing the DS at the '
            'parent is the way out.',
            checks['chain']['detail'],
        )

    def test_hidden_keys_dual_signed(self):
        # no provider keys, signed with algorithms 5 and 13, no DS: the
        # algorithm 13 key's tag is named, never the algorithm 5 one's
        k13, k5, zsk = make_key(), make_key(5), make_key(flags=256)
        kwargs = signed_by((k13, k5, zsk), (k13, k5), (zsk,))
        obs = observed(server(**kwargs), ns2(**kwargs))
        checks, verdict, _ = run(obs, parent_ds=[], keys=[], signing=True)
        detail = checks['parent-ds']['detail']
        self.assertIn(f'key tag {ds_for(k13).key_tag}', detail)
        self.assertNotIn(f'key tag {ds_for(k5).key_tag}', detail)
        self.assertEqual(
            [ds_for(k13).to_rdata_text()], verdict['publishable_ds']
        )

    def test_removal_only_fix(self):
        # signed only with algorithm 5, a wrong SHA-384 DS next to the right
        # SHA-256 one: no DS can be added for that algorithm, removing the
        # wrong one is proven
        ksk, zsk = make_key(5), make_key(5, flags=256)
        kwargs = signed_by((ksk, zsk), (ksk,), (zsk,))
        obs = observed(server(**kwargs), ns2(**kwargs))
        tag = ds_for(ksk).key_tag
        wrong = DsValue(DsValue.from_rdata_text(f'{tag} 5 4 {"ab" * 48}'))
        checks, _, _ = run(obs, parent_ds=[ds_for(ksk), wrong])
        self.assertIn(
            f'Next step: remove {wrong.to_rdata_text()} at the parent',
            checks['chain']['detail'],
        )

    def test_provider_key_alongside(self):
        # the parent's only DS is for an old key ns2 still serves and signs
        # with, ns1 serves the provider's key: the servers disagree, a key
        # change is still reaching them, nothing's changed until they agree
        new, old, zsk = make_key(), make_key(), make_key(flags=256)
        obs = observed(
            server(**signed_by((new, zsk), (new,), (zsk,))),
            ns2(**signed_by((old, zsk), (old,), (zsk,))),
        )
        checks, _, _ = run(
            obs,
            parent_ds=[ds_for(old)],
            keys=[provider_key(new, 'active'), provider_key(zsk, 'active')],
        )
        detail = checks['parent-ds-keys']['detail']
        self.assertEqual([], _changes_advised(checks.values()))
        self.assertIn('a key change may still be reaching them', detail)

    def test_digest_replaced_for_key_in_use(self):
        # a SHA-1 DS for the provider's active key: replacing it with a
        # SHA-256 one for the same key keeps the key anchored, removing the
        # old one is fine
        checks, _, _ = run(parent_ds=[KSK_SHA1], keys=keys())
        self.assertIn(
            f'Publish {KSK_DS.to_rdata_text()} (key tag 64661) at the parent, '
            f'then remove {KSK_SHA1.to_rdata_text()} once the new one is there',
            checks['parent-ds-digest']['detail'],
        )

    def test_digest_unknown_key(self):
        # an unsuitable DS for a key that isn't served: the zone validates
        # without it, so it's removed, unless a rollover needs it as the
        # provider's keys aren't known
        unknown = DsValue(DsValue.from_rdata_text(f'12345 13 3 {"cd" * 32}'))
        checks, _, _ = run(parent_ds=[KSK_DS, unknown])
        self.assertIn(
            f'Remove {unknown.to_rdata_text()} at the parent unless a key '
            'rollover that needs it is under way.',
            checks['parent-ds-digest']['detail'],
        )


# An independent model of validation for the tests below, it shares nothing
# with octodns.dnssec_verify: per validator policy, (only uses the strongest
# DS digest type present, still accepts RSASHA1 and RSASHA1-NSEC3-SHA1),
# each server that answered is secure when a DS the policy uses matches a
# served zone key that isn't revoked, a valid signature in its validity
# period by that key covers the DNSKEY RRset, and one by a key of an
# algorithm the policy accepts covers the SOA; insecure when the policy uses
# no DS; bogus otherwise, including a server answering unsigned.
_ORACLE_POLICIES = ((False, True), (True, True), (False, False), (True, False))
_ORACLE_DIGESTS = {1: hashlib.sha1, 2: hashlib.sha256, 4: hashlib.sha384}
_ORACLE_ALGORITHMS = {8, 10, 13, 14, 15, 16}


def _oracle_usable(ds_set, policy):
    strongest, sha1 = policy
    algorithms = _ORACLE_ALGORITHMS | ({5, 7} if sha1 else set())
    usable = [
        ds
        for ds in ds_set
        if ds.digest_type in _ORACLE_DIGESTS and ds.algorithm in algorithms
    ]
    if any(ds.digest_type != 1 for ds in usable):
        usable = [ds for ds in usable if ds.digest_type != 1]
    if strongest and usable:
        top = max(usable, key=lambda ds: (ds.digest_type != 1, ds.digest_type))
        usable = [ds for ds in usable if ds.digest_type == top.digest_type]
    return usable, algorithms


def _oracle_signs(rrset_, rrsigs, keys, unsupported):
    import dns.dnssec

    for rrsig in rrsigs or ():
        if (rrsig.key_tag, rrsig.algorithm) in unsupported:
            continue
        try:
            dns.dnssec.validate_rrsig(
                rrset_, rrsig, {rrset_.name: keys}, now=NOW
            )
            return True
        except Exception:
            pass
    return False


def _oracle(ds_set, obs, unsupported=()):
    import dns.dnssec

    origin = dns.name.from_text(ZONE).canonicalize().to_wire()
    ret = {}
    for policy in _ORACLE_POLICIES:
        usable, algorithms = _oracle_usable(ds_set, policy)
        results = []
        for server_ in obs['servers']:
            if server_['status'] != 'ok':
                continue
            if not usable:
                results.append('insecure')
                continue
            if not (server_['soa_rrsig'] and server_['dnskey_rrsig']):
                results.append('bogus')
                continue
            zone_keys = [
                rdata
                for rdata in server_['dnskey']
                if rdata.flags & 0x100
                and not rdata.flags & 0x80
                and rdata.protocol == 3
                and rdata.algorithm in algorithms
            ]
            anchors = [
                rdata
                for rdata in zone_keys
                for ds in usable
                if ds.algorithm == rdata.algorithm
                and ds.key_tag == dns.dnssec.key_id(rdata)
                and ds.digest.lower()
                == _ORACLE_DIGESTS[ds.digest_type](
                    origin + rdata.to_wire()
                ).hexdigest()
            ]
            signed = any(
                _oracle_signs(
                    server_['dnskey'],
                    [
                        rrsig
                        for rrsig in server_['dnskey_rrsig']
                        if rrsig.key_tag == dns.dnssec.key_id(anchor)
                    ],
                    [anchor],
                    unsupported,
                )
                for anchor in anchors
            )
            soa = _oracle_signs(
                server_['soa'],
                [
                    rrsig
                    for rrsig in server_['soa_rrsig']
                    if rrsig.algorithm in algorithms
                ],
                zone_keys,
                unsupported,
            )
            results.append('secure' if signed and soa else 'bogus')
        ret[policy] = results
    return ret


_ORACLE_PUBLISH = re.compile(
    r'^(?:Next step: )?[Pp]ublish (\d.*?) at the parent'
)
# a removal of every DS a check names without RDATA
_REMOVE_ALL = re.compile(
    r'(?:^|, then |^Next step: )[Rr]emove (?:these|them)\b'
)
_ORACLE_REMOVE = re.compile(
    r'(?:^|, then |^Next step: )[Rr]emove (\d.*?) (?:at the parent|once)'
)


def _changes_advised(checks):
    # the DS records each instruction says to publish and remove, as
    # (check id, adds, removes)
    ret = []
    for check in checks:
        for sentence in _sentences(check['detail']):
            adds = _ORACLE_PUBLISH.search(sentence)
            removes = _ORACLE_REMOVE.search(sentence)
            if adds or removes:
                ret.append(
                    (
                        check['id'],
                        tuple(_RDATA_RE.findall(adds.group(1))) if adds else (),
                        (
                            tuple(_RDATA_RE.findall(removes.group(1)))
                            if removes
                            else ()
                        ),
                    )
                )
    return ret


def _no_worse(before, after):
    # every policy and server secure after where it was before, otherwise as
    # it was, secure, or insecure for validators that treat the SHA-1
    # algorithms as unsupported
    return all(
        result == 'secure'
        or (
            before[policy][i] != 'secure'
            and (
                result == before[policy][i]
                or (result == 'insecure' and not policy[1])
            )
        )
        for policy, results in after.items()
        for i, result in enumerate(results)
    )


@needs_cryptography
class TestEvaluateProperties(TestCase):
    # over a deterministic sample of a grid of three KSKs and an algorithm 5
    # pair, which each server serves and signs its DNSKEY and SOA records
    # with, signatures expired, a server answering unsigned, a signer whose
    # signatures can't be checked, DS sets of mixed digest types and
    # algorithms, and provider key states including retired and omitted
    # keys: checked against the independent model above, a plain secure
    # verdict means every server validates for every policy, every
    # publishable DS would validate everywhere alone, all the DS change
    # instructions in a report applied together leave the zone validating
    # everywhere, a report gives at most one change, and nothing raises

    @classmethod
    def setUpClass(cls):
        cls.a, cls.b, cls.c = make_key(), make_key(), make_key()
        cls.z = make_key(flags=256)
        cls.k5, cls.z5 = make_key(5), make_key(5, flags=256)

    def layouts(self):
        a, b, c, z, k5, z5 = self.a, self.b, self.c, self.z, self.k5, self.z5
        return {
            'a': ((a, z), (a,), (z,), ()),
            'ab_a': ((a, b, z), (a,), (z,), ()),
            'ab_b': ((a, b, z), (b,), (z,), ()),
            'ab': ((a, b, z), (a, b), (z,), ()),
            'abc_bc': ((a, b, c, z), (b, c), (b,), ()),
            'a_soa_expired': ((a, z), (a,), (z,), (z,)),
            'a_soa5': ((a, z, k5, z5), (a,), (z5,), ()),
            'dual': ((a, z, k5, z5), (a, k5), (z, z5), ()),
            'a_expired_k5': ((a, z, k5, z5), (a, k5), (z5,), (a,)),
            'k5': ((k5, z5), (k5,), (z5,), ()),
            'unsigned': None,
            # nameservers that weren't checked, some serving a layout above
            # all the same, which the oracle sees
            'timeout': ('no-answer', None),
            'unreachable': ('unreachable', None),
            'timeout_a': ('no-answer', 'a'),
            'timeout_k5': ('no-answer', 'k5'),
        }

    def test_grid(self):
        import random
        from time import time as clock

        a, b, c, z, k5 = self.a, self.b, self.c, self.z, self.k5
        stale = DsValue(DsValue.from_rdata_text(f'12345 13 4 {"ab" * 48}'))
        ds_sets = {
            'none': [],
            'a': [ds_for(a)],
            'b': [ds_for(b)],
            'a+b4': [ds_for(a), ds_for(b, 4)],
            'a4+b': [ds_for(a, 4), ds_for(b)],
            'abc': [ds_for(a), ds_for(b), ds_for(c)],
            'b+c4': [ds_for(b), ds_for(c, 4)],
            'a+stale': [ds_for(a), stale],
            'k5': [ds_for(k5)],
            'a+k5': [ds_for(a), ds_for(k5)],
            'k5sha1': [sha1_ds(k5)],
            'a+gost': [ds_for(a), OBSOLETE_DS],
            'gost': [OBSOLETE_DS],
            'asha1+b': [sha1_ds(a), ds_for(b)],
        }
        providers = {
            'unknown': None,
            'hidden': [],
            'a': [provider_key(a, 'active'), provider_key(z, 'active')],
            'a+bret': [provider_key(a, 'active'), provider_key(b, 'retired')],
            'aret+b': [provider_key(a, 'retired'), provider_key(b, 'active')],
            'a+bpub': [provider_key(a, 'active'), provider_key(b, 'published')],
            'a+k5': [provider_key(a, 'active'), provider_key(k5, 'active')],
            'a-nostate': [provider_key(a, None), provider_key(z, None)],
            'b384': [ds_only_key(b), provider_key(z, 'active')],
            'a+bpub384': [
                provider_key(a, 'active'),
                ds_only_key(b, 'published'),
                provider_key(z, 'active'),
            ],
        }
        states = {
            'normal': {},
            'changing': {'in_progress': True},
            'stopping': {'enabled': False},
        }
        layouts = self.layouts()
        built = {}
        for name, layout in layouts.items():
            if layout is None or isinstance(layout[0], str):
                built[name] = layout
            else:
                served, dnskey_signers, soa_signers, expired = layout
                built[name] = signed_by(
                    served, dnskey_signers, soa_signers, expired=expired
                )
        pairs = list(itertools.combinations_with_replacement(layouts, 2))
        grid = list(
            itertools.product(pairs, ds_sets, providers, (False, True), states)
        )
        cases = random.Random(1512).sample(grid, 1200)
        b_tag = (ds_for(b).key_tag, 13)
        start = clock()
        changed = 0
        for case in cases:
            (first, second), ds_name, provider, b_unsupported, state = case
            servers = []
            # what the nameservers really serve, those that weren't checked
            # included where the layout has it
            reals = []
            for name, address, layout in (
                (NS[0], '10.3.0.1', first),
                (NS[1], '10.3.0.2', second),
            ):
                if built[layout] is None:
                    servers.append(unsigned(name=name, address=address))
                elif isinstance(built[layout], tuple):
                    status, hidden = built[layout]
                    servers.append(
                        server(
                            name=name,
                            address=address,
                            status=status,
                            error='failed',
                        )
                    )
                    if hidden:
                        reals.append(
                            server(name=name, address=address, **built[hidden])
                        )
                        continue
                else:
                    servers.append(
                        server(name=name, address=address, **built[layout])
                    )
                reals.append(servers[-1])
            obs = observed(*servers)
            real_obs = observed(*reals)
            parent_ds = ds_sets[ds_name]
            unsupported = (b_tag,) if b_unsupported else ()

            real = dnssec_verify._validate

            def validate(dnssec, rrset_, rrsig, keys_, now):
                if (rrsig.key_tag, rrsig.algorithm) in unsupported:
                    return 'unsupported'
                return real(dnssec, rrset_, rrsig, keys_, now)

            with patch('octodns.dnssec_verify._validate', validate):
                checks, verdict, listed = run(
                    obs,
                    parent_ds=parent_ds,
                    keys=providers[provider],
                    signing=True,
                    configured=True,
                    **{'enabled': True, **states[state]},
                )
            # how this host sees it, a signature it can't check fails, and
            # how a validator that checks every signature does
            local = _oracle(parent_ds, obs, unsupported)
            before = _oracle(parent_ds, real_obs)
            # (a) plain secure means secure everywhere for every policy
            if verdict['summary'].startswith('Secure: '):
                self.assertTrue(
                    all(r == 'secure' for rs in local.values() for r in rs),
                    case,
                )
            # (b) every publishable DS validates alone, or is at the parent
            # already when nothing could be checked
            present = {ds.to_rdata_text() for ds in parent_ds}
            for text in verdict['publishable_ds']:
                if not verdict['ds_checked']:
                    self.assertIn(text, present, case)
                    continue
                alone = _oracle(
                    [DsValue(DsValue.from_rdata_text(text))], obs, unsupported
                )
                self.assertTrue(
                    all(r == 'secure' for rs in alone.values() for r in rs),
                    (case, text),
                )
            # (d) one change per report
            advised = _changes_advised(listed)
            plans = {
                (frozenset(adds), frozenset(removes))
                for _, adds, removes in advised
            }
            self.assertLessEqual(len(plans), 1, (case, advised))
            unchecked = [
                layout
                for layout in (first, second)
                if isinstance(built[layout], tuple)
            ]
            # (j) with no nameserver answering, the provider's key list
            # alone gives no problem
            if len(unchecked) == 2:
                self.assertEqual(
                    [],
                    [c['id'] for c in listed if c['status'] == 'problem'],
                    case,
                )
            # (k) with a nameserver that wasn't checked and a DS at the
            # parent no DS instruction, the way out aside, and the record is
            # the parent's
            if unchecked and parent_ds:
                self.assertEqual([], advised, case)
                self.assertEqual(
                    [],
                    [
                        sentence
                        for check in listed
                        for sentence in _sentences(check['detail'])
                        if _REMOVE_ALL.search(sentence)
                    ],
                    case,
                )
                self.assertIsNone(verdict['planned_ds'], case)
            # (l) the record is the parent's DS RRset, plus the plan's
            # addition, less its removals when it adds nothing, and that
            # leaves the zone no worse, the servers that weren't checked
            # included. Without the provider's keys removals are conditional
            # and the record keeps every DS the parent has
            rendered = (
                verdict['planned_ds']
                if verdict['planned_ds'] is not None
                else sorted(present)
            )
            hidden_keys = not providers[provider]
            if hidden_keys:
                self.assertTrue(present <= set(rendered), case)
                self.assertEqual([], verdict['planned_removals'], case)
                # and every DS validators of a policy use still is, an
                # addition doesn't displace one a rollover may need
                rendered_ds = [
                    DsValue(DsValue.from_rdata_text(text)) for text in rendered
                ]
                for policy in dnssec_verify._POLICIES:
                    kept = {
                        ds.to_rdata_text()
                        for ds in dnssec_verify._eligible_ds(
                            rendered_ds, policy
                        )
                    }
                    for ds in dnssec_verify._eligible_ds(parent_ds, policy):
                        self.assertIn(ds.to_rdata_text(), kept, case)
            else:
                self.assertEqual([], verdict['conditional_removals'], case)
            if verdict['planned_ds'] is not None:
                self.assertEqual(1, len(plans), case)
                adds, removes = next(iter(plans))
                self.assertEqual(
                    sorted(
                        present | adds
                        if adds or hidden_keys
                        else present - removes
                    ),
                    sorted(rendered),
                    case,
                )
                self.assertEqual(
                    sorted(removes if adds and not hidden_keys else ()),
                    sorted(verdict['planned_removals']),
                    case,
                )
                self.assertEqual(
                    sorted(removes if hidden_keys else ()),
                    sorted(verdict['conditional_removals']),
                    case,
                )
            if parent_ds:
                self.assertTrue(
                    _no_worse(
                        before,
                        _oracle(
                            [
                                DsValue(DsValue.from_rdata_text(text))
                                for text in rendered
                            ],
                            real_obs,
                        ),
                    ),
                    (case, rendered),
                )
            # (i) the verdict only points at a change the checks give
            if 'change the DS records as' in verdict['summary']:
                self.assertTrue(plans, case)
            if not plans:
                continue
            changed += 1
            # nothing's changed while the provider's applying a change, nor
            # published while signing's being turned off
            self.assertNotEqual('changing', state, (case, advised))
            adds, removes = next(iter(plans))
            if state == 'stopping':
                self.assertFalse(adds, (case, advised))
            # (h) what's published isn't what proposed-ds says not to
            for text in adds:
                self.assertNotIn(
                    text,
                    (checks.get('proposed-ds') or {}).get('detail') or '',
                    case,
                )
            # (c, f, g) each step, the RRset with the additions and then the
            # one without the removals, leaves the zone no worse for a
            # validator that checks every signature
            added = parent_ds + [
                DsValue(DsValue.from_rdata_text(text))
                for text in adds
                if text not in present
            ]
            after = [ds for ds in added if ds.to_rdata_text() not in removes]
            for step in (added, after):
                self.assertTrue(
                    _no_worse(before, _oracle(step, real_obs)), (case, advised)
                )
        elapsed = clock() - start
        # the sample does produce advice to check, quickly enough
        self.assertGreater(changed, 15)
        self.assertLess(elapsed, 30)


def _all_details(checks):
    return ' '.join(check['detail'] or '' for check in checks.values())


@needs_cryptography
class TestEvaluateProofCases(TestCase):
    # what's advised or certified comes from one definition of whether a
    # server validates with a DS RRset, SOA included, from verified
    # signatures only, with every nameserver that answered counted, and one
    # change per report

    @classmethod
    def setUpClass(cls):
        cls.a, cls.b, cls.c = make_key(), make_key(), make_key()
        cls.z = make_key(flags=256)
        cls.k5, cls.z5 = make_key(5), make_key(5, flags=256)

    def both(self, *args, **kwargs):
        kwargs_ = signed_by(*args, **kwargs)
        return observed(server(**kwargs_), ns2(**kwargs_))

    def test_soa_in_the_proof(self):
        a, z, k5, z5 = self.a, self.z, self.k5, self.z5
        # an algorithm 13 zone whose SOA signature expired, a stale DS for
        # an algorithm 5 key: publishing the algorithm 13 DS leaves it bogus
        obs = self.both((a, z), (a,), (z,), expired=(z,))
        checks, verdict, _ = run(
            obs,
            parent_ds=[ds_for(k5)],
            keys=[provider_key(a, 'active'), provider_key(z, 'active')],
        )
        self.assertEqual('broken', verdict['status'])
        details = _all_details(checks)
        self.assertNotIn(f'ublish {ds_for(a).to_rdata_text()}', details)
        self.assertIn('SOA record has no valid signature', details)
        self.assertIn(
            'would leave the SOA record without a valid signature',
            checks['proposed-ds']['detail'],
        )
        self.assertEqual([], verdict['publishable_ds'])

        # DNSKEY signed with algorithms 5 and 13, the SOA only with 5, the
        # parent has the algorithm 5 key's DS and a stale SHA-384 one: an
        # algorithm 13 DS would leave validators that treat 5 as unsupported
        # without an SOA signature they accept
        obs = self.both((a, z, k5, z5), (a, k5), (z5,))
        tag = ds_for(k5).key_tag
        stale = DsValue(DsValue.from_rdata_text(f'{tag} 5 4 {"ab" * 48}'))
        checks, verdict, _ = run(obs, parent_ds=[ds_for(k5), stale])
        details = _all_details(checks)
        self.assertNotIn(f'ublish {ds_for(a).to_rdata_text()}', details)
        self.assertNotIn(f'ublish {ds_for(a, 4).to_rdata_text()}', details)
        self.assertEqual('insecure', verdict['status'])

    def test_unverified_signer_not_certified(self):
        # both serve and sign with a and b, the parent has a's DS, the
        # provider offers b too, whose signature can't be checked: b's DS
        # isn't certified, the check couldn't be made
        a, b, z = self.a, self.b, self.z
        obs = self.both((a, b, z), (a, b), (z,))
        b_tag = ds_for(b).key_tag
        real = dnssec_verify._validate

        def validate(dnssec, rrset_, rrsig, keys_, now):
            if rrsig.key_tag == b_tag:
                return 'unsupported'
            return real(dnssec, rrset_, rrsig, keys_, now)

        with patch('octodns.dnssec_verify._validate', validate):
            checks, verdict, _ = run(
                obs,
                parent_ds=[ds_for(a)],
                keys=[
                    provider_key(a, 'active'),
                    provider_key(b, 'active'),
                    provider_key(z, 'active'),
                ],
                signing=True,
                configured=True,
                enabled=True,
            )
        self.assertIs(False, verdict['ds_checked'])
        self.assertEqual([ds_for(a).to_rdata_text()], verdict['publishable_ds'])
        check = checks['proposed-ds']
        self.assertEqual('warning', check['status'])
        self.assertIn('couldn\'t be checked', check['detail'])
        self.assertIn(f'key tag {b_tag}', check['detail'])

    def test_unsigned_server_not_certified(self):
        # ns2 answers unsigned: no new DS is certified, with a DS at the
        # parent too, and no change is advised
        obs = observed(server(), unsigned(name=NS[1], address='10.3.0.2'))
        for parent_ds in ([ZSK_DS], [OTHER_DS]):
            checks, verdict, _ = run(
                obs,
                parent_ds=parent_ds,
                keys=keys(),
                signing=True,
                configured=True,
                enabled=True,
            )
            self.assertIsNone(verdict['publish_ds'])
            self.assertEqual([], verdict['publishable_ds'])
            self.assertIs(True, verdict['ds_checked'])
            self.assertIn(
                'can\'t vouch for the unsigned zone ns2.signed.tests.',
                checks['proposed-ds']['detail'],
            )
            details = _all_details(checks)
            self.assertNotIn(f'ublish {KSK_DS.to_rdata_text()}', details)
        self.assertIn(
            'Some nameservers serve the zone unsigned, no DS record works',
            checks['chain']['detail'],
        )

    def test_one_change_per_report(self):
        # a, b and c at the parent, served everywhere, b and c sign the
        # DNSKEY records, b the SOA; the provider has a active, b retired and
        # doesn't report c: removing b or c is each fine alone, not both.
        # Its active key a doesn't sign, so that's described, no change
        a, b, c = self.a, self.b, self.c
        obs = self.both((a, b, c), (b, c), (b,))
        parent_ds = [ds_for(a), ds_for(b), ds_for(c)]
        checks, verdict, listed = run(
            obs,
            parent_ds=parent_ds,
            keys=[provider_key(a, 'active'), provider_key(b, 'retired')],
        )
        self.assertEqual([], _changes_advised(listed))
        self.assertIn(
            'the provider\'s key list and what the nameservers serve and sign '
            'with don\'t line up',
            _all_details(checks),
        )

    def test_retired_key_not_added(self):
        a, b, c, z = self.a, self.b, self.c, self.z
        obs = self.both((a, b, z), (a, b), (z,))
        provider = [
            provider_key(a, 'retired'),
            provider_key(b, 'active'),
            provider_key(z, 'active'),
        ]
        # a stale SHA-384 DS for c next to b's SHA-256 one: no DS for a,
        # which the provider is retiring
        checks, _, _ = run(
            obs, parent_ds=[ds_for(b), ds_for(c, 4)], keys=provider
        )
        details = _all_details(checks)
        for digest_type in (2, 4):
            self.assertNotIn(
                f'ublish {ds_for(a, digest_type).to_rdata_text()}', details
            )
        # c's leads nowhere, it's removed
        self.assertIn(
            f'Remove {ds_for(c, 4).to_rdata_text()} at the parent.', details
        )
        # a's SHA-1 DS: not replaced with a SHA-256 one for a
        checks, _, _ = run(
            obs, parent_ds=[sha1_ds(a), ds_for(b)], keys=provider
        )
        detail = checks['parent-ds-digest']['detail']
        self.assertNotIn(ds_for(a).to_rdata_text(), detail)
        self.assertIn(f'Remove {sha1_ds(a).to_rdata_text()}', detail)
        # without the provider's keys it's held back as it would make
        # validators ignore a's SHA-1 DS, which can't be shown unneeded
        # the same when the incoming key is served but doesn't sign yet. No
        # DS to publish is named, for either key: a stronger one for the
        # incoming key would be the only one some validators use
        waiting = self.both((a, b, z), (a,), (z,))
        for obs_ in (obs, waiting):
            checks, verdict, _ = run(obs_, parent_ds=[sha1_ds(a)], keys=[])
            self.assertIn(
                'Adding a DS record with a stronger digest type would stop '
                f'validators using {sha1_ds(a).to_rdata_text()}',
                checks['parent-ds-digest']['detail'],
            )
            details = _all_details(checks)
            self.assertNotIn('ublish a DS', details)
            for key in (a, b):
                for digest_type in (2, 4):
                    self.assertNotIn(
                        ds_for(key, digest_type).to_rdata_text(), details
                    )
            self.assertIsNone(verdict['planned_ds'])

    def test_unproven_reasons(self):
        # why nothing's proven: the nameservers serve it unsigned, none
        # answered
        for obs, text in (
            (
                unsigned_observed(),
                'The nameservers that answered serve the zone ' 'unsigned',
            ),
            (
                observed(
                    server(status='no-answer', error='timeout'),
                    ns2(status='no-answer', error='timeout'),
                ),
                'No nameserver answered enough to tell',
            ),
        ):
            checks, _, _ = run(obs, parent_ds=[OTHER_DS], keys=keys())
            self.assertIn(text, checks['parent-ds-keys']['detail'])
            self.assertNotIn('cryptography', checks['parent-ds-keys']['detail'])

    def test_mid_rollover_sha1_algorithm_ds(self):
        # signed with algorithms 13 and 5, the parent only has the algorithm
        # 5 key's DS: the next step is the algorithm 13 key's DS
        a, z, k5, z5 = self.a, self.z, self.k5, self.z5
        obs = self.both((a, z, k5, z5), (a, k5), (z, z5))
        for provider in (
            [
                provider_key(a, 'active'),
                provider_key(k5, 'active'),
                provider_key(z, 'active'),
                provider_key(z5, 'active'),
            ],
            None,
        ):
            checks, verdict, _ = run(obs, parent_ds=[ds_for(k5)], keys=provider)
            check = checks['signature-algorithm']
            self.assertEqual('warning', check['status'])
            self.assertEqual(
                'The parent\'s only DS records validators can use are for '
                'keys using a SHA-1 signing algorithm, which current guidance '
                'has validators treat as unsupported',
                check['summary'],
            )
            self.assertIn(
                f'Next step: publish {ds_for(a).to_rdata_text()}',
                check['detail'],
            )
            self.assertEqual('insecure', verdict['status'])
            self.assertIn(
                'change the DS records as the signature-algorithm check says',
                verdict['summary'],
            )

    def test_stale_without_claiming_it_validates(self):
        # a's DS and a stale one, the SOA's only signed with algorithm 5:
        # bogus for validators that treat it as unsupported, so the stale
        # DS warning doesn't say the zone validates
        a, z5 = self.a, self.z5
        obs = self.both((a, z5), (a,), (z5,))
        checks, verdict, _ = run(obs, parent_ds=[ds_for(a), OTHER_DS])
        self.assertEqual('problem', checks['signature-algorithm']['status'])
        detail = checks['chain']['detail']
        self.assertIn('Another DS leads to a key that signs them, but', detail)
        self.assertNotIn('so the zone validates', detail)

    def test_unsupported_algorithm_ds_with_provider_keys(self):
        # the parent's only DS is for algorithm 250 on a healthy algorithm 13
        # zone: validators disregard it, insecure, not bogus
        unknown = DsValue(DsValue.from_rdata_text(f'64661 250 2 {"ab" * 32}'))
        checks, verdict, _ = run(parent_ds=[unknown], keys=keys())
        check = checks['parent-ds-keys']
        self.assertEqual('warning', check['status'])
        self.assertNotIn('bogus', check['detail'])
        self.assertEqual('insecure', verdict['status'])
        # the provider's DS is what's next, in the chain check and here
        self.assertIn(
            f'Next step: publish {KSK_DS.to_rdata_text()}',
            checks['chain']['detail'],
        )
        self.assertIn(
            'change the DS records as the chain check says', verdict['summary']
        )


@needs_cryptography
class TestEvaluateNarrowAdvice(TestCase):
    # a specific DS change is only given when every server serves the zone
    # signed, they agree, nothing that counts is unverified, and it's
    # removing DS records or a single-key rollover or repair; otherwise the
    # report describes and says why not to change them yet

    @classmethod
    def setUpClass(cls):
        cls.a, cls.b, cls.c = make_key(), make_key(), make_key()
        cls.z = make_key(flags=256)
        cls.k5, cls.z5 = make_key(5), make_key(5, flags=256)
        cls.k8, cls.z8 = make_key(8), make_key(8, flags=256)
        cls.k8b = make_key(8)

    def both(self, *args, **kwargs):
        kwargs_ = signed_by(*args, **kwargs)
        return observed(server(**kwargs_), ns2(**kwargs_))

    def advised(self, listed):
        return {
            (adds, removes) for _, adds, removes in _changes_advised(listed)
        }

    def unsupported(self, *keys_):
        # dnspython can't check these keys' signatures here
        tags = {ds_for(key_).key_tag for key_ in keys_}
        real = dnssec_verify._validate

        def validate(dnssec, rrset_, rrsig, keys_, now):
            if rrsig.key_tag in tags:
                return 'unsupported'
            return real(dnssec, rrset_, rrsig, keys_, now)

        return patch('octodns.dnssec_verify._validate', validate)

    def configured(self, obs, **kwargs):
        kwargs.setdefault('signing', True)
        kwargs.setdefault('configured', True)
        kwargs.setdefault('enabled', True)
        return run(obs, **kwargs)

    def test_unverified_anchor_kept(self):
        # signed with algorithms 5 and 13, DS records for both, the provider
        # leaves out the algorithm 13 key or retires it, whose signature
        # can't be checked here: its DS isn't removed, it may well work
        a, z, k5, z5 = self.a, self.z, self.k5, self.z5
        obs = self.both((a, z, k5, z5), (a, k5), (z, z5))
        for provider in (
            [provider_key(k5, 'active'), provider_key(z5, 'active')],
            [
                provider_key(a, 'retired'),
                provider_key(k5, 'active'),
                provider_key(z5, 'active'),
            ],
        ):
            with self.unsupported(a):
                checks, verdict, listed = self.configured(
                    obs, parent_ds=[ds_for(a), ds_for(k5)], keys=provider
                )
            self.assertEqual('unverified', verdict['status'])
            self.assertEqual([], _changes_advised(listed))
            self.assertIn('can\'t check', _all_details(checks))

    def test_no_change_needing_two_new_ds(self):
        # ns1 signs with a and c, ns2 with b and c, the parent only has c's
        # SHA-1 DS: publishing a or b first would break the other server
        a, b, c, z = self.a, self.b, self.c, self.z
        obs = observed(
            server(**signed_by((a, b, c, z), (a, c), (z,))),
            ns2(**signed_by((a, b, c, z), (b, c), (z,))),
        )
        checks, _, listed = self.configured(
            obs,
            parent_ds=[sha1_ds(c)],
            keys=[
                provider_key(a, 'active'),
                provider_key(b, 'active'),
                provider_key(c, 'retired'),
            ],
        )
        self.assertEqual([], _changes_advised(listed))
        self.assertIn(
            'Don\'t change the DS records at the parent until they agree',
            checks['parent-ds-digest']['detail'],
        )

    def test_no_joint_pair(self):
        # a stale DS, ns1 signs with a, ns2 with b: it'd take both new DS
        # records at once, that's said, and proposed-ds agrees
        a, b, z = self.a, self.b, self.z
        obs = observed(
            server(**signed_by((a, z), (a,), (z,))),
            ns2(**signed_by((b, z), (b,), (z,))),
        )
        checks, verdict, listed = self.configured(
            obs,
            parent_ds=[OTHER_DS],
            keys=[provider_key(a, 'active'), provider_key(b, 'active')],
        )
        self.assertEqual('broken', verdict['status'])
        self.assertEqual([], _changes_advised(listed))
        self.assertIn(
            'this needs more than one DS change at once',
            checks['chain']['detail'],
        )
        self.assertIn(
            'Keep the DS records at the parent as they are',
            checks['proposed-ds']['detail'],
        )

    def test_rollover_step_guarded(self):
        # signed with algorithms 13 and 5, only the algorithm 5 DS
        a, z, k5, z5 = self.a, self.z, self.k5, self.z5
        obs = self.both((a, z, k5, z5), (a, k5), (z, z5))
        provider = [
            provider_key(a, 'active'),
            provider_key(k5, 'active'),
            provider_key(z, 'active'),
            provider_key(z5, 'active'),
        ]
        # signing's being turned off: nothing's published, the config check
        # says to remove the DS
        checks, verdict, listed = self.configured(
            obs, parent_ds=[ds_for(k5)], keys=provider, enabled=False
        )
        self.assertEqual([], _changes_advised(listed))
        self.assertIn(
            'dnssec.enabled is false, so signing is being turned off',
            checks['signature-algorithm']['detail'],
        )
        self.assertIn('Remove', checks['config']['detail'])
        # a change in progress: wait, in the check and the verdict
        checks, verdict, listed = self.configured(
            obs, parent_ds=[ds_for(k5)], keys=provider, in_progress=True
        )
        self.assertEqual([], _changes_advised(listed))
        self.assertIn(
            'The provider is still applying a DNSSEC change',
            checks['signature-algorithm']['detail'],
        )
        self.assertNotIn('change the DS records', verdict['summary'])
        # the provider leaves out the algorithm 13 key: no change, and the
        # verdict doesn't say there is one, nor to move algorithm
        checks, verdict, listed = self.configured(
            obs, parent_ds=[ds_for(k5)], keys=provider[1:]
        )
        self.assertEqual([], _changes_advised(listed))
        self.assertNotIn('change the DS records', verdict['summary'])
        self.assertNotIn('move the zone', verdict['summary'])
        self.assertIn('See the signature-algorithm check', verdict['summary'])
        self.assertNotIn(
            'move the zone', checks['signature-algorithm']['detail']
        )

    def test_unchecked_at_parent(self):
        # the provider and the parent both have a's DS, whose signature
        # can't be checked here: nothing counts as checked, with or without
        # a checked second key b
        a, b, z = self.a, self.b, self.z
        for served, provider in (
            ((a, z), [provider_key(a, 'active'), provider_key(z, 'active')]),
            (
                (a, b, z),
                [
                    provider_key(a, 'active'),
                    provider_key(b, 'active'),
                    provider_key(z, 'active'),
                ],
            ),
        ):
            obs = self.both(served, served[:-1], (z,))
            with self.unsupported(a):
                checks, verdict, _ = self.configured(
                    obs, parent_ds=[ds_for(a)], keys=provider
                )
            self.assertIs(False, verdict['ds_checked'])
            self.assertEqual(
                [ds_for(a).to_rdata_text()], verdict['publishable_ds']
            )
            check = checks['proposed-ds']
            self.assertEqual('warning', check['status'])
            self.assertIn(f'key tag {ds_for(a).key_tag}', check['detail'])

    def test_rollover_in_the_middle(self):
        a, b, z = self.a, self.b, self.z
        provider = [
            provider_key(a, 'retired'),
            provider_key(b, 'active'),
            provider_key(z, 'active'),
        ]
        # both sign, only a's DS: publish b's, then remove a's
        checks, verdict, _ = self.configured(
            self.both((a, b, z), (a, b), (z,)),
            parent_ds=[ds_for(a)],
            keys=provider,
        )
        self.assertEqual('secure', verdict['status'])
        detail = checks['parent-ds-key-state']['detail']
        self.assertIn(
            f'Publish {ds_for(b).to_rdata_text()} (key tag '
            f'{ds_for(b).key_tag}) at the parent, then remove '
            f'{ds_for(a).to_rdata_text()} once the new one is there.',
            detail,
        )
        self.assertNotIn('disagree', detail)
        # only a signs so far: keep as they are, nothing disagrees
        checks, verdict, listed = self.configured(
            self.both((a, b, z), (a,), (z,)),
            parent_ds=[ds_for(a)],
            keys=provider,
        )
        self.assertEqual([], _changes_advised(listed))
        detail = checks['parent-ds-key-state']['detail']
        self.assertIn('doesn\'t sign the zone\'s keys yet, so keep', detail)
        self.assertNotIn('disagree', detail)

    def test_no_ds_for_a_zone_signing_key(self):
        # a's DS at the parent, the DNSKEY records only signed by the ZSK: no
        # DS for the ZSK, it'd go dead at its next roll
        a, z = self.a, self.z
        obs = self.both((a, z), (z,), (z,))
        for provider in (
            [provider_key(a, 'active'), provider_key(z, 'active')],
            None,
        ):
            checks, verdict, listed = run(
                obs, parent_ds=[ds_for(a)], keys=provider
            )
            self.assertEqual('broken', verdict['status'])
            self.assertEqual([], _changes_advised(listed))

    def test_prepublished_removal_caveat(self):
        # a DS for a key that isn't served yet: without the provider's keys
        # removing it comes with the rollover caveat, with them, when it
        # says the key's published, it's left
        a, b, z = self.a, self.b, self.z
        obs = self.both((a, z), (a,), (z,))
        checks, _, _ = run(obs, parent_ds=[ds_for(a), ds_for(b)])
        self.assertIn(
            f'Remove {ds_for(b).to_rdata_text()} at the parent unless a key '
            'rollover that needs it is under way.',
            checks['chain']['detail'],
        )
        checks, _, listed = self.configured(
            obs,
            parent_ds=[ds_for(a), ds_for(b)],
            keys=[
                provider_key(a, 'active'),
                provider_key(b, 'published'),
                provider_key(z, 'active'),
            ],
        )
        self.assertEqual([], _changes_advised(listed))

    def test_ordinary_flows(self):
        a, b, z = self.a, self.b, self.z
        # a KSK rollover, step by step, the provider has a then b
        steps = (
            # b pre-published: nothing to do
            ((a, b, z), (a,), [ds_for(a)], ('active', 'published'), None),
            # both sign, a retired: publish b's, then remove a's
            (
                (a, b, z),
                (a, b),
                [ds_for(a)],
                ('retired', 'active'),
                ((ds_for(b),), (ds_for(a),)),
            ),
            # DS records for both, a retired: remove a's
            (
                (a, b, z),
                (a, b),
                [ds_for(a), ds_for(b)],
                ('retired', 'active'),
                ((), (ds_for(a),)),
            ),
            # a gone: remove its DS
            (
                (b, z),
                (b,),
                [ds_for(a), ds_for(b)],
                (None, 'active'),
                ((), (ds_for(a),)),
            ),
        )
        for served, signers, parent_ds, (state_a, state_b), want in steps:
            provider = [provider_key(z, 'active')]
            if state_a:
                provider.append(provider_key(a, state_a))
            provider.append(provider_key(b, state_b))
            checks, verdict, listed = self.configured(
                self.both(served, signers, (z,)),
                parent_ds=parent_ds,
                keys=provider,
            )
            self.assertEqual('secure', verdict['status'])
            advised = {
                (adds, removes) for _, adds, removes in _changes_advised(listed)
            }
            if want is None:
                self.assertEqual(set(), advised)
            else:
                self.assertEqual(
                    {
                        (
                            tuple(ds.to_rdata_text() for ds in want[0]),
                            tuple(ds.to_rdata_text() for ds in want[1]),
                        )
                    },
                    advised,
                )
        # secure with a KSK and ZSK, a CSK, hidden keys and a provider that
        # only reports its KSK: nothing to change
        for served, signers, soa, provider in (
            (
                (a, z),
                (a,),
                (z,),
                [provider_key(a, 'active'), provider_key(z, 'active')],
            ),
            ((a,), (a,), (a,), [provider_key(a, 'active')]),
            ((a, z), (a,), (z,), []),
            ((a, z), (a,), (z,), [provider_key(a, 'active')]),
        ):
            checks, verdict, listed = self.configured(
                self.both(served, signers, soa),
                parent_ds=[ds_for(a)],
                keys=provider,
            )
            self.assertEqual('secure', verdict['status'], provider)
            self.assertEqual([], _changes_advised(listed))
        # enabling: no DS yet, publish it
        checks, verdict, _ = self.configured(
            self.both((a, z), (a,), (z,)),
            parent_ds=[],
            keys=[provider_key(a, 'active'), provider_key(z, 'active')],
        )
        self.assertIs(True, verdict['publish_ds'])
        self.assertEqual([ds_for(a).to_rdata_text()], verdict['publishable_ds'])
        # disabling with the DS still there: remove it, the config check says
        checks, verdict, _ = self.configured(
            self.both((a, z), (a,), (z,)),
            parent_ds=[ds_for(a)],
            keys=[provider_key(a, 'active'), provider_key(z, 'active')],
            enabled=False,
        )
        self.assertIn('Remove it at the parent', checks['config']['detail'])

    def test_no_change_while_bogus(self):
        # the SOA's signature has expired, so the zone's bogus whatever the
        # DS records: removing the stale one changes nothing, it isn't given
        a, b, z = self.a, self.b, self.z
        checks, verdict, listed = run(
            self.both((a, z), (a,), (z,), expired=(z,)),
            parent_ds=[ds_for(a), ds_for(b)],
        )
        self.assertEqual('broken', verdict['status'])
        self.assertEqual([], _changes_advised(listed))

    def test_provider_ds_only_other_digest(self):
        # the provider only reports b by its SHA-384 DS: the served key
        # still matches it, publish b's DS then remove the stale one
        b, z = self.b, self.z
        checks, verdict, listed = self.configured(
            self.both((b, z), (b,), (z,)),
            parent_ds=[OTHER_DS],
            keys=[ds_only_key(b), provider_key(z, 'active')],
        )
        self.assertEqual(
            {((ds_for(b, 4).to_rdata_text(),), (OTHER_DS.to_rdata_text(),))},
            self.advised(listed),
        )
        self.assertNotIn('way out', checks['chain']['detail'])
        self.assertNotIn('line up', _all_details(checks))

    def test_provider_key_without_state(self):
        # a key reported without a state is one in use, see BaseProvider
        a, z = self.a, self.z
        checks, verdict, listed = self.configured(
            self.both((a, z), (a,), (z,)),
            parent_ds=[OTHER_DS],
            keys=[provider_key(a, None), provider_key(z, None)],
        )
        self.assertEqual(
            {((ds_for(a).to_rdata_text(),), (OTHER_DS.to_rdata_text(),))},
            self.advised(listed),
        )

    def test_caveat_on_combined_step(self):
        # without the provider's keys b's DS may be pre-published for a
        # rollover, removing it after publishing a's carries the caveat
        a, b, z = self.a, self.b, self.z
        checks, _, _ = run(self.both((a, z), (a,), (z,)), parent_ds=[ds_for(b)])
        self.assertIn(
            f'Publish {ds_for(a).to_rdata_text()} (key tag '
            f'{ds_for(a).key_tag}) at the parent, then remove '
            f'{ds_for(b).to_rdata_text()} once the new one is there unless a '
            'key rollover that needs it is under way.',
            checks['chain']['detail'],
        )
        # with them it's left out
        checks, _, _ = self.configured(
            self.both((a, z), (a,), (z,)),
            parent_ds=[ds_for(b)],
            keys=[provider_key(a, 'active'), provider_key(z, 'active')],
        )
        self.assertIn(
            f'then remove {ds_for(b).to_rdata_text()} once the new one is '
            'there.',
            checks['chain']['detail'],
        )

    def test_conditional_removals(self):
        # without the provider's keys a removal is only made if no rollover
        # needs the DS, so the parent's DS RRset after the step keeps it
        a, b, z = self.a, self.b, self.z

        def texts(dss):
            return [ds.to_rdata_text() for ds in dss]

        def values(texts_):
            return [DsValue(DsValue.from_rdata_text(t)) for t in texts_]

        def secure(ds_set, obs):
            return all(
                result == 'secure'
                for results in _oracle(ds_set, obs).values()
                for result in results
            )

        now = self.both((a, z), (a,), (z,))
        # after the scheduled switch to b
        switched = self.both((b, z), (b,), (z,))
        for keys in (None, []):
            # b's DS placed ahead of a switch to it
            _, verdict, _ = self.configured(
                now, parent_ds=[ds_for(a), ds_for(b)], keys=keys
            )
            self.assertEqual(
                texts([ds_for(a), ds_for(b)]), verdict['planned_ds']
            )
            self.assertEqual([], verdict['planned_removals'])
            self.assertEqual(
                texts([ds_for(b)]), verdict['conditional_removals']
            )
            planned = values(verdict['planned_ds'])
            self.assertTrue(secure(planned, now))
            self.assertTrue(secure(planned, switched))
            # had b's been left out the switch would break the zone
            self.assertFalse(secure([ds_for(a)], switched))
            # the two-step change, a's added, b's removal conditional
            _, verdict, _ = self.configured(
                now, parent_ds=[ds_for(b)], keys=keys
            )
            self.assertEqual(
                texts([ds_for(b), ds_for(a)]), verdict['planned_ds']
            )
            self.assertEqual([], verdict['planned_removals'])
            self.assertEqual(
                texts([ds_for(b)]), verdict['conditional_removals']
            )
            planned = values(verdict['planned_ds'])
            self.assertTrue(secure(planned, now))
            self.assertTrue(secure(planned, switched))
        # SHA-1 DS records for a and b: adding a SHA-256 one for a would make
        # validators ignore both, leaving nothing for b after the switch, so
        # it isn't added, b's removal stays conditional and the record is the
        # parent's
        displaced = [sha1_ds(a), sha1_ds(b)]
        for keys in (None, []):
            _, verdict, listed = self.configured(
                now, parent_ds=displaced, keys=keys
            )
            self.assertEqual(texts(displaced), verdict['planned_ds'])
            self.assertEqual(
                texts([sha1_ds(b)]), verdict['conditional_removals']
            )
            self.assertEqual([], verdict['publishable_ds'])
            self.assertEqual(
                {()}, {adds for _, adds, _ in _changes_advised(listed)}
            )
            # with only a's SHA-1 DS there's no change, with why
            checks, verdict, listed = self.configured(
                now, parent_ds=[sha1_ds(a)], keys=keys
            )
            self.assertIsNone(verdict['planned_ds'])
            self.assertEqual([], verdict['publishable_ds'])
            self.assertEqual([], _changes_advised(listed))
            self.assertIn(
                'Adding a DS record with a stronger digest type would stop '
                f'validators using {sha1_ds(a).to_rdata_text()}, which a key '
                'rollover may still need',
                _all_details(checks),
            )
            for obs in (now, switched):
                self.assertTrue(
                    _no_worse(_oracle(displaced, obs), _oracle(displaced, obs))
                )
            # what adding a's SHA-256 DS would have done
            self.assertFalse(
                _no_worse(
                    _oracle(displaced, switched),
                    _oracle(displaced + [ds_for(a)], switched),
                )
            )
        # with the provider's keys the removals are made
        provider = [provider_key(a, 'active'), provider_key(z, 'active')]
        _, verdict, _ = self.configured(now, parent_ds=displaced, keys=provider)
        self.assertIsNotNone(verdict['planned_ds'])
        _, verdict, _ = self.configured(
            now, parent_ds=[ds_for(a), ds_for(b)], keys=provider
        )
        self.assertEqual(texts([ds_for(a)]), verdict['planned_ds'])
        self.assertEqual([], verdict['planned_removals'])
        self.assertEqual([], verdict['conditional_removals'])
        _, verdict, _ = self.configured(
            now, parent_ds=[ds_for(b)], keys=provider
        )
        self.assertEqual(texts([ds_for(b), ds_for(a)]), verdict['planned_ds'])
        self.assertEqual(texts([ds_for(b)]), verdict['planned_removals'])
        self.assertEqual([], verdict['conditional_removals'])

    def test_expired_soa_with_stale_ds(self):
        # the keys line up, the SOA's signature has expired and the parent's
        # DS is stale: that's the SOA, not keys disagreeing
        a, b, z = self.a, self.b, self.z
        checks, _, listed = self.configured(
            self.both((a, z), (a,), (z,), expired=(z,)),
            parent_ds=[ds_for(b)],
            keys=[provider_key(a, 'active'), provider_key(z, 'active')],
        )
        self.assertEqual(set(), self.advised(listed))
        details = _all_details(checks)
        self.assertIn(
            'SOA record has no valid signature', checks['chain']['detail']
        )
        self.assertNotIn('line up', details)
        self.assertNotIn('until they agree', details)

    def test_only_zsk_signs_keys(self):
        # the KSK is served, only the ZSK signs the DNSKEY records
        a, z = self.a, self.z
        checks, _, listed = self.configured(
            self.both((a, z), (z,), (z,)),
            parent_ds=[ds_for(a)],
            keys=[provider_key(a, 'active'), provider_key(z, 'active')],
        )
        self.assertEqual(set(), self.advised(listed))
        detail = checks['chain']['detail']
        self.assertIn(
            'the key signing key doesn\'t sign the zone\'s DNSKEY records',
            detail,
        )
        self.assertIn('contact the provider', detail)
        self.assertNotIn('line up', _all_details(checks))

    def test_key_state_while_propagating(self):
        # a retired, b active, b on ns1 and not yet on ns2, a DS for a
        a, b, z = self.a, self.b, self.z
        obs = observed(
            server(**signed_by((a, b, z), (a, b), (z,))),
            ns2(**signed_by((a, z), (a,), (z,))),
        )
        checks, _, listed = self.configured(
            obs,
            parent_ds=[ds_for(a)],
            keys=[
                provider_key(a, 'retired'),
                provider_key(b, 'active'),
                provider_key(z, 'active'),
            ],
        )
        self.assertEqual(set(), self.advised(listed))
        detail = checks['parent-ds-key-state']['detail']
        self.assertIn('a key change may still be reaching them', detail)
        self.assertNotIn('API may lag', detail)

    def test_prepublished_ds_described(self):
        # a DS for a key the provider has pre-published isn't left over
        a, b, z = self.a, self.b, self.z
        checks, _, listed = self.configured(
            self.both((a, z), (a,), (z,)),
            parent_ds=[ds_for(a), ds_for(b)],
            keys=[
                provider_key(a, 'active'),
                provider_key(b, 'published'),
                provider_key(z, 'active'),
            ],
        )
        self.assertEqual(set(), self.advised(listed))
        detail = checks['chain']['detail']
        self.assertIn(
            f'{ds_for(b).to_rdata_text()} is for a key the provider has '
            'pre-published for a rollover, leave it at the parent.',
            detail,
        )
        self.assertNotIn('left over', detail)

    def test_lagging_nameserver_way_out(self):
        # the DS was swapped to b before b reached ns1: bogus there, wait,
        # and if it lasts contact the provider, removing the DS is the way
        # out
        a, b, z = self.a, self.b, self.z
        obs = observed(
            server(**signed_by((a, z), (a,), (z,))),
            ns2(**signed_by((a, b, z), (a, b), (z,))),
        )
        provider = [
            provider_key(a, 'active'),
            provider_key(b, 'active'),
            provider_key(z, 'active'),
        ]
        checks, _, listed = self.configured(
            obs, parent_ds=[ds_for(b)], keys=provider
        )
        self.assertEqual(set(), self.advised(listed))
        detail = checks['chain']['detail']
        self.assertIn('normal for a short while after a key change', detail)
        self.assertIn('if it lasts, contact the provider', detail)
        self.assertIn('removing the DS at the parent is the way out', detail)
        # while the provider's applying a change it's to wait, the way out
        # still said
        checks, _, _ = self.configured(
            obs, parent_ds=[ds_for(b)], keys=provider, in_progress=True
        )
        detail = checks['chain']['detail']
        self.assertIn('The provider is still applying a DNSSEC change', detail)
        self.assertIn('removing the DS at the parent is the way out', detail)

    def test_algorithm_rollover(self):
        # from algorithm 8 to 13, the parent has the algorithm 8 DS, which
        # the provider's retired
        a, z, k8, z8 = self.a, self.z, self.k8, self.z8
        provider = [
            provider_key(k8, 'retired'),
            provider_key(z8, 'active'),
            provider_key(a, 'active'),
            provider_key(z, 'active'),
        ]
        # everything's signed with both: publish 13's, then remove 8's
        checks, verdict, listed = self.configured(
            self.both((k8, z8, a, z), (k8, a), (z8, z)),
            parent_ds=[ds_for(k8)],
            keys=provider,
        )
        self.assertEqual(
            {((ds_for(a).to_rdata_text(),), (ds_for(k8).to_rdata_text(),))},
            self.advised(listed),
        )
        self.assertIn(ds_for(a).to_rdata_text(), verdict['publishable_ds'])
        # the 13 KSK signs the keys, the SOA's only signed with 8: wait
        checks, verdict, listed = self.configured(
            self.both((k8, z8, a, z), (k8, a), (z8,)),
            parent_ds=[ds_for(k8)],
            keys=provider,
        )
        self.assertEqual(set(), self.advised(listed))
        self.assertNotIn(ds_for(a).to_rdata_text(), verdict['publishable_ds'])
        self.assertIn(
            'the zone\'s records aren\'t signed with algorithm 13 yet',
            checks['parent-ds-key-state']['detail'],
        )
        self.assertIn(
            'aren\'t signed with algorithm 13 yet',
            checks['proposed-ds']['detail'],
        )
        # with an obsolete DS of a digest type validators can't use too: it
        # doesn't count as an algorithm 13 DS at the parent, 13's still
        # waits, 8's stays, only the obsolete one goes
        checks, verdict, listed = self.configured(
            self.both((k8, z8, a, z), (k8, a), (z8,)),
            parent_ds=[ds_for(k8), OBSOLETE_DS],
            keys=provider,
        )
        self.assertEqual(
            {((), (OBSOLETE_DS.to_rdata_text(),))}, self.advised(listed)
        )
        self.assertNotIn(ds_for(a).to_rdata_text(), verdict['publishable_ds'])

    def test_provider_ds_uncheckable_digest(self):
        # the provider only reports b by a DS of a digest type that can't
        # be checked: it can't be told b is the served key, nothing's
        # changed
        b, z = self.b, self.z
        tag = ds_for(b).key_tag
        provider = ds_only_key(b)
        provider['ds'] = [
            DsValue(DsValue.from_rdata_text(f'{tag} 13 3 {"cd" * 32}'))
        ]
        checks, _, listed = self.configured(
            self.both((b, z), (b,), (z,)),
            parent_ds=[OTHER_DS],
            keys=[provider, provider_key(z, 'active')],
        )
        self.assertEqual(set(), self.advised(listed))

    def test_dual_algorithm_both_ds(self):
        # signed with algorithms 5 and 13, DS records for both: secure, a
        # further DS for the algorithm 13 key adds nothing, no change
        a, z, k5, z5 = self.a, self.z, self.k5, self.z5
        checks, verdict, listed = self.configured(
            self.both((a, z, k5, z5), (a, k5), (z, z5)),
            parent_ds=[ds_for(a), ds_for(k5)],
            keys=[
                provider_key(a, 'active'),
                provider_key(z, 'active'),
                provider_key(k5, 'active'),
                provider_key(z5, 'active'),
            ],
        )
        self.assertEqual(set(), self.advised(listed))

    def test_prepublished_across_digest_types(self):
        # both serve a and b, only a signs, the parent has SHA-256 DS
        # records for both, the provider only reports b by its SHA-384 DS:
        # the served key links them, b's DS is pre-published, not removed
        a, b, z = self.a, self.b, self.z
        obs = self.both((a, b, z), (a,), (z,))
        provider = [
            provider_key(a, 'active'),
            ds_only_key(b, 'published'),
            provider_key(z, 'active'),
        ]
        checks, _, listed = self.configured(
            obs, parent_ds=[ds_for(a), ds_for(b)], keys=provider
        )
        self.assertEqual(set(), self.advised(listed))
        detail = checks['chain']['detail']
        self.assertIn(
            f'{ds_for(b).to_rdata_text()} is for a key the provider has '
            'pre-published for a rollover',
            detail,
        )
        self.assertNotIn('left over', detail)
        self.assertNotIn('line up', _all_details(checks))
        # retired, its DS goes
        provider[1] = ds_only_key(b, 'retired')
        checks, _, listed = self.configured(
            obs, parent_ds=[ds_for(a), ds_for(b)], keys=provider
        )
        self.assertEqual(
            {((), (ds_for(b).to_rdata_text(),))}, self.advised(listed)
        )
        # b isn't served, its DS can't be linked to the provider's SHA-384
        # one, it may be b's: it isn't removed
        provider[1] = ds_only_key(b, 'published')
        checks, _, listed = self.configured(
            self.both((a, z), (a,), (z,)),
            parent_ds=[ds_for(a), ds_for(b)],
            keys=provider,
        )
        self.assertEqual(set(), self.advised(listed))
        detail = checks['chain']['detail']
        self.assertNotIn('left over', detail)
        self.assertIn(
            f'{ds_for(b).to_rdata_text()} may be for a key the provider has '
            'pre-published (same key tag and algorithm, the digest can\'t be '
            'compared), leave it at the parent.',
            detail,
        )

    def test_unverified_algorithm_rollover(self):
        # two algorithm 8 KSKs and an algorithm 13 one sign the keys, only
        # the first 8's DS at the parent, both algorithms sign the SOA, 13's
        # signatures can't be checked: nothing counts as checked
        a, z, k8, k8b, z8 = self.a, self.z, self.k8, self.k8b, self.z8
        # all of 13's, or only its SOA signature, the DNSKEY one checks out
        for unsupported in ((a, z), (z,)):
            with self.unsupported(*unsupported):
                checks, verdict, _ = self.configured(
                    self.both((k8, k8b, z8, a, z), (k8, k8b, a), (z8, z)),
                    parent_ds=[ds_for(k8)],
                    keys=[
                        provider_key(k8, 'active'),
                        provider_key(k8b, 'active'),
                        provider_key(z8, 'active'),
                        provider_key(a, 'active'),
                        provider_key(z, 'active'),
                    ],
                )
            self.assertIs(False, verdict['ds_checked'])
            self.assertEqual(
                [ds_for(k8).to_rdata_text()], verdict['publishable_ds']
            )
            self.assertIn(
                'couldn\'t all be checked', checks['proposed-ds']['summary']
            )

    def test_no_valid_dnskey_signature(self):
        # the KSK's signature over the DNSKEY records has expired, the ZSK
        # only signs the SOA: that's said, not that the ZSK signs them
        a, z = self.a, self.z
        obs = self.both((a, z), (a,), (z,), expired=(a,))
        provider = [provider_key(a, 'active'), provider_key(z, 'active')]
        for parent_ds in ([OTHER_DS], [ds_for(a)]):
            checks, _, listed = self.configured(
                obs, parent_ds=parent_ds, keys=provider
            )
            self.assertEqual(set(), self.advised(listed))
            detail = checks['chain']['detail']
            self.assertIn(
                'the DNSKEY records have no valid signature within its '
                'validity period, see the dnskey-signature and '
                'signature-validity checks',
                detail,
            )
            self.assertNotIn('only a zone signing key', detail)

    def test_proposed_ds_waits_for_algorithm(self):
        a, b, z, k8, z8 = self.a, self.b, self.z, self.k8, self.z8
        obs = self.both((k8, z8, a, b, z), (k8, a), (z8,))
        provider = [
            provider_key(k8, 'retired'),
            provider_key(z8, 'active'),
            provider_key(a, 'active'),
            provider_key(z, 'active'),
        ]
        # only the algorithm is in the way
        checks, _, _ = self.configured(
            obs, parent_ds=[ds_for(k8)], keys=provider
        )
        check = checks['proposed-ds']
        self.assertEqual('warning', check['status'])
        self.assertIn(
            'The zone\'s records aren\'t signed with algorithm 13 yet on '
            'every nameserver',
            check['summary'],
        )
        self.assertIn(
            'Keep the DS records at the parent as they are until the '
            'provider signs the zone\'s records with algorithm 13 on every '
            'nameserver',
            check['detail'],
        )
        self.assertNotIn('doesn\'t sign', check['summary'] + check['detail'])
        # and a key that doesn't sign
        checks, _, _ = self.configured(
            obs,
            parent_ds=[ds_for(k8)],
            keys=provider + [provider_key(b, 'active')],
        )
        check = checks['proposed-ds']
        self.assertEqual('warning', check['status'])
        self.assertEqual(
            'Some DS records can\'t be published yet', check['summary']
        )
        self.assertIn('aren\'t signed with algorithm 13 yet', check['detail'])
        self.assertIn('doesn\'t sign the DNSKEY records', check['detail'])
        # with the algorithm 8 key's DS still one to publish
        provider[0] = provider_key(k8, 'active')
        checks, _, _ = self.configured(
            obs, parent_ds=[ds_for(k8)], keys=provider
        )
        check = checks['proposed-ds']
        self.assertEqual('info', check['status'])
        self.assertIn(
            'the zone\'s records aren\'t signed with algorithm 13 yet on '
            'every nameserver',
            check['summary'],
        )
        checks, _, _ = self.configured(
            obs,
            parent_ds=[ds_for(k8)],
            keys=provider + [provider_key(b, 'active')],
        )
        check = checks['proposed-ds']
        self.assertEqual('info', check['status'])
        self.assertIn(
            'some DS records can\'t be published yet', check['summary']
        )

    def test_obsolete_uncheckable_ds(self):
        # a working DS and an obsolete one of a digest type that can't be
        # checked, for another key tag and algorithm: it's no key of the
        # provider's, it's removed
        a, z = self.a, self.z
        obsolete = DsValue(DsValue.from_rdata_text(f'12346 12 3 {"cd" * 32}'))
        provider = [provider_key(a, 'active'), provider_key(z, 'active')]
        obs = self.both((a, z), (a,), (z,))
        checks, _, listed = self.configured(
            obs, parent_ds=[ds_for(a), obsolete], keys=provider
        )
        self.assertEqual(
            {((), (obsolete.to_rdata_text(),))}, self.advised(listed)
        )
        self.assertIn(
            'match no key the provider reports',
            checks['parent-ds-keys']['summary'],
        )
        # with a's key tag and algorithm it can't be told, it's unchecked
        tag = ds_for(a).key_tag
        same = DsValue(DsValue.from_rdata_text(f'{tag} 13 3 {"cd" * 32}'))
        checks, _, _ = self.configured(
            obs, parent_ds=[ds_for(a), same], keys=provider
        )
        self.assertIn(
            'can\'t be checked against the provider\'s keys',
            checks['parent-ds-keys']['summary'],
        )

    def test_only_unusable_ds(self):
        # only an obsolete DS validators can't use, the zone's insecure to
        # them as with no DS: publishing the signing key's DS is the enable
        # flow's step, then the obsolete one goes
        a, z = self.a, self.z
        checks, verdict, listed = self.configured(
            self.both((a, z), (a,), (z,)),
            parent_ds=[OBSOLETE_DS],
            keys=[provider_key(a, 'active'), provider_key(z, 'active')],
        )
        # no DS can be checked, so it's not fully verified
        self.assertEqual('unverified', verdict['status'])
        self.assertIn(ds_for(a).to_rdata_text(), verdict['publishable_ds'])
        self.assertEqual(
            {((ds_for(a).to_rdata_text(),), (OBSOLETE_DS.to_rdata_text(),))},
            self.advised(listed),
        )
        detail = checks['parent-ds-keys']['detail']
        self.assertIn(
            f'{OBSOLETE_DS.to_rdata_text()} uses a digest type validators, '
            'and this check, can\'t use',
            detail,
        )
        self.assertNotIn('key algorithms validators don\'t support', detail)
        # with one for a key algorithm validators don't support, both said
        dsa = DsValue(DsValue.from_rdata_text(f'12347 3 2 {"ab" * 32}'))
        checks, verdict, _ = self.configured(
            self.both((a, z), (a,), (z,)),
            parent_ds=[OBSOLETE_DS, dsa],
            keys=[provider_key(a, 'active'), provider_key(z, 'active')],
        )
        detail = checks['parent-ds-keys']['detail']
        self.assertIn('uses a digest type validators', detail)
        self.assertIn(
            f'{dsa.to_rdata_text()} is for key algorithms validators don\'t '
            'support',
            detail,
        )
        # and the verdict
        self.assertIn(
            'are all for key algorithms validators don\'t support or of a '
            'digest type they can\'t use',
            verdict['summary'],
        )

    def test_unresolved_ds_with_a_mismatch(self):
        # the provider reports a only by its SHA-384 DS, the parent has its
        # SHA-256 one and an obsolete one: with the nameservers timing out
        # a's can't be linked, that's no claim nothing matches, no problem
        a, z = self.a, self.z
        provider = [ds_only_key(a), provider_key(z, 'active')]
        parent_ds = [ds_for(a), OBSOLETE_DS]
        checks, verdict, listed = self.configured(
            observed(
                server(status='no-answer', error='timeout'),
                ns2(status='no-answer', error='timeout'),
            ),
            parent_ds=parent_ds,
            keys=provider,
        )
        self.assertNotEqual('broken', verdict['status'])
        # nothing that makes the command exit with status 1
        self.assertEqual(
            [], [c['id'] for c in listed if c['status'] == 'problem']
        )
        check = checks['parent-ds-keys']
        self.assertEqual('warning', check['status'])
        self.assertIn(
            f'{ds_for(a).to_rdata_text()} can\'t be checked against the '
            'provider\'s keys',
            check['detail'],
        )
        # with them answering it's secure, the obsolete DS goes
        checks, verdict, listed = self.configured(
            self.both((a, z), (a,), (z,)), parent_ds=parent_ds, keys=provider
        )
        self.assertEqual('secure', verdict['status'])
        self.assertEqual(
            {((), (OBSOLETE_DS.to_rdata_text(),))}, self.advised(listed)
        )

    def test_retired_and_unresolved_ds(self):
        # a's retired, b's active, the parent has a's DS and one with b's
        # tag and algorithm of a digest type that can't be checked, the
        # nameservers time out: it may be b's, no problem from key state
        a, b, z = self.a, self.b, self.z
        tag = ds_for(b).key_tag
        maybe = DsValue(DsValue.from_rdata_text(f'{tag} 13 3 {"cd" * 32}'))
        checks, _, listed = self.configured(
            observed(
                server(status='no-answer', error='timeout'),
                ns2(status='no-answer', error='timeout'),
            ),
            parent_ds=[ds_for(a), maybe],
            keys=[
                provider_key(a, 'retired'),
                provider_key(b, 'active'),
                provider_key(z, 'active'),
            ],
        )
        check = checks['parent-ds-key-state']
        self.assertEqual('warning', check['status'])
        # nothing answered, so whether the zone validates isn't known
        self.assertIn(
            'None of the zone\'s nameservers answered with its keys',
            check['detail'],
        )
        # with them answering, serving b, the zone doesn't validate, but
        # the unresolved DS may be b's: still a warning
        checks, verdict, _ = self.configured(
            self.both((b, z), (b,), (z,)),
            parent_ds=[ds_for(a), maybe],
            keys=[
                provider_key(a, 'retired'),
                provider_key(b, 'active'),
                provider_key(z, 'active'),
            ],
        )
        check = checks['parent-ds-key-state']
        self.assertEqual('warning', check['status'])
        self.assertIn('it may point at a key in use', check['detail'])

    def test_retired_and_unresolved_ds_ruled_out(self):
        # the provider reports retired a by its SHA-384 DS alone, active b
        # and z have other tags, the parent has a's SHA-384 and SHA-256 DS
        # records: the SHA-256 one can only be a's
        a, b, z = self.a, self.b, self.z
        provider = [
            ds_only_key(a, 'retired'),
            provider_key(b, 'active'),
            provider_key(z, 'active'),
        ]
        parent_ds = [ds_for(a, 4), ds_for(a)]
        # the nameservers time out: no evidence the zone fails, a warning
        # that still says what the provider's state means
        checks, verdict, listed = self.configured(
            observed(
                server(status='no-answer', error='timeout'),
                ns2(status='no-answer', error='timeout'),
            ),
            parent_ds=parent_ds,
            keys=provider,
        )
        self.assertEqual('unverified', verdict['status'])
        self.assertEqual(
            [], [c['id'] for c in listed if c['status'] == 'problem']
        )
        check = checks['parent-ds-key-state']
        self.assertEqual('warning', check['status'])
        self.assertEqual(
            'The parent\'s DS records only point at keys the provider is '
            'retiring or doesn\'t publish',
            check['summary'],
        )
        self.assertIn(
            'When the provider stops publishing the key the zone becomes',
            check['detail'],
        )
        self.assertNotIn('may point at a key in use', check['detail'])
        # they answer, serving b, the zone doesn't validate: no key in use
        # can be the SHA-256 DS's, a problem
        checks, verdict, _ = self.configured(
            self.both((b, z), (b,), (z,)), parent_ds=parent_ds, keys=provider
        )
        self.assertEqual('broken', verdict['status'])
        check = checks['parent-ds-key-state']
        self.assertEqual('problem', check['status'])
        self.assertNotIn('may point at a key in use', check['detail'])

    def test_no_dnskey_answer_no_problem(self):
        # the provider's key list alone isn't evidence validators fail:
        # with no DNSKEY answer from any nameserver these are warnings
        a, b, z = self.a, self.b, self.z
        down = {
            status: observed(
                server(status=status, error='failed'),
                ns2(status=status, error='failed'),
            )
            for status in ('unreachable', 'no-answer', 'lame')
        }
        down['delegation'] = observed(error='timed out')
        cases = (
            # matching none of the provider's keys
            (
                [OTHER_DS],
                [provider_key(a, 'active'), provider_key(z, 'active')],
            ),
            # only pointing at a key it's retiring
            (
                [ds_for(b)],
                [
                    provider_key(a, 'active'),
                    provider_key(b, 'retired'),
                    provider_key(z, 'active'),
                ],
            ),
        )
        for name, obs in down.items():
            for parent_ds, provider in cases:
                checks, verdict, listed = self.configured(
                    obs, parent_ds=parent_ds, keys=provider
                )
                self.assertEqual('unverified', verdict['status'], name)
                self.assertEqual(
                    [],
                    [c['id'] for c in listed if c['status'] == 'problem'],
                    name,
                )
                self.assertEqual([], _changes_advised(listed), name)
            self.assertEqual(
                'warning', checks['parent-ds-key-state']['status'], name
            )
            checks, _, _ = self.configured(
                obs, parent_ds=cases[0][0], keys=cases[0][1]
            )
            check = checks['parent-ds-keys']
            self.assertEqual('warning', check['status'], name)
            self.assertIn(
                'None of the zone\'s nameservers answered with its keys',
                check['detail'],
            )
        # with one nameserver answering it's evidence, they stay problems
        obs = observed(
            server(**signed_by((a, z), (a,), (z,))),
            ns2(status='no-answer', error='timeout'),
        )
        for (parent_ds, provider), id in zip(
            cases, ('parent-ds-keys', 'parent-ds-key-state')
        ):
            checks, verdict, _ = self.configured(
                obs, parent_ds=parent_ds, keys=provider
            )
            self.assertEqual('broken', verdict['status'])
            self.assertEqual('problem', checks[id]['status'])

    def test_unchecked_nameserver_no_ds_change(self):
        # ns2 wasn't checked, it may rely on DS records the others don't:
        # with a DS at the parent no change is given at all, nothing new is
        # publishable, the planned set is the parent's
        a, z = self.a, self.z
        provider = [provider_key(a, 'active'), provider_key(z, 'active')]
        signed = signed_by((a, z), (a,), (z,))
        new = ds_for(a).to_rdata_text()
        stale = OTHER_DS.to_rdata_text()
        reason = (
            'ns2.signed.tests. wasn\'t checked, it may rely on DS records the '
            'others don\'t'
        )
        for status in ('unreachable', 'no-answer', 'lame'):
            obs = observed(server(**signed), ns2(status=status, error='x'))
            # only a stale DS: broken on ns1, the way out stays
            checks, verdict, listed = self.configured(
                obs, parent_ds=[OTHER_DS], keys=provider
            )
            self.assertEqual([], _changes_advised(listed), status)
            self.assertNotIn(new, verdict['publishable_ds'])
            self.assertIn('wasn\'t checked', verdict['held_ds'][new])
            self.assertIs(True, verdict['ds_checked'])
            self.assertIsNone(verdict['planned_ds'])
            detail = checks['chain']['detail']
            self.assertIn(reason, detail)
            self.assertIn(
                'run --verify again once every nameserver answers', detail
            )
            self.assertIn(
                'removing the DS at the parent is the way out', detail
            )
            self.assertEqual(
                'The DS records to publish wait for every nameserver to answer',
                checks['proposed-ds']['summary'],
            )
            # a good DS and a stale one
            checks, verdict, listed = self.configured(
                obs, parent_ds=[ds_for(a), OTHER_DS], keys=provider
            )
            self.assertEqual([], _changes_advised(listed), status)
            self.assertEqual('secure', verdict['status'])
            self.assertIn(
                'on every nameserver that answered', verdict['summary']
            )
            self.assertIsNone(verdict['planned_ds'])
            for id in ('chain', 'parent-ds-keys'):
                self.assertIn(reason, checks[id]['detail'], id)
            # only an unusable DS
            checks, verdict, listed = self.configured(
                obs, parent_ds=[OBSOLETE_DS], keys=provider
            )
            self.assertEqual([], _changes_advised(listed), status)
            self.assertNotIn(new, verdict['publishable_ds'])
            self.assertIn('wasn\'t checked', verdict['held_ds'][new])
            # and the enable flow itself
            _, verdict, _ = self.configured(obs, parent_ds=[], keys=provider)
            self.assertIs(False, verdict['publish_ds'])
            self.assertIsNone(verdict['planned_ds'])
        # a nameserver name that couldn't be resolved isn't checked either
        obs = observed(
            server(**signed),
            nameserver_errors={'ns2.signed.tests.': 'NXDOMAIN'},
        )
        _, _, listed = self.configured(
            obs, parent_ds=[ds_for(a), OTHER_DS], keys=provider
        )
        self.assertEqual([], _changes_advised(listed))
        # an address that can't be reached beside one that answered is
        # the same nameserver, it's checked
        obs = observed(
            server(**signed),
            server(address='fd00::1', status='unreachable', error='x'),
            ns2(**signed),
        )
        _, verdict, listed = self.configured(
            obs, parent_ds=[ds_for(a), OTHER_DS], keys=provider
        )
        self.assertEqual({((), (stale,))}, self.advised(listed))
        self.assertEqual([new], verdict['planned_ds'])
        # both answer: the plan, the next step's set and what's removed
        # after it
        obs = self.both((a, z), (a,), (z,))
        _, verdict, listed = self.configured(
            obs, parent_ds=[OTHER_DS], keys=provider
        )
        self.assertEqual({((new,), (stale,))}, self.advised(listed))
        self.assertEqual([stale, new], verdict['planned_ds'])
        self.assertEqual([stale], verdict['planned_removals'])
        _, verdict, listed = self.configured(
            obs, parent_ds=[ds_for(a), OTHER_DS], keys=provider
        )
        self.assertEqual({((), (stale,))}, self.advised(listed))
        self.assertEqual([new], verdict['planned_ds'])
        self.assertEqual([], verdict['planned_removals'])
        # nothing to change, no plan
        _, verdict, _ = self.configured(
            obs, parent_ds=[ds_for(a)], keys=provider
        )
        self.assertIsNone(verdict['planned_ds'])

    def test_unchecked_nameserver_addition(self):
        # the parent has a's SHA-1 DS, ns1 signs with b, ns2 times out here
        # but serves and signs with a: publishing b's SHA-256 DS would make
        # validators ignore a's SHA-1 one and fail ns2
        a, b, z = self.a, self.b, self.z
        ns2_real = ns2(**signed_by((a, z), (a,), (z,)))
        seen = observed(
            server(**signed_by((b, z), (b,), (z,))),
            ns2(status='no-answer', error='timeout'),
        )
        real = observed(server(**signed_by((b, z), (b,), (z,))), ns2_real)
        parent_ds = [sha1_ds(a)]
        # the reviewer's point, through the oracle with ns2's answers
        before = _oracle(parent_ds, real)
        after = _oracle(parent_ds + [ds_for(b)], real)
        self.assertFalse(_no_worse(before, after))
        for keys_ in (
            None,
            [],
            [
                provider_key(a, 'active'),
                provider_key(b, 'active'),
                provider_key(z, 'active'),
            ],
        ):
            checks, verdict, listed = self.configured(
                seen, parent_ds=parent_ds, keys=keys_
            )
            self.assertEqual([], _changes_advised(listed), keys_)
            self.assertNotIn(
                ds_for(b).to_rdata_text(), verdict['publishable_ds']
            )
            self.assertIsNone(verdict['planned_ds'])

    def test_first_ds_algorithm_signs_soa(self):
        # a DS is only offered when every server's SOA has a valid
        # signature of its key's algorithm, whatever the parent has
        a, z, k8, z8 = self.a, self.z, self.k8, self.z8
        k15, z15 = make_key(15), make_key(15, flags=256)
        csk13, csk8, csk15 = make_key(13), make_key(8), make_key(15)
        # the single algorithm enable flow, KSK and ZSK or a CSK
        for served, ksk, zsk in (
            ((a, z), a, z),
            ((k8, z8), k8, z8),
            ((k15, z15), k15, z15),
            ((csk13,), csk13, csk13),
            ((csk8,), csk8, csk8),
            ((csk15,), csk15, csk15),
        ):
            _, verdict, _ = self.configured(
                self.both(served, (ksk,), (zsk,)),
                parent_ds=[],
                keys=[provider_key(key_, 'active') for key_ in served],
            )
            self.assertEqual(
                [ds_for(ksk).to_rdata_text()], verdict['publishable_ds']
            )
            self.assertIs(True, verdict['publish_ds'])
        # KSKs of 8 and 13 sign the keys, only 8 signs the SOA, no DS or
        # only unusable ones: only 8's is offered
        provider = [
            provider_key(k8, 'active'),
            provider_key(z8, 'active'),
            provider_key(a, 'active'),
            provider_key(z, 'active'),
        ]
        for parent_ds in ([], [OBSOLETE_DS]):
            _, verdict, listed = self.configured(
                self.both((k8, z8, a, z), (k8, a), (z8,)),
                parent_ds=parent_ds,
                keys=provider,
            )
            self.assertEqual(
                [ds_for(k8).to_rdata_text()], verdict['publishable_ds']
            )
            self.assertIn(
                'algorithm 13', verdict['held_ds'][ds_for(a).to_rdata_text()]
            )
            for _, adds, _ in _changes_advised(listed):
                self.assertNotIn(ds_for(a).to_rdata_text(), adds)
        # only an obsolete algorithm 3 DS, 15 and 13 sign the keys, only 15
        # the SOA, 15's retired, 13's active: 13's is held back
        dsa = DsValue(DsValue.from_rdata_text(f'12347 3 2 {"ab" * 32}'))
        _, verdict, listed = self.configured(
            self.both((k15, z15, a, z), (k15, a), (z15,)),
            parent_ds=[dsa],
            keys=[
                provider_key(k15, 'retired'),
                provider_key(z15, 'active'),
                provider_key(a, 'active'),
                provider_key(z, 'active'),
            ],
        )
        self.assertNotIn(ds_for(a).to_rdata_text(), verdict['publishable_ds'])
        self.assertEqual([], _changes_advised(listed))

    def test_unsigned_with_unusable_ds(self):
        # served unsigned, the parent only has DS records validators can't
        # use: the zone's insecure, not bogus, they're to be removed
        a, z = self.a, self.z
        dsa = DsValue(DsValue.from_rdata_text(f'12347 3 2 {"ab" * 32}'))
        for parent_ds in ([OBSOLETE_DS], [dsa], [OBSOLETE_DS, dsa]):
            for kwargs in (
                {'signing': False, 'enabled': False, 'keys': None},
                {'enabled': None, 'keys': None},
                {
                    'keys': [
                        provider_key(a, 'active'),
                        provider_key(z, 'active'),
                    ]
                },
            ):
                checks, verdict, listed = self.configured(
                    unsigned_observed(), parent_ds=parent_ds, **kwargs
                )
                self.assertNotEqual('broken', verdict['status'], kwargs)
                self.assertEqual(
                    [],
                    [c['id'] for c in listed if c['status'] == 'problem'],
                    kwargs,
                )
                check = checks['nameservers-signed']
                self.assertEqual('warning', check['status'])
                self.assertNotIn('bogus', check['detail'])
                self.assertRegex(check['detail'], r'Remove \d.* at the parent')
        # a usable one is still a problem
        checks, verdict, _ = self.configured(
            unsigned_observed(), parent_ds=[ds_for(a)], enabled=False
        )
        self.assertEqual('broken', verdict['status'])
        self.assertEqual('problem', checks['nameservers-signed']['status'])
        self.assertEqual('problem', checks['config']['status'])

    def test_sha1_zone_with_unusable_ds(self):
        # signed only with algorithm 5, only an unusable DS: the reason is
        # the algorithm, and the next step is moving off it
        k5, z5 = self.k5, self.z5
        dsa = DsValue(DsValue.from_rdata_text(f'12347 3 2 {"ab" * 32}'))
        for parent_ds in ([OBSOLETE_DS], [dsa]):
            checks, _, _ = self.configured(
                self.both((k5, z5), (k5,), (z5,)),
                parent_ds=parent_ds,
                keys=[provider_key(k5, 'active'), provider_key(z5, 'active')],
            )
            detail = checks['parent-ds-keys']['detail']
            self.assertIn('SHA-1 signing algorithm', detail)
            self.assertIn('RFC 9905 says not to create DS records', detail)
            self.assertNotIn('until a key that signs', detail)
            self.assertIn(
                'move the zone to algorithm 13',
                checks['signature-algorithm']['detail'],
            )

    def test_retired_unusable_ds(self):
        # the parent has SHA-384 and SHA-256 DS records for an obsolete
        # algorithm 3 key the provider reports retired by its SHA-384 one:
        # validators use neither, the zone's insecure, a warning, no
        # prediction it breaks
        a, z = self.a, self.z
        sha384 = DsValue(DsValue.from_rdata_text(f'12347 3 4 {"ab" * 48}'))
        sha256 = DsValue(DsValue.from_rdata_text(f'12347 3 2 {"ab" * 32}'))
        provider = [
            {
                'dnskey': None,
                'key_tag': 12347,
                'algorithm': 3,
                'role': 'ksk',
                'state': 'retired',
                'ds': [sha384],
            },
            provider_key(a, 'active'),
            provider_key(z, 'active'),
        ]
        for obs in (self.both((a, z), (a,), (z,)), unsigned_observed()):
            checks, verdict, listed = self.configured(
                obs, parent_ds=[sha384, sha256], keys=provider
            )
            self.assertEqual('insecure', verdict['status'])
            self.assertEqual(
                [], [c['id'] for c in listed if c['status'] == 'problem']
            )
            check = checks['parent-ds-key-state']
            self.assertEqual('warning', check['status'])
            self.assertNotIn('bogus', check['detail'])
            self.assertIn('Validators can\'t use', check['detail'])

    def test_unusable_ds_cleanup(self):
        # only an unusable DS, the zone served unsigned: every check says
        # the same about removing it
        a, z = self.a, self.z
        provider = [provider_key(a, 'active'), provider_key(z, 'active')]
        obsolete = OBSOLETE_DS.to_rdata_text()
        ids = ('nameservers-signed', 'parent-ds-keys', 'parent-ds-digest')
        # every nameserver answered: removing it is the change
        checks, verdict, listed = self.configured(
            unsigned_observed(), parent_ds=[OBSOLETE_DS], keys=provider
        )
        self.assertEqual({((), (obsolete,))}, self.advised(listed))
        for id in ids:
            self.assertIn(
                f'Remove {obsolete} at the parent.', checks[id]['detail'], id
            )
        self.assertEqual([], verdict['planned_ds'])
        # ns2 wasn't checked: none says to remove it
        checks, verdict, listed = self.configured(
            observed(unsigned(), ns2(status='no-answer', error='timeout')),
            parent_ds=[OBSOLETE_DS],
            keys=provider,
        )
        self.assertEqual([], _changes_advised(listed))
        for id in ids:
            self.assertNotIn('Remove ', checks[id]['detail'], id)
            self.assertIn('wasn\'t checked', checks[id]['detail'], id)
        self.assertIsNone(verdict['planned_ds'])

    def test_no_answer_possible_key_in_use(self):
        # both time out, the parent has SHA-256 DS records for retired a
        # and active b, the provider reports b by its SHA-384 DS alone: the
        # unresolved one may be b's
        a, b, z = self.a, self.b, self.z
        timeouts = observed(
            server(status='no-answer', error='timeout'),
            ns2(status='no-answer', error='timeout'),
        )
        checks, verdict, listed = self.configured(
            timeouts,
            parent_ds=[ds_for(a), ds_for(b)],
            keys=[
                provider_key(a, 'retired'),
                ds_only_key(b),
                provider_key(z, 'active'),
            ],
        )
        self.assertEqual('unverified', verdict['status'])
        check = checks['parent-ds-key-state']
        self.assertEqual('warning', check['status'])
        self.assertIn('may include one for a key in use', check['detail'])
        self.assertIn(ds_for(b).to_rdata_text(), check['detail'])
        self.assertNotIn('When the provider stops publishing', check['detail'])

    def test_mixed_signing_unusable_ds(self):
        # ns1 unsigned, ns2 signed, only an unusable DS at the parent
        a, z = self.a, self.z
        obs = observed(unsigned(), ns2(**signed_by((a, z), (a,), (z,))))
        for kwargs in ({}, {'in_progress': True}):
            checks, _, _ = self.configured(
                obs,
                parent_ds=[OBSOLETE_DS],
                keys=[provider_key(a, 'active'), provider_key(z, 'active')],
                **kwargs,
            )
            detail = checks['nameservers-signed']['detail'] or ''
            self.assertIn('no DS validators can use', detail, kwargs)
            self.assertNotIn('no DS record at the parent', detail)

    def test_fallback_reasons(self):
        # a serves and signs, the parent has b's DS and c's SHA-384 one, the
        # provider has b pre-published: the change leaves a DS a check would
        # see gone, that's said
        a, b, c, z = self.a, self.b, self.c, self.z
        checks, _, listed = self.configured(
            self.both((a, z), (a,), (z,)),
            parent_ds=[ds_for(b), ds_for(c, 4)],
            keys=[provider_key(a, 'active'), provider_key(b, 'published')],
        )
        self.assertIn(
            'isn\'t shown to keep the zone validating yet.',
            _all_details(checks),
        )
        # a and b served, a signs, the parent has b's DS, the provider's
        # retired a: no change, and no more specific reason
        checks, _, listed = self.configured(
            self.both((a, b, z), (a,), (z,)),
            parent_ds=[ds_for(b)],
            keys=[provider_key(a, 'retired'), provider_key(b, 'active')],
        )
        self.assertEqual([], _changes_advised(listed))
        self.assertIn(
            'so keep them as they are until a key that signs the zone\'s keys '
            'on every nameserver is in place',
            _all_details(checks),
        )
