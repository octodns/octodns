#
#
#

from copy import deepcopy
from hashlib import sha1
from io import StringIO
from json import dumps, loads
from os.path import dirname, join
from unittest import TestCase
from unittest.mock import patch

import dns.rcode
import dns.resolver
from dns.rdata import from_text as Rdata_from_text
from helpers import (
    DNSKEY_RRSIG_KSK,
    DNSKEY_RRSIG_ZSK,
    KSK_TEXT,
    SIGNED_SOA,
    SOA_RRSIG_ZSK,
    ZSK_TEXT,
    FakeAuthoritativeServers,
    dns_referral,
    ds_no_answer,
    fake_resolve,
    needs_cryptography,
    zone_server_replies,
)

from octodns.cmds.dnssec import (
    _comment,
    _wrap,
    main,
    publish_blocker,
    to_json,
    to_records,
    to_text,
)
from octodns.idna import idna_decode
from octodns.manager import Manager
from octodns.provider.base import BaseProvider
from octodns.record import Record
from octodns.record.dnskey import DnskeyValue
from octodns.record.ds import DsValue
from octodns.yaml import safe_load
from octodns.zone import Zone

CONFIG = join(dirname(__file__), 'config', 'dnssec-details.yaml')

KEY = (
    'GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb'
    'krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=='
)
KSK = DnskeyValue(DnskeyValue.from_rdata_text(f'257 3 13 {KEY}'))
SHA256 = KSK.ds('signed.tests.')
SHA384 = KSK.ds('signed.tests.', 4)
# the KSK's real SHA-1 DS
SHA1 = DsValue(
    DsValue.from_rdata_text(
        '55648 13 1 77d0cfbf10b3b7846430fbb05e452efe36249589'
    )
)
FOREIGN = DsValue(DsValue.from_rdata_text(f'12345 13 2 {"cd" * 32}'))
UNVERIFIED = DsValue(DsValue.from_rdata_text(f'55648 13 3 {"ef" * 32}'))


def _state(**kwargs):
    state = {'signing': True, **BaseProvider.DNSSEC_STATE_DEFAULTS}
    state.update(kwargs)
    return state


def _resolve(parent):
    def resolve(zone_name, _type):
        if zone_name == 'signed.tests.':
            return [
                Rdata_from_text('IN', 'DS', ds.to_rdata_text()) for ds in parent
            ]
        elif zone_name == 'scoped.tests.':
            raise dns.resolver.NoNameservers()
        raise ds_no_answer(zone_name)

    return resolve


class TestCmdDnssec(TestCase):
    def _details(
        self, parent, zones=('signed.tests.',), check_parent=True, keys=None
    ):
        manager = Manager(CONFIG)
        if keys is not None:
            manager.providers['signer'].dnssec_keys_data['signed.tests.'] = keys
        with patch('dns.resolver.resolve', side_effect=_resolve(parent)):
            return manager.dnssec_details(
                list(zones), check_parent=check_parent
            )

    def test_publish_blocker(self):
        active = {'state': 'active'}
        # nothing in the way, unknown key state included
        self.assertIsNone(publish_blocker(_state(), active, SHA256))
        self.assertIsNone(publish_blocker(_state(), {'state': None}, SHA256))
        self.assertIsNone(publish_blocker(_state(), active, SHA384))

        for state, key, expected in (
            (
                _state(signing=False),
                active,
                'don\'t publish, the target isn\'t signing',
            ),
            (
                _state(signing=None),
                active,
                'don\'t publish, the target\'s signing state is unknown',
            ),
            (
                _state(in_progress=True),
                active,
                'don\'t publish, a DNSSEC operation is in progress',
            ),
            (
                _state(ds_withdrawal_requested=True),
                active,
                'don\'t publish, DS withdrawal requested',
            ),
            (
                _state(),
                {'state': 'retired'},
                'don\'t publish, the key is retired',
            ),
            (
                _state(),
                {'state': 'unpublished'},
                'don\'t publish, the key isn\'t in the zone\'s DNSKEY set',
            ),
            (
                _state(),
                {'state': 'published'},
                'the key isn\'t active, only publish to pre-publish a '
                'rollover',
            ),
            # the first reason wins
            (
                _state(ds_withdrawal_requested=True),
                {'state': 'unpublished'},
                'don\'t publish, DS withdrawal requested',
            ),
            (
                _state(signing=False, in_progress=True),
                {'state': 'retired'},
                'don\'t publish, the target isn\'t signing',
            ),
            (
                _state(in_progress=True, ds_withdrawal_requested=True),
                {'state': 'retired'},
                'don\'t publish, a DNSSEC operation is in progress',
            ),
        ):
            self.assertEqual(expected, publish_blocker(state, key, SHA256))

        # a key using a SHA-1 signing algorithm gets no DS, whatever the
        # digest type (RFC 9905), after the target's and key's state and
        # before the digest type
        for algorithm, name in ((5, 'RSASHA1'), (7, 'RSASHA1-NSEC3-SHA1')):
            for digest in (2, 1):
                ds = DsValue(
                    DsValue.from_rdata_text(
                        f'1234 {algorithm} {digest} '
                        + ('ef' * (32 if digest == 2 else 20))
                    )
                )
                self.assertEqual(
                    f'don\'t publish, {name} (algorithm {algorithm}) must not '
                    'be used for a DS',
                    publish_blocker(_state(), active, ds),
                )
                self.assertEqual(
                    'don\'t publish, the key is retired',
                    publish_blocker(_state(), {'state': 'retired'}, ds),
                )

        # a DS with a digest type other than SHA-256 or SHA-384, SHA-1, GOST
        # or an unassigned one, after the target's and key's state
        unassigned = DsValue(
            DsValue.from_rdata_text(f'55648 13 99 {"ef" * 32}')
        )
        for ds, reason in (
            (SHA1, 'don\'t publish, SHA-1 must not be used for a DS'),
            (
                UNVERIFIED,
                'don\'t publish, digest type 3 isn\'t suitable for a DS',
            ),
            (
                unassigned,
                'don\'t publish, digest type 99 isn\'t suitable for a DS',
            ),
        ):
            for state, key, expected in (
                (_state(), active, reason),
                (_state(), {'state': None}, reason),
                (_state(), {'state': 'published'}, reason),
                (
                    _state(),
                    {'state': 'retired'},
                    'don\'t publish, the key is retired',
                ),
                (
                    _state(),
                    {'state': 'unpublished'},
                    'don\'t publish, the key isn\'t in the zone\'s DNSKEY set',
                ),
                (
                    _state(in_progress=True),
                    active,
                    'don\'t publish, a DNSSEC operation is in progress',
                ),
            ):
                self.assertEqual(expected, publish_blocker(state, key, ds))

    def test_to_text_check_parent(self):
        details = self._details(
            [SHA384, SHA1, FOREIGN, UNVERIFIED],
            zones=('signed.tests.', 'scoped.tests.'),
        )
        self.assertEqual(
            f'''Zone signed.tests.
  dnssec.enabled: true
  Parent DS lookup found 4 DS record(s), one resolver's view, it may be cached
  Target signer
    Signing: yes
    In progress: no
    DS withdrawal requested: no
    Parent DS seen by the provider: not reported by signer
    Can stop signing: yes
    Provider state: ACTIVE
    Key ksk, key tag 55648, algorithm 13, state active
      DNSKEY 257 3 13 {KEY}
      signed.tests. IN DS {SHA256.to_rdata_text()} ; not published at parent
      signed.tests. IN DS {SHA384.to_rdata_text()} ; at parent
      signed.tests. IN DS {SHA1.to_rdata_text()} ; at parent
    Key zsk, key tag 55647, algorithm 13, state active
      DNSKEY 256 3 13 {KEY}
  Parent DS records matching none of these keys:
    signed.tests. IN DS {FOREIGN.to_rdata_text()}
  Parent DS records that can't be checked against these keys from the provider's data alone:
    signed.tests. IN DS {UNVERIFIED.to_rdata_text()}

Zone scoped.tests.
  dnssec.enabled: true
  Parent DS lookup failed: All nameservers failed to answer the query.
  Target signer2
    Signing: unknown
    In progress: yes
    DS withdrawal requested: no
    Parent DS seen by the provider: not reported by signer2
    Can stop signing: yes
    No keys reported yet

Publish a DS record at the parent only when its target is signing the zone, its key is active, and only that target's provider's nameservers are in the zone's delegation, since every nameserver there has to serve the signed zone.
''',
            to_text(details, True),
        )

        # the computed DS is published
        details = self._details([SHA256])
        text = to_text(details, True)
        self.assertIn(
            f'signed.tests. IN DS {SHA256.to_rdata_text()} ; published at '
            'parent\n',
            text,
        )
        self.assertNotIn('; at parent', text)
        self.assertNotIn('matching none', text)
        self.assertNotIn('can\'t be checked', text)

    def test_to_text_authoritative(self):
        details = self._details([SHA256])
        details['signed.tests.']['parent_ds_method'] = 'authoritative'
        text = to_text(details, True)
        self.assertIn(
            '  Parent DS lookup found 1 DS record(s), from the parent\'s '
            'authoritative servers\n',
            text,
        )
        self.assertNotIn('one resolver\'s view', text)
        # and in the json output
        self.assertEqual(
            'authoritative',
            to_json(details)['signed.tests.']['parent_ds_method'],
        )

    def test_to_text_not_ready(self):
        # without check_parent there's no parent marker, only the reason not
        # to publish
        details = self._details([], check_parent=False)
        target = details['signed.tests.']['targets']['signer']
        target['state']['signing'] = False
        target['state']['ds_withdrawal_requested'] = True
        target['state']['parent_ds_seen'] = True
        target['state']['can_stop_signing'] = False
        text = to_text(details, False)
        self.assertNotIn('Parent DS lookup', text)
        self.assertIn('    Signing: no\n', text)
        self.assertIn('    DS withdrawal requested: yes\n', text)
        self.assertIn('    Parent DS seen by the provider: yes\n', text)
        self.assertIn('    Can stop signing: no\n', text)
        self.assertIn(
            f'signed.tests. IN DS {SHA256.to_rdata_text()} ; don\'t publish, '
            'the target isn\'t signing\n',
            text,
        )

        # combined with the parent marker, a ZSK's DS at the parent is shown
        # under it
        details = self._details([SHA256])
        keys = details['signed.tests.']['targets']['signer']['keys']
        keys[0]['state'] = 'published'
        zsk_ds = keys[1]['dnskey'].ds('signed.tests.')
        keys[1]['parent_ds'] = [zsk_ds]
        text = to_text(details, True)
        self.assertIn(
            f'signed.tests. IN DS {SHA256.to_rdata_text()} ; published at '
            'parent; the key isn\'t active, only publish to pre-publish a '
            'rollover\n',
            text,
        )
        self.assertIn(
            f'      DNSKEY 256 3 13 {KEY}\n'
            f'      signed.tests. IN DS {zsk_ds.to_rdata_text()} ; at parent\n',
            text,
        )

        # a key that isn't in the zone's DNSKEY set
        details = self._details([])
        keys = details['signed.tests.']['targets']['signer']['keys']
        keys[0]['state'] = 'unpublished'
        text = to_text(details, True)
        self.assertIn(
            'Key ksk, key tag 55648, algorithm 13, state unpublished\n', text
        )
        self.assertIn(
            f'signed.tests. IN DS {SHA256.to_rdata_text()} ; not published at '
            'parent; don\'t publish, the key isn\'t in the zone\'s DNSKEY set\n',
            text,
        )

    def test_to_json(self):
        details = self._details([SHA384, SHA1, FOREIGN, UNVERIFIED])
        data = to_json(details)
        # plain types all the way down
        self.assertEqual(data, loads(dumps(data)))

        zone = data['signed.tests.']

        def ds(value):
            return {**value, 'rdata': value.to_rdata_text()}

        self.assertEqual(
            [ds(SHA384), ds(SHA1), ds(FOREIGN), ds(UNVERIFIED)],
            zone['parent_ds'],
        )
        self.assertEqual([ds(FOREIGN)], zone['parent_ds_unmatched'])
        self.assertEqual([ds(UNVERIFIED)], zone['parent_ds_unverified'])
        self.assertIsNone(zone['parent_ds_error'])
        ksk, zsk = zone['targets']['signer']['keys']
        self.assertEqual(
            {**KSK, 'rdata': KSK.to_rdata_text()}, dict(ksk['dnskey'])
        )
        self.assertEqual(13, ksk['algorithm'])
        self.assertEqual([ds(SHA256)], ksk['ds'])
        self.assertEqual([ds(SHA384), ds(SHA1)], ksk['parent_ds'])
        self.assertEqual([], zsk['parent_ds'])
        self.assertEqual(
            _state(provider_state='ACTIVE'), zone['targets']['signer']['state']
        )
        self.assertIsNone(zone['targets']['signer']['error'])

        # not checked
        data = to_json(self._details([], check_parent=False))
        zone = data['signed.tests.']
        self.assertIsNone(zone['parent_ds'])
        self.assertIsNone(zone['parent_ds_unmatched'])
        self.assertIsNone(zone['parent_ds_unverified'])
        for key in zone['targets']['signer']['keys']:
            self.assertIsNone(key['parent_ds'])

    def test_target_error(self):
        details = self._details([SHA256], keys=[{'dnskey': 'nope'}])
        error = details['signed.tests.']['targets']['signer']['error']
        self.assertTrue(
            error.startswith(
                'signer: invalid DNSSEC key for signed.tests., invalid dnskey'
            ),
            error,
        )
        text = to_text(details, True)
        self.assertIn(
            '''  Parent DS lookup found 1 DS record(s), one resolver's view, it may be cached
  Target signer
    Unable to get its DNSSEC details: signer: invalid DNSSEC key for signed.tests., invalid dnskey''',
            text,
        )
        self.assertNotIn('Signing:', text)
        # the failed target may hold the key the parent's DS refers to
        self.assertNotIn('matching none of these keys', text)
        self.assertIn(
            '''  Parent DS records that can't be checked against these keys from the provider's data alone:
    signed.tests. IN DS ''',
            text,
        )

        data = to_json(details)
        self.assertEqual(data, loads(dumps(data)))
        self.assertEqual(
            {'state': None, 'keys': [], 'error': error},
            data['signed.tests.']['targets']['signer'],
        )

    def test_ds_only(self):
        # keys the provider only reports DS records for
        other = DsValue(DsValue.from_rdata_text(f'2000 8 2 {"ab" * 32}'))
        keys = [
            {'ds': [SHA384, SHA256], 'state': 'active'},
            {'ds': [other], 'role': 'csk'},
        ]
        details = self._details([SHA256, SHA1], keys=keys)
        self.assertEqual(
            f'''Zone signed.tests.
  dnssec.enabled: true
  Parent DS lookup found 2 DS record(s), one resolver's view, it may be cached
  Target signer
    Signing: yes
    In progress: no
    DS withdrawal requested: no
    Parent DS seen by the provider: not reported by signer
    Can stop signing: yes
    Provider state: ACTIVE
    Key csk, key tag 2000, algorithm 8, state not reported by signer
      DNSKEY not available from the provider
      signed.tests. IN DS {other.to_rdata_text()} ; not published at parent
    Key ksk, key tag 55648, algorithm 13, state active
      DNSKEY not available from the provider
      signed.tests. IN DS {SHA256.to_rdata_text()} ; published at parent
      signed.tests. IN DS {SHA384.to_rdata_text()} ; not published at parent
  Parent DS records that can't be checked against these keys from the provider's data alone:
    signed.tests. IN DS {SHA1.to_rdata_text()}

Publish a DS record at the parent only when its target is signing the zone, its key is active, and only that target's provider's nameservers are in the zone's delegation, since every nameserver there has to serve the signed zone.
''',
            to_text(details, True),
        )

        data = to_json(details)
        self.assertEqual(data, loads(dumps(data)))
        csk, ksk = data['signed.tests.']['targets']['signer']['keys']
        self.assertEqual(
            {
                'dnskey': None,
                'key_tag': 55648,
                'algorithm': 13,
                'role': 'ksk',
                'state': 'active',
                'ds': [
                    {**SHA256, 'rdata': SHA256.to_rdata_text()},
                    {**SHA384, 'rdata': SHA384.to_rdata_text()},
                ],
                'parent_ds': [{**SHA256, 'rdata': SHA256.to_rdata_text()}],
            },
            ksk,
        )
        self.assertIsNone(csk['dnskey'])
        self.assertEqual(8, csk['algorithm'])

    def test_ds_only_sha1(self):
        # a key the provider only reports a SHA-1 DS for alongside others,
        # its SHA-1 DS is annotated whether or not it's at the parent
        keys = [{'ds': [SHA256, SHA1]}]
        details = self._details([SHA1], keys=keys)
        text = to_text(details, True)
        self.assertIn(
            f'      signed.tests. IN DS {SHA1.to_rdata_text()} ; published at '
            'parent; don\'t publish, SHA-1 must not be used for a DS\n'
            f'      signed.tests. IN DS {SHA256.to_rdata_text()} ; not '
            'published at parent\n',
            text,
        )
        details = self._details([], keys=keys, check_parent=False)
        self.assertIn(
            f'      signed.tests. IN DS {SHA1.to_rdata_text()} ; don\'t '
            'publish, SHA-1 must not be used for a DS\n'
            f'      signed.tests. IN DS {SHA256.to_rdata_text()}\n',
            to_text(details, False),
        )

    def _main(self, *args, resolve=None):
        out = StringIO()
        if resolve is None:
            resolve = _resolve([SHA256])
        with (
            patch(
                'sys.argv', ['octodns-dnssec', '--config-file', CONFIG, *args]
            ),
            patch('sys.stdout', out),
            patch('octodns.cmds.dnssec.stdout', out),
            patch('dns.resolver.resolve', side_effect=resolve),
        ):
            try:
                main()
            except SystemExit as e:
                return e.code, out.getvalue()
        return 0, out.getvalue()

    def test_main_child_side_answer(self):
        # split DNS, a server authoritative for the zone answers the DS query
        # from the child side, no DS and the zone's own SOA
        def resolve(zone_name, _type):
            raise ds_no_answer(zone_name, soa_owner=zone_name)

        why = (
            'the answer with no DS records came from the child side of the '
            'delegation, its authority section has the SOA of signed.tests. '
            "rather than the parent's"
        )
        code, out = self._main(
            '--check-parent', 'signed.tests.', resolve=resolve
        )
        self.assertEqual(1, code)
        self.assertIn(f'  Parent DS lookup failed: {why}', out)
        self.assertNotIn('Parent DS lookup found', out)

        code, out = self._main(
            '--check-parent',
            '--output-format',
            'json',
            'signed.tests.',
            resolve=resolve,
        )
        self.assertEqual(1, code)
        zone = loads(out)['signed.tests.']
        self.assertIn(why, zone['parent_ds_error'])
        self.assertIsNone(zone['parent_ds'])

    def test_main_exit_status(self):
        # a lookup that worked
        code, out = self._main('--check-parent', 'signed.tests.')
        self.assertEqual(0, code)
        self.assertIn('; published at parent', out)

        # a failed lookup exits 1, after the full report
        code, out = self._main(
            '--check-parent', 'signed.tests.', 'scoped.tests.'
        )
        self.assertEqual(1, code)
        self.assertIn('Parent DS lookup failed', out)
        self.assertTrue(out.endswith('has to serve the signed zone.\n'))

        code, out = self._main(
            '--check-parent', '--output-format', 'json', 'scoped.tests.'
        )
        self.assertEqual(1, code)
        self.assertEqual(
            'All nameservers failed to answer the query.',
            loads(out)['scoped.tests.']['parent_ds_error'],
        )

        # without --check-parent there's no lookup to fail
        code, out = self._main('scoped.tests.')
        self.assertEqual(0, code)

        # a target that fails exits 1, with or without --check-parent, after
        # the full report, which includes the other targets
        with patch(
            'helpers.DnssecProvider._dnssec_keys',
            side_effect=Exception('forbidden'),
        ):
            for args in ((), ('--check-parent',)):
                code, out = self._main(*args, 'signed.tests.')
                self.assertEqual(1, code)
                self.assertIn(
                    '  Target signer\n'
                    '    Unable to get its DNSSEC details: forbidden\n',
                    out,
                )
                # the report goes on to the end, which names the flags when
                # neither was given
                self.assertTrue(
                    out.endswith(
                        'has to serve the signed zone.\n'
                        if args
                        else 'keys and signatures with live DNS queries.\n'
                    )
                )
            code, out = self._main('--output-format', 'json', 'signed.tests.')
            self.assertEqual(1, code)
            self.assertEqual(
                'forbidden',
                loads(out)['signed.tests.']['targets']['signer']['error'],
            )


RECORDS_CONFIG = join(dirname(__file__), 'config', 'dnssec-records.yaml')

# the whole records output for the dnssec-records.yaml fixture
RECORDS = '''---
# Records for the parent zone ., not in this config

# DS records for test.
# From target signer, key tag 55648. Publish only once signer's nameservers are
# the only ones in the zone's delegation.
test:
  type: DS
  value:
    algorithm: 13
    digest: 42e64a6ab40092792e49a2c2352d837aa79a51e02d4ba93860d1088878563631
    digest_type: 2
    key_tag: 55648

---
# Records for the parent zone example.com.

# DS records for a.b.example.com.
# From target signer, key tags 3000, 55648. Publish only once signer's
# nameservers are the only ones in the zone's delegation.
# not included: 2000 13 2 3333333333333333333333333333333333333333333333333333333333333333 don't publish, the key is retired
# not included: 3000 13 1 1111111111111111111111111111111111111111 don't publish, SHA-1 must not be used for a DS
a.b:
  type: DS
  values:
  - algorithm: 13
    digest: '2222222222222222222222222222222222222222222222222222222222222222'
    digest_type: 2
    key_tag: 3000
  - algorithm: 13
    digest: 96ecb40269d0afcba7ac7f9e3887a182d8b92c1adca0eb5232bad9c7b257e0ec
    digest_type: 2
    key_tag: 55648

# DS records for xn--dj-kia8a.example.com. (déjà.example.com.)
# From target signer, key tag 55648. Publish only once signer's nameservers are
# the only ones in the zone's delegation.
déjà:
  type: DS
  value:
    algorithm: 13
    digest: 716cb98f2b2e3916f893e34dde83da8fbc491f57f4d28160875d2daefbfe69d0
    digest_type: 2
    key_tag: 55648

# DS records for dnssec.example.com.
# From target signer, key tag 55648. Publish only once signer's nameservers are
# the only ones in the zone's delegation.
dnssec:
  type: DS
  value:
    algorithm: 13
    digest: f619e7c118ec7241ec4090fa707c359cd14df10ef187ea97f674c166bd1832f7
    digest_type: 2
    key_tag: 55648

# DS records for nosigner.example.com.
# Nothing to publish.
# No signing targets.

# DS records for pending.example.com.
# Nothing to publish.
# not included: 55648 13 2 6f3a1b9f543d62f724f068084f4fe6cc8f4398a3bc39201ca63c11b693883667 don't publish, the target isn't signing

---
# Records for the parent zone example.net., not in this config

# DS records for orphan.example.net.
# From target signer, key tag 55648. Publish only once signer's nameservers are
# the only ones in the zone's delegation.
orphan:
  type: DS
  value:
    algorithm: 13
    digest: 730f222c844b6764f272cae4826beb44b07fc22edfec0f7ce901065412eb3e85
    digest_type: 2
    key_tag: 55648

---
# Records for the parent zone tests.

# DS records for dynamic.tests.
# From target signer, key tag 55648. Publish only once signer's nameservers are
# the only ones in the zone's delegation.
dynamic:
  type: DS
  value:
    algorithm: 13
    digest: 6e67c29c6f0a37fbdb2453dc288ac8041048fb62eb1bc4e855f85f02456306c8
    digest_type: 2
    key_tag: 55648
'''

DNSSEC_SHA256 = KSK.ds('dnssec.example.com.')
# the KSK's real SHA-1 DS for dnssec.example.com., DnskeyValue.ds refuses
# to compute one
DNSSEC_SHA1 = DsValue(
    DsValue.from_rdata_text(
        f'55648 13 1 {KSK._digest("dnssec.example.com.", sha1)}'
    )
)
DNSSEC_UNVERIFIED = DsValue(DsValue.from_rdata_text(f'55648 13 3 {"ef" * 32}'))


def _records_resolve(parents):
    # zone name -> its DS records at the parent, a zone that isn't listed has
    # none, the parent's nameservers all fail for orphan.example.net.
    def resolve(zone_name, _type):
        if zone_name == 'orphan.example.net.':
            raise dns.resolver.NoNameservers()
        if zone_name in parents:
            return [
                Rdata_from_text('IN', 'DS', ds.to_rdata_text())
                for ds in parents[zone_name]
            ]
        raise ds_no_answer(zone_name)

    return resolve


def _fragment(output, zone_name):
    # the zone's fragment of the records output
    return next(
        fragment
        for fragment in output.split('\n\n')
        if fragment.startswith(f'# DS records for {zone_name}')
    )


class TestCmdDnssecOutputSafety(TestCase):
    def test_unprintable(self):
        # a line separator or other character that isn't printable can't end
        # a YAML comment or reach the terminal raw, wrapping already turns
        # ASCII whitespace into spaces
        self.assertEqual(
            ['# a b \\u2028c \\u0085d'], _comment('a\nb \u2028c \x85d')
        )
        self.assertEqual(['  a \\u001b[31m'], _wrap('a \x1b[31m', 2))


class TestCmdDnssecRecords(TestCase):
    def _details(self, zones=(), check_parent=False, parents=None):
        manager = Manager(RECORDS_CONFIG)
        with patch(
            'dns.resolver.resolve', side_effect=_records_resolve(parents or {})
        ):
            return manager.dnssec_details(
                list(zones), check_parent=check_parent
            )

    def test_to_records(self):
        # every DNSSEC-enabled zone: one DS is a value, several are values,
        # held back DS are comments, configured and unconfigured parents,
        # nested under a configured grandparent, IDNA, a dynamic zone, a TLD,
        # nothing to publish and no signing targets
        self.assertEqual(RECORDS, to_records(self._details(), False))

        # grouped by parent, in natural name order within a group, whatever
        # order the zones were asked for in
        details = self._details(
            ('test.', 'dnssec.example.com.', 'a.b.example.com.')
        )
        output = to_records(details, False)
        self.assertTrue(
            output.startswith(
                '---\n# Records for the parent zone ., not in this config\n\n'
                '# DS records for test.\n'
            )
        )
        self.assertIn(
            '\n---\n# Records for the parent zone example.com.\n\n'
            '# DS records for a.b.example.com.\n',
            output,
        )
        self.assertLess(
            output.index('# DS records for a.b.'),
            output.index('# DS records for dnssec.'),
        )

    def _validate(self, manager, details, output):
        # each parent's group of the output is a valid zone file's worth of
        # YAML, keys in order, its records valid in the parent zone; returns
        # the names of the records in each group
        names = {}
        for zone_name, zone in details.items():
            parent = zone['parent_zone']
            if parent == '.':
                name = zone_name[:-1]
            else:
                name = zone_name[: -len(parent) - 1]
            names[(parent, idna_decode(name))] = (zone_name, zone)

        groups = {}
        for document in output.split('---\n')[1:]:
            header = document.split('\n', 1)[0]
            parent = header.split(' ')[6].rstrip(',')
            data = safe_load(f'---\n{document}') or {}
            groups[parent] = list(data)
            if parent == '.':
                # octoDNS doesn't manage the root zone
                continue
            parent_zone = None
            for name, record_data in data.items():
                zone_name, zone = names[(parent, name)]
                self.assertEqual(parent, zone['parent_zone'])
                if parent_zone is None:
                    if zone['parent_zone_configured']:
                        # with its configured sub-zones, a DS is allowed at
                        # their delegation points
                        parent_zone = manager.get_zone(parent)
                    else:
                        parent_zone = Zone(parent, [])
                # YamlProvider fills in its default TTL
                record = Record.new(
                    parent_zone, name, {**record_data, 'ttl': 3600}
                )
                parent_zone.add_record(record)
                self.assertEqual('DS', record._type)
                self.assertEqual(zone_name, record.fqdn)
                target = zone['targets']['signer']
                published = sorted(
                    ds
                    for key in target['keys']
                    for ds in key['ds']
                    if publish_blocker(target['state'], key, ds) is None
                )
                self.assertEqual(published, record.values)
        return groups

    def test_to_records_loads_and_validates(self):
        manager = Manager(RECORDS_CONFIG)
        details = manager.dnssec_details()
        groups = self._validate(manager, details, to_records(details, False))
        self.assertEqual(
            {
                '.': ['test'],
                'example.com.': ['a.b', 'déjà', 'dnssec'],
                'example.net.': ['orphan'],
                'tests.': ['dynamic'],
            },
            groups,
        )

    def test_to_records_same_name(self):
        # zones with the same name relative to different parents go in their
        # own parent's group
        manager = Manager(RECORDS_CONFIG)
        manager.config['zones']['dnssec.example.net.'] = {
            'dnssec': {'enabled': True},
            'sources': ['in'],
            'targets': ['signer'],
        }
        signer = manager.providers['signer']
        signer.dnssec_state['dnssec.example.net.'] = {'signing': True}
        signer.dnssec_keys_data['dnssec.example.net.'] = (
            signer.dnssec_keys_data['dnssec.example.com.']
        )
        details = manager.dnssec_details(
            ['dnssec.example.com.', 'dnssec.example.net.']
        )
        output = to_records(details, False)
        self.assertEqual(
            f'''---
# Records for the parent zone example.com.

# DS records for dnssec.example.com.
# From target signer, key tag 55648. Publish only once signer's nameservers are
# the only ones in the zone's delegation.
dnssec:
  type: DS
  value:
    algorithm: 13
    digest: {DNSSEC_SHA256.digest}
    digest_type: 2
    key_tag: 55648

---
# Records for the parent zone example.net., not in this config

# DS records for dnssec.example.net.
# From target signer, key tag 55648. Publish only once signer's nameservers are
# the only ones in the zone's delegation.
dnssec:
  type: DS
  value:
    algorithm: 13
    digest: {KSK.ds('dnssec.example.net.').digest}
    digest_type: 2
    key_tag: 55648
''',
            output,
        )
        self.assertEqual(
            {'example.com.': ['dnssec'], 'example.net.': ['dnssec']},
            self._validate(manager, details, output),
        )

    def test_to_records_held_back(self):
        def output(**state):
            details = self._details(('dnssec.example.com.',))
            target = details['dnssec.example.com.']['targets']['signer']
            target['state'].update(state)
            return details, target

        ds = f'{DNSSEC_SHA256.to_rdata_text()}'
        for state, reason in (
            ({'signing': False}, 'don\'t publish, the target isn\'t signing'),
            (
                {'signing': None},
                'don\'t publish, the target\'s signing state is unknown',
            ),
            (
                {'in_progress': True},
                'don\'t publish, a DNSSEC operation is in progress',
            ),
            (
                {'ds_withdrawal_requested': True},
                'don\'t publish, DS withdrawal requested',
            ),
        ):
            details, _ = output(**state)
            self.assertEqual(
                f'''---
# Records for the parent zone example.com.

# DS records for dnssec.example.com.
# Nothing to publish.
# not included: {ds} {reason}
''',
                to_records(details, False),
            )

        for key_state, reason in (
            ('retired', 'don\'t publish, the key is retired'),
            (
                'unpublished',
                'don\'t publish, the key isn\'t in the zone\'s DNSKEY set',
            ),
            (
                'published',
                'the key isn\'t active, only publish to pre-publish a '
                'rollover',
            ),
        ):
            details, target = output()
            target['keys'][0]['state'] = key_state
            records = to_records(details, False)
            self.assertIn(f'# not included: {ds} {reason}\n', records)
            self.assertIn('# Nothing to publish.\n', records)
            self.assertNotIn('type: DS', records)

        # a SHA-1 DS and a SHA-384 one alongside the SHA-256, only the SHA-1
        # is held back
        details, target = output()
        sha384 = KSK.ds('dnssec.example.com.', 4)
        target['keys'][0]['ds'] = [DNSSEC_SHA1, DNSSEC_SHA256, sha384]
        records = to_records(details, False)
        self.assertIn(
            f'# not included: {DNSSEC_SHA1.to_rdata_text()} don\'t publish, '
            'SHA-1 must not be used for a DS\n',
            records,
        )
        # one key, both digest types
        self.assertIn('# From target signer, key tag 55648. ', records)
        self.assertEqual(
            {
                'dnssec': {
                    'type': 'DS',
                    'values': [dict(DNSSEC_SHA256), dict(sha384)],
                }
            },
            safe_load(records),
        )

    def test_to_records_target_problems(self):
        # a target that fails
        with patch(
            'helpers.DnssecProvider._dnssec_keys',
            side_effect=Exception('forbidden'),
        ):
            details = self._details(('dnssec.example.com.',))
        self.assertEqual(
            '''---
# Records for the parent zone example.com.

# DS records for dnssec.example.com.
# Nothing to publish.
# Target signer: unable to get its DNSSEC details: forbidden
''',
            to_records(details, False),
        )

        # a target without keys
        details = self._details(('dnssec.example.com.',))
        details['dnssec.example.com.']['targets']['signer']['keys'] = []
        self.assertEqual(
            '''---
# Records for the parent zone example.com.

# DS records for dnssec.example.com.
# Nothing to publish.
# Target signer: no keys reported, the provider may not expose them: take the
# zone's DS record from its console.
''',
            to_records(details, False),
        )
        # it's signing, so the keys may never come, the text says so too
        self.assertIn(
            '    No keys reported, the provider may not expose them: take the '
            'zone\'s DS record from its console\n',
            to_text(details, False),
        )
        # while it isn't signing yet they're just not there yet
        state = details['dnssec.example.com.']['targets']['signer']['state']
        state['signing'] = False
        self.assertIn(
            '# Target signer: no keys reported yet.\n',
            to_records(details, False),
        )

    def test_to_records_several_targets(self):
        details = self._details(('dnssec.example.com.',))
        targets = details['dnssec.example.com.']['targets']
        signer = targets['signer']
        # a second target with the same key, a third with its own, and one
        # that isn't signing
        other = DsValue(DsValue.from_rdata_text(f'4000 13 2 {"44" * 32}'))
        targets['second'] = deepcopy(signer)
        targets['third'] = {
            'state': deepcopy(signer['state']),
            'keys': [
                {
                    'dnskey': None,
                    'key_tag': 4000,
                    'algorithm': 13,
                    'role': 'ksk',
                    'state': 'active',
                    'ds': [other],
                    'parent_ds': None,
                }
            ],
            'error': None,
        }
        targets['unsigned'] = deepcopy(signer)
        targets['unsigned']['state']['signing'] = False
        self.assertEqual(
            f'''---
# Records for the parent zone example.com.

# DS records for dnssec.example.com.
# From target signer, key tag 55648; target second, key tag 55648; target third,
# key tag 4000. Publish only once the nameservers of signer, second and third
# are the only ones in the zone's delegation.
# not included, target unsigned: {DNSSEC_SHA256.to_rdata_text()} don't publish, the target isn't signing
dnssec:
  type: DS
  values:
  - algorithm: 13
    digest: '{"44" * 32}'
    digest_type: 2
    key_tag: 4000
  - algorithm: 13
    digest: {DNSSEC_SHA256.digest}
    digest_type: 2
    key_tag: 55648
''',
            to_records(details, False),
        )

        # the parent has the shared key's SHA-1 DS, it's listed once
        zone = details['dnssec.example.com.']
        zone.update(
            parent_ds=[DNSSEC_SHA1],
            parent_ds_unmatched=[],
            parent_ds_unverified=[],
        )
        for target in targets.values():
            for key in target['keys']:
                key['parent_ds'] = (
                    [DNSSEC_SHA1] if key['key_tag'] == 55648 else []
                )
        records = to_records(details, True)
        self.assertEqual(1, records.count('# at parent, not in this record: '))
        self.assertEqual(2, records.count('# not published at parent: '))

    def test_to_records_check_parent(self):
        parents = {
            'dnssec.example.com.': [
                DNSSEC_SHA256,
                DNSSEC_SHA1,
                FOREIGN,
                DNSSEC_UNVERIFIED,
            ]
        }
        zones = (
            'dnssec.example.com.',
            'a.b.example.com.',
            'orphan.example.net.',
            'pending.example.com.',
        )
        details = self._details(zones, check_parent=True, parents=parents)
        output = to_records(details, True)

        # the record's the same with or without the parent's findings
        unchecked = to_records(self._details(zones), False)

        def documents(records):
            return [
                safe_load(f'---\n{document}')
                for document in records.split('---\n')[1:]
            ]

        self.assertEqual(documents(unchecked), documents(output))

        self.assertEqual(
            f'''# DS records for dnssec.example.com.
# From target signer, key tag 55648. Publish only once signer's nameservers are
# the only ones in the zone's delegation.
# Parent DS lookup found 4 DS record(s), one resolver's view, it may be cached
# published at parent: {DNSSEC_SHA256.to_rdata_text()}
# at parent, not in this record: {DNSSEC_SHA1.to_rdata_text()}
# Parent DS records matching none of these keys:
#   {FOREIGN.to_rdata_text()}
# Parent DS records that can't be checked against these keys from the provider's
# data alone:
#   {DNSSEC_UNVERIFIED.to_rdata_text()}
dnssec:
  type: DS
  value:
    algorithm: 13
    digest: {DNSSEC_SHA256.digest}
    digest_type: 2
    key_tag: 55648''',
            _fragment(output, 'dnssec.example.com.'),
        )

        # nothing at the parent yet
        fragment = _fragment(output, 'a.b.example.com.')
        self.assertIn(
            '# Parent DS lookup found 0 DS record(s), one resolver\'s view, '
            'it may be cached\n'
            '# not published at parent: 3000 13 2 ',
            fragment,
        )
        self.assertIn('# not published at parent: 55648 13 2 ', fragment)
        self.assertNotIn('matching none', fragment)
        self.assertNotIn('can\'t be checked', fragment)

        # the lookup failed
        fragment = _fragment(output, 'orphan.example.net.')
        self.assertIn(
            '\n# Parent DS lookup failed: All nameservers failed to answer the '
            'query.\norphan:\n',
            fragment,
        )
        self.assertNotIn('published at parent', fragment)

        # nothing to publish
        self.assertIn(
            '# Parent DS lookup found 0 DS record(s), one resolver\'s view, '
            'it may be cached',
            _fragment(output, 'pending.example.com.'),
        )

        # from the parent's authoritative servers
        details['dnssec.example.com.']['parent_ds_method'] = 'authoritative'
        self.assertIn(
            '# Parent DS lookup found 4 DS record(s), from the parent\'s '
            'authoritative servers\n',
            to_records(details, True),
        )

    def _main(self, *args, parents=None):
        out = StringIO()
        with (
            patch(
                'sys.argv',
                ['octodns-dnssec', '--config-file', RECORDS_CONFIG, *args],
            ),
            patch('sys.stdout', out),
            patch('octodns.cmds.dnssec.stdout', out),
            patch(
                'dns.resolver.resolve',
                side_effect=_records_resolve(parents or {}),
            ),
        ):
            try:
                main()
            except SystemExit as e:
                return e.code, out.getvalue()
        return 0, out.getvalue()

    def test_main_records(self):
        code, out = self._main('--output-format', 'records')
        self.assertEqual(0, code)
        self.assertEqual(RECORDS, out)

        code, out = self._main(
            '--output-format',
            'records',
            '--check-parent',
            'dnssec.example.com.',
        )
        self.assertEqual(0, code)
        self.assertIn('# not published at parent: ', out)

        # a failed lookup exits 1 after the output
        code, out = self._main(
            '--output-format',
            'records',
            '--check-parent',
            'orphan.example.net.',
            'dnssec.example.com.',
        )
        self.assertEqual(1, code)
        self.assertIn('# Parent DS lookup failed: ', out)
        self.assertTrue(out.endswith('    key_tag: 55648\n'))

        # a target that fails exits 1
        with patch(
            'helpers.DnssecProvider._dnssec_keys',
            side_effect=Exception('forbidden'),
        ):
            code, out = self._main(
                '--output-format', 'records', 'dnssec.example.com.'
            )
        self.assertEqual(1, code)
        self.assertIn('# Target signer: unable to get its DNSSEC details', out)


# the signed fixture's keys, as the provider reports them
VERIFY_KSK = DnskeyValue(DnskeyValue.from_rdata_text(KSK_TEXT))
VERIFY_ZSK = DnskeyValue(DnskeyValue.from_rdata_text(ZSK_TEXT))
VERIFY_DS = VERIFY_KSK.ds('signed.tests.')
VERIFY_KEYS = [
    {'dnskey': VERIFY_KSK.to_rdata_text(), 'state': 'active'},
    {'dnskey': VERIFY_ZSK.to_rdata_text(), 'state': 'active'},
]
# within the fixture's signatures' validity period, 2026-01-15 00:00 UTC
VERIFY_NOW = 1768435200
# the tests. TLD's server and signed.tests.'s nameservers
VERIFY_TLD = '10.1.0.1'
VERIFY_NS = ('ns1.signed.tests.', 'ns2.signed.tests.')


# octodns-dnssec --verify's text output for TestCmdDnssecVerify's zones
VERIFY_SECURE = '''Zone signed.tests.
  Verdict: Secure: the zone is signed and the chain of trust (the DS record at
      the parent vouches for one of the zone's keys, and that key signs the
      zone's other keys) from the parent to its keys checks out on every
      nameserver that answered, so validating resolvers (DNS resolvers that
      check DNSSEC, used by a large share of internet users) should accept its
      answers.
  Checks: 14 passed
    Passed:
      The parent has 1 DS record (the record in the parent zone that tells
        validating resolvers which of the zone's keys to trust) for the zone,
        found with the system's resolver, which may answer from its cache
      The parent's delegation (the NS records at the parent that say which
        nameservers serve the zone) matches the zone's own NS records, 2
        nameservers
      Every nameserver address answered for the zone, 2 in all
      Every nameserver address serves the zone signed, with DNSKEY records (the
        zone's public keys, served by its own nameservers) and signatures (RRSIG
        records, which let resolvers check that an answer came from the key
        holder unchanged), 2 in all
      Every DS record at the parent matches a key the nameservers serve, so the
        chain of trust holds
      The DNSKEY records are validly signed by the key the parent's DS record
        points at
      The SOA record is validly signed by one of the zone's keys
      All of the zone's signatures are in their validity period, the first
        expires 2026-01-31 00:00 UTC
      All nameservers serve the same DNSKEY records, key tags 56390, 64661
      The served DNSKEY records match the keys the provider reports
      Every DS record at the parent matches a key the provider reports
      The parent's DS records point at keys the provider has in use
      Every DS record at the parent uses a suitable digest type, SHA-256 or
        SHA-384
      dnssec.enabled (true) is consistent with what the nameservers serve
  dnssec.enabled: true
  Parent DS lookup found 1 DS record(s), one resolver's view, it may be cached
  Target signer
    Signing: yes
    In progress: no
    DS withdrawal requested: no
    Parent DS seen by the provider: not reported by signer
    Can stop signing: yes
    Provider state: ACTIVE
    Key ksk, key tag 64661, algorithm 13, state active
      DNSKEY 257 3 13 jBG87dYueqkMwk/UP9ELGx5KCm4K3l5TVKCF6Uv/y4MMl/xRWfiJelKGGC5/96fxlKJpK11hjBWdlNciEc9Gcg==
      signed.tests. IN DS 64661 13 2 947d734398f4251b604c90912869b976a74b470846344e5822bec0823cad09a4 ; published at parent
    Key zsk, key tag 56390, algorithm 13, state active
      DNSKEY 256 3 13 uHiS+2QQ8ttkUZGQGkazEpAX9+hWhh0wm801UVFaVP0NEI8+8P5t8B7pqyqEm/oMRPCWmgL2Njio7hZLjDVbTg==

Publish a DS record at the parent only when its target is signing the zone, its key is active, and only that target's provider's nameservers are in the zone's delegation, since every nameserver there has to serve the signed zone.
'''
VERIFY_PENDING = '''Zone signed.tests.
  Verdict: Signed, but not validated yet: there's no DS record (the record in
      the parent zone that tells validating resolvers which of the zone's keys
      to trust) at the parent, so resolvers treat the zone as insecure
      (resolvers accept its answers without checking signatures). Next step:
      publish the DS record at the parent.
  Checks: 1 info, 10 passed
    Info: The zone is signed but has no DS record at the parent yet
      Until the parent publishes a DS record for one of the zone's keys,
      resolvers treat the zone as insecure. Next step: once there are no
      problems or warnings here, publish the DS records that octodns-dnssec
      --output-format records shows, at the parent, usually through your
      registrar, then run --verify again.
    Passed:
      The parent's delegation (the NS records at the parent that say which
        nameservers serve the zone) matches the zone's own NS records, 2
        nameservers
      Every nameserver address answered for the zone, 2 in all
      Every nameserver address serves the zone signed, with DNSKEY records (the
        zone's public keys, served by its own nameservers) and signatures (RRSIG
        records, which let resolvers check that an answer came from the key
        holder unchanged), 2 in all
      The DNSKEY records are validly signed by one of the zone's keys
      The SOA record is validly signed by one of the zone's keys
      All of the zone's signatures are in their validity period, the first
        expires 2026-01-31 00:00 UTC
      All nameservers serve the same DNSKEY records, key tags 56390, 64661
      The served DNSKEY records match the keys the provider reports
      The DS record to publish points at a key that signs the zone's keys on
        every nameserver, key tag 64661
      dnssec.enabled (true) is consistent with what the nameservers serve
  dnssec.enabled: true
  Parent DS lookup found 0 DS record(s), one resolver's view, it may be cached
  Target signer
    Signing: yes
    In progress: no
    DS withdrawal requested: no
    Parent DS seen by the provider: not reported by signer
    Can stop signing: yes
    Provider state: ACTIVE
    Key ksk, key tag 64661, algorithm 13, state active
      DNSKEY 257 3 13 jBG87dYueqkMwk/UP9ELGx5KCm4K3l5TVKCF6Uv/y4MMl/xRWfiJelKGGC5/96fxlKJpK11hjBWdlNciEc9Gcg==
      signed.tests. IN DS 64661 13 2 947d734398f4251b604c90912869b976a74b470846344e5822bec0823cad09a4 ; not published at parent
    Key zsk, key tag 56390, algorithm 13, state active
      DNSKEY 256 3 13 uHiS+2QQ8ttkUZGQGkazEpAX9+hWhh0wm801UVFaVP0NEI8+8P5t8B7pqyqEm/oMRPCWmgL2Njio7hZLjDVbTg==

Publish a DS record at the parent only when its target is signing the zone, its key is active, and only that target's provider's nameservers are in the zone's delegation, since every nameserver there has to serve the signed zone.
'''
VERIFY_BROKEN = '''Zone signed.tests.
  Verdict: Broken: Some nameservers serve the zone unsigned while the parent has
      a DS record (the record in the parent zone that tells validating resolvers
      which of the zone's keys to trust).
  Checks: 1 problem, 12 passed
    Problem: Some nameservers serve the zone unsigned while the parent has a DS
        record
      ns2.signed.tests. (10.3.0.2) serves no DNSKEY records. Resolvers that
      reach them get answers without signatures and treat the zone as bogus
      (validating resolvers refuse its answers, so it stops resolving for their
      users), so it fails for some users some of the time. This happens when
      more than one provider serves the zone but only one signs it. Take the
      unsigned provider's nameservers out of the zone's delegation (the NS
      records at the parent that say which nameservers serve the zone), at the
      parent and in the zone's NS records, or remove the DS until they're gone.
    Passed:
      The parent has 1 DS record for the zone, found with the system's resolver,
        which may answer from its cache
      The parent's delegation matches the zone's own NS records, 2 nameservers
      Every nameserver address answered for the zone, 2 in all
      Every DS record at the parent matches a key the nameservers serve, so the
        chain of trust (the DS record at the parent vouches for one of the
        zone's keys, and that key signs the zone's other keys) holds
      The DNSKEY records (the zone's public keys, served by its own nameservers)
        are validly signed by the key the parent's DS record points at
      The SOA record is validly signed by one of the zone's keys
      All of the zone's signatures (RRSIG records, which let resolvers check
        that an answer came from the key holder unchanged) are in their validity
        period, the first expires 2026-01-31 00:00 UTC
      The served DNSKEY records match the keys the provider reports
      Every DS record at the parent matches a key the provider reports
      The parent's DS records point at keys the provider has in use
      Every DS record at the parent uses a suitable digest type, SHA-256 or
        SHA-384
      dnssec.enabled (true) is consistent with what the nameservers serve
  dnssec.enabled: true
  Parent DS lookup found 1 DS record(s), one resolver's view, it may be cached
  Target signer
    Signing: yes
    In progress: no
    DS withdrawal requested: no
    Parent DS seen by the provider: not reported by signer
    Can stop signing: yes
    Provider state: ACTIVE
    Key ksk, key tag 64661, algorithm 13, state active
      DNSKEY 257 3 13 jBG87dYueqkMwk/UP9ELGx5KCm4K3l5TVKCF6Uv/y4MMl/xRWfiJelKGGC5/96fxlKJpK11hjBWdlNciEc9Gcg==
      signed.tests. IN DS 64661 13 2 947d734398f4251b604c90912869b976a74b470846344e5822bec0823cad09a4 ; published at parent
    Key zsk, key tag 56390, algorithm 13, state active
      DNSKEY 256 3 13 uHiS+2QQ8ttkUZGQGkazEpAX9+hWhh0wm801UVFaVP0NEI8+8P5t8B7pqyqEm/oMRPCWmgL2Njio7hZLjDVbTg==

Publish a DS record at the parent only when its target is signing the zone, its key is active, and only that target's provider's nameservers are in the zone's delegation, since every nameserver there has to serve the signed zone.
'''


def _verify_servers(
    parent,
    unsigned_ns2=False,
    undelegated=False,
    dnskey_rrsigs=(DNSKEY_RRSIG_KSK, DNSKEY_RRSIG_ZSK),
    silent=False,
):
    # the tests. TLD delegates signed.tests. to its two nameservers, which
    # serve it signed, unless unsigned_ns2, or with undelegated answers for
    # it itself without NS records, it's a name inside tests., with silent
    # neither answers
    replies = {
        (VERIFY_TLD, 'signed.tests.', 'NS'): (
            {'aa': True}
            if undelegated
            else dns_referral(
                'signed.tests.',
                list(VERIFY_NS),
                {VERIFY_NS[0]: ['10.3.0.1'], VERIFY_NS[1]: ['10.3.0.2']},
            )
        )
    }
    for address in () if silent else ('10.3.0.1', '10.3.0.2'):
        signed = address == '10.3.0.1' or not unsigned_ns2
        replies.update(
            zone_server_replies(
                address,
                'signed.tests.',
                ns=VERIFY_NS,
                soa=SIGNED_SOA,
                soa_rrsigs=(SOA_RRSIG_ZSK,) if signed else (),
                dnskeys=(KSK_TEXT, ZSK_TEXT) if signed else (),
                dnskey_rrsigs=dnskey_rrsigs if signed else (),
            )
        )
    answers = {
        ('tests.', 'NS'): ['ns.tests.'],
        ('ns.tests.', 'A'): [VERIFY_TLD],
        ('signed.tests.', 'DS'): (
            [ds.to_rdata_text() for ds in parent]
            if parent
            else ds_no_answer('signed.tests.')
        ),
    }
    return FakeAuthoritativeServers(replies), fake_resolve(answers)


VERIFY_UNDELEGATED = '''Zone signed.tests.
  Verdict: Not delegated: the parent zone has no NS records for the zone, so
      resolvers don't use it. The DS record (the record in the parent zone that
      tells validating resolvers which of the zone's keys to trust) at the
      parent has no effect until it's delegated. Next step: add the NS records
      at the parent.
  Checks: 1 warning, 3 skipped, 4 passed
    Warning: The parent has a DS record for the zone but doesn't delegate it
      The nameservers for tests. answer for signed.tests. themselves and have no
      NS records for it, so resolvers never reach the zone's nameservers and
      answer from tests. instead. A DS record only means something alongside a
      delegation (the NS records at the parent that say which nameservers serve
      the zone), so this one has no effect yet. Next step: add NS records for
      signed.tests. to tests., pointing at the signing provider's nameservers.
      If tests. is managed with octoDNS, they go in its zone config as an NS
      record named signed, next to the DS record. If the zone isn't meant to be
      delegated, remove the DS record instead.
    Skipped: The zone's nameservers weren't checked
      The zone isn't delegated, so there are no nameservers to check from the
      parent's side. Run --verify again once it is.
    Skipped: Whether the nameservers serve the zone signed wasn't checked
      The zone isn't delegated, so there are no nameservers to check from the
      parent's side. Run --verify again once it is.
    Skipped: The parent's DS records weren't checked against the keys the
        nameservers serve
      The zone isn't delegated, so there are no nameservers to check from the
      parent's side. Run --verify again once it is.
    Passed:
      The parent has 1 DS record for the zone, found with the system's resolver,
        which may answer from its cache
      Every DS record at the parent matches a key the provider reports
      The parent's DS records point at keys the provider has in use
      Every DS record at the parent uses a suitable digest type, SHA-256 or
        SHA-384
  dnssec.enabled: true
  Parent DS lookup found 1 DS record(s), one resolver's view, it may be cached
  Target signer
    Signing: yes
    In progress: no
    DS withdrawal requested: no
    Parent DS seen by the provider: not reported by signer
    Can stop signing: yes
    Provider state: ACTIVE
    Key ksk, key tag 64661, algorithm 13, state active
      DNSKEY 257 3 13 jBG87dYueqkMwk/UP9ELGx5KCm4K3l5TVKCF6Uv/y4MMl/xRWfiJelKGGC5/96fxlKJpK11hjBWdlNciEc9Gcg==
      signed.tests. IN DS 64661 13 2 947d734398f4251b604c90912869b976a74b470846344e5822bec0823cad09a4 ; published at parent
    Key zsk, key tag 56390, algorithm 13, state active
      DNSKEY 256 3 13 uHiS+2QQ8ttkUZGQGkazEpAX9+hWhh0wm801UVFaVP0NEI8+8P5t8B7pqyqEm/oMRPCWmgL2Njio7hZLjDVbTg==

Publish a DS record at the parent only when its target is signing the zone, its key is active, and only that target's provider's nameservers are in the zone's delegation, since every nameserver there has to serve the signed zone.
'''


class TestCmdDnssecVerify(TestCase):
    def _details(
        self,
        parent,
        unsigned_ns2=False,
        keys=VERIFY_KEYS,
        undelegated=False,
        dnskey_rrsigs=(DNSKEY_RRSIG_KSK, DNSKEY_RRSIG_ZSK),
        state=None,
    ):
        manager = Manager(CONFIG)
        manager.providers['signer'].dnssec_keys_data['signed.tests.'] = keys
        if state is not None:
            manager.providers['signer'].dnssec_state['signed.tests.'] = state
        servers, resolve = _verify_servers(
            parent, unsigned_ns2, undelegated, dnskey_rrsigs
        )
        with (
            servers.patch(),
            patch('dns.resolver.resolve', side_effect=resolve),
            patch('octodns.dnssec_verify.time', return_value=VERIFY_NOW),
        ):
            return manager.dnssec_details(['signed.tests.'], verify=True)

    @needs_cryptography
    def test_to_text(self):
        # the whole report for a healthy zone, one signed without a DS yet
        # and a broken one, these are the samples in docs/dnssec.rst
        for parent, unsigned_ns2, status, expected in (
            ([VERIFY_DS], False, 'secure', VERIFY_SECURE),
            ([], False, 'pending', VERIFY_PENDING),
            ([VERIFY_DS], True, 'broken', VERIFY_BROKEN),
        ):
            details = self._details(parent, unsigned_ns2)
            self.assertEqual(
                status, details['signed.tests.']['verdict']['status']
            )
            self.assertEqual(expected, to_text(details, True, True))

    def test_to_json(self):
        details = self._details([VERIFY_DS], unsigned_ns2=True)
        data = to_json(details)
        self.assertEqual(data, loads(dumps(data)))
        zone = data['signed.tests.']
        self.assertEqual('broken', zone['verdict']['status'])
        self.assertEqual(
            {'id', 'status', 'summary', 'detail'}, set(zone['checks'][0])
        )
        self.assertEqual('nameservers-signed', zone['checks'][0]['id'])

        # without verify
        data = to_json(self._details_unverified())
        self.assertIsNone(data['signed.tests.']['checks'])
        self.assertIsNone(data['signed.tests.']['verdict'])

    def _details_unverified(self):
        manager = Manager(CONFIG)
        return manager.dnssec_details(['signed.tests.'])

    def test_to_records(self):
        # without cryptography nothing's checked, the DS at the parent
        # already is kept
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            details = self._details([VERIFY_DS], unsigned_ns2=True)
        records = to_records(details, True, True)
        self.assertIn(
            '''# DS records for signed.tests.
# Verdict: Broken: Some nameservers serve the zone unsigned while the parent has
# a DS record (the record in the parent zone that tells validating resolvers
# which of the zone's keys to trust).
# Problem: Some nameservers serve the zone unsigned while the parent has a DS
# record
# From target signer, key tag 64661.''',
            records,
        )
        # only problems and warnings
        self.assertNotIn('# Passed', records)
        # the record's the same
        self.assertEqual(
            safe_load(to_records(details, True)), safe_load(records)
        )

    @needs_cryptography
    def test_to_records_target_error(self):
        # the provider's state asks for the DS to be withdrawn, then its keys
        # can't be fetched: nothing new is published, the record is the
        # parent's DS RRset as it is
        import helpers

        def said(details):
            zone = details['signed.tests.']
            return ' '.join(
                [zone['verdict']['summary']]
                + [check['detail'] or '' for check in zone['checks']]
            ).lower()

        state = {'signing': True, 'ds_withdrawal_requested': True}
        reason = 'the provider\'s keys/state couldn\'t be read: signer'
        with patch.object(
            helpers.DnssecProvider,
            '_dnssec_keys',
            side_effect=TimeoutError('timed out'),
        ):
            details = self._details([UNVERIFIED], state=state)
            empty = self._details([], state=state)
        verdict = details['signed.tests.']['verdict']
        self.assertIsNone(verdict['planned_ds'])
        self.assertEqual([], verdict['publishable_ds'])
        self.assertIn(reason, said(details))
        records = to_records(details, True, True)
        self.assertEqual(
            {'signed': {'type': 'DS', 'value': UNVERIFIED}},
            {
                name: {**record, 'value': DsValue(record['value'])}
                for name, record in safe_load(records).items()
            },
        )
        # no DS at the parent: none to publish
        verdict = empty['signed.tests.']['verdict']
        self.assertIs(False, verdict['publish_ds'])
        self.assertIsNone(verdict['planned_ds'])
        self.assertEqual([], verdict['publishable_ds'])
        self.assertIn(reason, said(empty))
        self.assertEqual(
            'skipped',
            next(
                check['status']
                for check in empty['signed.tests.']['checks']
                if check['id'] == 'proposed-ds'
            ),
        )
        self.assertIsNone(safe_load(to_records(empty, True, True)))

    @needs_cryptography
    def test_to_records_unsigned_server(self):
        # a nameserver serves the zone unsigned, no DS can vouch for it, and
        # no change is given: the record is the parent's DS RRset as it is
        details = self._details([VERIFY_DS], unsigned_ns2=True)
        verdict = details['signed.tests.']['verdict']
        self.assertIsNone(verdict['publish_ds'])
        self.assertEqual([], verdict['publishable_ds'])
        self.assertIs(True, verdict['ds_checked'])
        self.assertIsNone(verdict['planned_ds'])
        records = to_records(details, True, True)
        self.assertIn(
            'can\'t vouch for the unsigned zone ns2.signed.tests.',
            verdict['held_ds'][VERIFY_DS.to_rdata_text()],
        )
        self.assertNotIn(
            f'# not included: {VERIFY_DS.to_rdata_text()}', records
        )
        self.assertIn(
            f'# kept, the parent has it: {VERIFY_DS.to_rdata_text()}\n', records
        )
        self.assertIn('complete DS', records)
        self.assertEqual(dict(VERIFY_DS), safe_load(records)['signed']['value'])

    @needs_cryptography
    def test_to_records_not_ready(self):
        # signed without a DS yet, but a nameserver serves it unsigned, the
        # DS is held back
        details = self._details([], unsigned_ns2=True)
        verdict = details['signed.tests.']['verdict']
        self.assertEqual('pending', verdict['status'])
        self.assertIs(False, verdict['publish_ds'])
        records = to_records(details, True, True)
        self.assertIn(
            '# Verdict: Signed, but not ready for a DS record', records
        )
        self.assertIn('# Nothing to publish.\n', records)
        self.assertIn(
            f'# not included: {VERIFY_DS.to_rdata_text()} --verify found it '
            'can\'t vouch for the unsigned zone ns2.signed.tests. (10.3.0.2) '
            'serve\n',
            records,
        )
        self.assertEqual({}, safe_load(records) or {})
        # without --verify it's there as before
        self.assertIn('signed', safe_load(to_records(details, True)) or {})
        # and once ready it's there with --verify too
        details = self._details([])
        self.assertIs(True, details['signed.tests.']['verdict']['publish_ds'])
        self.assertIn('signed', safe_load(to_records(details, True, True)))

    @needs_cryptography
    def test_to_records_key_doesnt_sign(self):
        # the KSK the DS points at doesn't sign the DNSKEY records, the DS is
        # held back with why
        details = self._details([], dnskey_rrsigs=(DNSKEY_RRSIG_ZSK,))
        verdict = details['signed.tests.']['verdict']
        self.assertIs(False, verdict['publish_ds'])
        self.assertEqual([], verdict['publishable_ds'])
        records = to_records(details, True, True)
        self.assertIn(
            f'# not included: {VERIFY_DS.to_rdata_text()} --verify found it '
            'doesn\'t sign the DNSKEY records on ns1.signed.tests. '
            '(10.3.0.1), ns2.signed.tests. (10.3.0.2)\n',
            records,
        )
        self.assertEqual({}, safe_load(records) or {})

    def _rollover_records(
        self,
        served,
        dnskey_signers,
        soa_signers,
        keys,
        parent_ds,
        unsupported=(),
        obs=None,
    ):
        # the records output for a zone signed as given, see
        # test_octodns_dnssec_verify, the target reporting keys, the parent
        # having parent_ds, obs the nameservers' answers otherwise
        from test_octodns_dnssec_verify import (
            ZONE,
            ns2,
            observed,
            server,
            signed_by,
        )

        from octodns import dnssec_verify

        if obs is None:
            kwargs = signed_by(served, dnskey_signers, soa_signers)
            obs = observed(server(**kwargs), ns2(**kwargs))
        real = dnssec_verify._validate

        def validate(dnssec, rrset_, rrsig, keys_, now):
            if rrsig.key_tag in unsupported:
                return 'unsupported'
            return real(dnssec, rrset_, rrsig, keys_, now)

        with patch('octodns.dnssec_verify._validate', validate):
            checks, verdict = dnssec_verify.evaluate(
                ZONE,
                obs,
                parent_ds=parent_ds,
                keys=keys,
                signing=True,
                configured=True,
                enabled=True,
                in_progress=False,
                now=VERIFY_NOW,
            )
        details = self._details([VERIFY_DS])
        zone = details[ZONE]
        zone['targets']['signer']['keys'] = [
            {**key, 'parent_ds': [ds for ds in key['ds'] if ds in parent_ds]}
            for key in keys
        ]
        reported = [ds for key in keys for ds in key['ds']]
        zone['parent_ds'] = list(parent_ds)
        zone['parent_ds_unmatched'] = [
            ds for ds in parent_ds if ds not in reported
        ]
        zone['parent_ds_unverified'] = []
        zone['verdict'] = verdict
        zone['checks'] = checks
        return verdict, to_records(details, True, True)

    @needs_cryptography
    def test_to_records_planned(self):
        # under --verify with DS records at the parent the record is the
        # parent's complete DS RRset after the next step: what's there, plus
        # the plan's addition, less its removals
        from test_octodns_dnssec_verify import (
            OTHER_DS,
            _no_worse,
            _oracle,
            ds_for,
            make_key,
            ns2,
            observed,
            provider_key,
            server,
            sha1_ds,
            signed_by,
        )

        def values(records):
            record = (safe_load(records) or {}).get('signed')
            if record is None:
                return set()
            found = record.get('values') or [record['value']]
            return {DsValue(v).to_rdata_text() for v in found}

        k8, z8 = make_key(8), make_key(8, flags=256)
        a, b, z = make_key(), make_key(), make_key(flags=256)
        # algorithm 8's DS at the parent, ns1 signs the keys with 8 and 13
        # and the SOA with 13 only, ns2 times out: the alg 8 DS stays, as
        # it is, nothing new
        keys = [
            provider_key(k8, 'active'),
            provider_key(z8, 'active'),
            provider_key(a, 'active'),
            provider_key(z, 'active'),
        ]
        signed = signed_by((k8, z8, a, z), (k8, a), (z,))
        verdict, records = self._rollover_records(
            None,
            None,
            None,
            keys,
            [ds_for(k8)],
            obs=observed(
                server(**signed), ns2(status='no-answer', error='timeout')
            ),
        )
        self.assertIsNone(verdict['planned_ds'])
        self.assertEqual({ds_for(k8).to_rdata_text()}, values(records))
        self.assertIn(f'# not included: {ds_for(a).to_rdata_text()} ', records)
        # a rollover, a's retired and gone, b's served: the next step's set,
        # a and b, a to be removed once b's visible
        keys = [
            provider_key(a, 'retired'),
            provider_key(b, 'active'),
            provider_key(z, 'active'),
        ]
        verdict, records = self._rollover_records(
            (b, z), (b,), (z,), keys, [ds_for(a)]
        )
        self.assertEqual(
            {ds_for(a).to_rdata_text(), ds_for(b).to_rdata_text()},
            values(records),
        )
        self.assertIn(
            f'# remove once the new DS is visible at the parent, then run '
            f'--verify again: {ds_for(a).to_rdata_text()}\n',
            records,
        )
        # removing a stale DS: the record leaves it out
        keys = [provider_key(a, 'active'), provider_key(z, 'active')]
        verdict, records = self._rollover_records(
            (a, z), (a,), (z,), keys, [ds_for(a), OTHER_DS]
        )
        self.assertEqual({ds_for(a).to_rdata_text()}, values(records))
        self.assertIn(
            f'# left out, --verify\'s plan removes it: '
            f'{OTHER_DS.to_rdata_text()}\n',
            records,
        )
        # no plan: exactly the parent's, a DS the provider doesn't report
        # kept, with a comment
        verdict, records = self._rollover_records(
            (a, z), (a,), (z,), keys, [ds_for(a)]
        )
        self.assertIsNone(verdict['planned_ds'])
        self.assertEqual({ds_for(a).to_rdata_text()}, values(records))
        # ns2 wasn't checked: the stale DS no key of the provider's matches
        # stays too
        signed = signed_by((a, z), (a,), (z,))
        verdict, records = self._rollover_records(
            None,
            None,
            None,
            keys,
            [ds_for(a), OTHER_DS],
            obs=observed(
                server(**signed), ns2(status='no-answer', error='timeout')
            ),
        )
        self.assertIsNone(verdict['planned_ds'])
        self.assertEqual(
            {ds_for(a).to_rdata_text(), OTHER_DS.to_rdata_text()},
            values(records),
        )
        self.assertIn(
            f'# kept, the parent has it: {OTHER_DS.to_rdata_text()}\n', records
        )
        # the enable flow: the DS to publish
        verdict, records = self._rollover_records((a, z), (a,), (z,), keys, [])
        self.assertIs(True, verdict['publish_ds'])
        self.assertEqual({ds_for(a).to_rdata_text()}, values(records))
        # the provider shows no keys, b's DS may be placed ahead of a switch
        # to b: it's kept, its removal conditional
        caveat = (
            f'# kept: remove it only if no key rollover that needs it is '
            f'under way: {ds_for(b).to_rdata_text()}\n'
        )
        verdict, records = self._rollover_records(
            (a, z), (a,), (z,), [], [ds_for(a), ds_for(b)]
        )
        self.assertEqual(
            {ds_for(a).to_rdata_text(), ds_for(b).to_rdata_text()},
            values(records),
        )
        self.assertIn(caveat, records)
        self.assertNotIn('left out', records)
        # the two-step change: a's added, b's kept, its removal conditional
        verdict, records = self._rollover_records(
            (a, z), (a,), (z,), [], [ds_for(b)]
        )
        self.assertEqual(
            {ds_for(a).to_rdata_text(), ds_for(b).to_rdata_text()},
            values(records),
        )
        self.assertIn(
            f'# kept: once the new DS is visible at the parent, remove it '
            f'only if no key rollover that needs it is under way: '
            f'{ds_for(b).to_rdata_text()}\n',
            records,
        )
        self.assertNotIn('# remove once', records)
        # SHA-1 DS records for a and b: a SHA-256 one for a would make
        # validators ignore both, b's gone after a switch to b, so none's
        # added and the record is the parent's, no worse now or after the
        # switch
        original = [sha1_ds(a), sha1_ds(b)]
        verdict, records = self._rollover_records(
            (a, z), (a,), (z,), [], original
        )
        self.assertEqual(
            {ds.to_rdata_text() for ds in original}, values(records)
        )
        rendered = [
            DsValue(DsValue.from_rdata_text(t)) for t in values(records)
        ]
        for layout in (((a, z), (a,), (z,)), ((b, z), (b,), (z,))):
            kwargs = signed_by(*layout)
            obs = observed(server(**kwargs), ns2(**kwargs))
            self.assertTrue(
                _no_worse(_oracle(original, obs), _oracle(rendered, obs))
            )

    @needs_cryptography
    def test_to_records_algorithm_rollover(self):
        from test_octodns_dnssec_verify import ds_for, make_key, provider_key

        k8, k8b, z8 = make_key(8), make_key(8), make_key(8, flags=256)
        a, z = make_key(), make_key(flags=256)
        keys = [
            provider_key(k8, 'active'),
            provider_key(k8b, 'active'),
            provider_key(z8, 'active'),
            provider_key(a, 'active'),
            provider_key(z, 'active'),
        ]
        served = (k8, k8b, z8, a, z)
        # algorithm 13's signatures can't be checked: only the DS at the
        # parent is emitted, the others couldn't be checked
        verdict, records = self._rollover_records(
            served,
            (k8, k8b, a),
            (z8, z),
            keys,
            [ds_for(k8)],
            unsupported={ds_for(a).key_tag, ds_for(z).key_tag},
        )
        self.assertIs(False, verdict['ds_checked'])
        for held in (k8b, a):
            self.assertIn(
                f'# not included: {ds_for(held).to_rdata_text()} --verify '
                'couldn\'t check it\n',
                records,
            )
        self.assertEqual(
            ds_for(k8).digest, safe_load(records)['signed']['value']['digest']
        )
        # the zone's records aren't signed with algorithm 13 yet: that's
        # the warning, 13's DS is held back
        verdict, records = self._rollover_records(
            (k8, z8, a, z),
            (k8, a),
            (z8,),
            [
                provider_key(k8, 'retired'),
                provider_key(z8, 'active'),
                provider_key(a, 'active'),
                provider_key(z, 'active'),
            ],
            [ds_for(k8)],
        )
        self.assertIs(True, verdict['ds_checked'])
        self.assertIn(
            '# Warning: The zone\'s records aren\'t signed with algorithm 13 '
            'yet on every\n# nameserver\n',
            records,
        )
        held = (
            f'# not included: {ds_for(a).to_rdata_text()} --verify found it '
            'is for algorithm 13, the zone\'s records aren\'t signed with '
            'algorithm 13 yet on '
        )
        self.assertIn(held, records)
        # with the algorithm 8 key still active the zone's secure, 13's DS
        # is held back with its reason, no check says it
        verdict, records = self._rollover_records(
            (k8, z8, a, z),
            (k8, a),
            (z8,),
            [
                provider_key(k8, 'active'),
                provider_key(z8, 'active'),
                provider_key(a, 'active'),
                provider_key(z, 'active'),
            ],
            [ds_for(k8)],
        )
        self.assertEqual('secure', verdict['status'])
        self.assertIn(held, records)
        self.assertNotIn('see the checks above', records)
        self.assertIn(
            f'# not included: {ds_for(a).to_rdata_text()} --verify found it '
            'is for algorithm 13, the zone\'s records aren\'t signed with '
            'algorithm 13 yet on ns1.signed.tests. (10.3.0.1), '
            'ns2.signed.tests. (10.3.0.2)\n',
            records,
        )

    @needs_cryptography
    def test_to_text_ds_only_provider(self):
        # the provider only reports the KSK by its SHA-384 DS, the parent
        # has the SHA-256 one: the served key links them, it isn't listed as
        # unchecked
        # a retired key with the same tag and algorithm whose own SHA-256
        # DS isn't the parent's: the parent's isn't shown under it
        retired = DsValue(
            DsValue.from_rdata_text(f'{VERIFY_KSK.key_tag} 13 2 {"ab" * 32}')
        )
        keys = [
            {'ds': [VERIFY_KSK.ds('signed.tests.', 4)], 'state': 'active'},
            {'dnskey': VERIFY_ZSK.to_rdata_text(), 'state': 'active'},
            {'ds': [retired], 'state': 'retired'},
        ]
        details = self._details([VERIFY_DS], keys=keys)
        self.assertEqual(
            [VERIFY_DS], details['signed.tests.']['parent_ds_unverified']
        )
        self.assertEqual(
            {
                VERIFY_DS.to_rdata_text(): [
                    VERIFY_KSK.ds('signed.tests.', 4).to_rdata_text()
                ]
            },
            details['signed.tests.']['verdict']['linked_ds'],
        )
        text = to_text(details, True, True)
        self.assertIn(
            'Every DS record at the parent matches a key the provider reports',
            text,
        )
        self.assertNotIn('can\'t be checked against', text)
        # the parent's SHA-256 DS is still shown, at the parent, once, under
        # the key it links to
        self.assertEqual(
            1,
            text.count(
                f'signed.tests. IN DS {VERIFY_DS.to_rdata_text()} ; at '
                'parent\n'
            ),
        )
        records = to_records(details, True, True)
        self.assertNotIn('can\'t be checked against', records)
        # the record is the parent's DS RRset, the provider's SHA-384 DS
        # isn't added
        self.assertNotIn('# at parent, not in this record', records)
        self.assertEqual(dict(VERIFY_DS), safe_load(records)['signed']['value'])
        # without --verify it's against the provider's data alone
        text = to_text(self._details_unverified_keys(keys), True)
        self.assertIn(
            'Parent DS records that can\'t be checked against these keys '
            'from the provider\'s data alone:',
            text,
        )

    def _details_unverified_keys(self, keys):
        manager = Manager(CONFIG)
        manager.providers['signer'].dnssec_keys_data['signed.tests.'] = keys
        servers, resolve = _verify_servers(
            [VERIFY_DS], False, False, (DNSKEY_RRSIG_KSK, DNSKEY_RRSIG_ZSK)
        )
        with patch('dns.resolver.resolve', side_effect=resolve):
            return manager.dnssec_details(['signed.tests.'], check_parent=True)

    def test_to_records_unchecked(self):
        # without cryptography --verify can't check the DS records, the ones
        # not at the parent already are held back
        with patch('octodns.dnssec_verify._load_dnssec', return_value=None):
            details = self._details([])
        verdict = details['signed.tests.']['verdict']
        self.assertEqual([], verdict['publishable_ds'])
        self.assertIs(False, verdict['ds_checked'])
        records = to_records(details, True, True)
        self.assertIn(
            f'# not included: {VERIFY_DS.to_rdata_text()} --verify couldn\'t '
            'check it\n',
            records,
        )
        self.assertEqual({}, safe_load(records) or {})

    @needs_cryptography
    def test_ds_withdrawal_requested(self):
        # the provider was asked to withdraw the DS: the verdict, the
        # parent-ds check and the records all say not to publish
        details = self._details(
            [],
            state={
                'signing': True,
                'in_progress': False,
                'ds_withdrawal_requested': True,
            },
        )
        zone = details['signed.tests.']
        self.assertIs(False, zone['verdict']['publish_ds'])
        self.assertIn('DS withdrawal requested', zone['verdict']['summary'])
        parent_ds = next(c for c in zone['checks'] if c['id'] == 'parent-ds')
        self.assertIn('DS withdrawal requested', parent_ds['detail'])
        records = to_records(details, True, True)
        self.assertIn('# Nothing to publish.\n', records)
        self.assertIn('don\'t publish, DS withdrawal requested', records)

    def test_undelegated_nxdomain(self):
        # the parent says the name doesn't exist, the authoritative DS lookup
        # fails on that, the resolver one finds no DS, the verdict's the
        # same and neither is an error
        rcode = {'aa': True, 'rcode': dns.rcode.NXDOMAIN}
        replies = {
            (VERIFY_TLD, 'signed.tests.', 'NS'): rcode,
            (VERIFY_TLD, 'signed.tests.', 'DS'): rcode,
        }
        for rdtype in ('NS', 'DS'):
            replies[('10.0.0.1', 'signed.tests.', rdtype)] = dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [VERIFY_TLD]}
            )
        resolve = fake_resolve(
            {
                ('tests.', 'NS'): ['ns.tests.'],
                ('ns.tests.', 'A'): [VERIFY_TLD],
                ('signed.tests.', 'DS'): dns.resolver.NXDOMAIN(),
            }
        )
        original = Manager._config_dnssec
        for method in ('authoritative', 'resolver'):

            def config_dnssec(self, manager_config):
                strict, _ = original(self, manager_config)
                return strict, method

            out = StringIO()
            with (
                patch(
                    'sys.argv',
                    [
                        'octodns-dnssec',
                        '--config-file',
                        CONFIG,
                        '--verify',
                        'signed.tests.',
                    ],
                ),
                patch('octodns.cmds.dnssec.stdout', out),
                patch('dns.resolver.resolve', side_effect=resolve),
                patch(
                    'octodns.dnssec.ROOT_SERVERS',
                    (('a.root.', '10.0.0.1', None),),
                ),
                patch.object(Manager, '_config_dnssec', config_dnssec),
                FakeAuthoritativeServers(replies).patch(),
            ):
                code = 0
                try:
                    main()
                except SystemExit as e:
                    code = e.code
            out = out.getvalue()
            self.assertEqual(0, code, method)
            self.assertIn('  Verdict: Not delegated: ', out)
            # the lookup failed on the NXDOMAIN, which the verdict explains
            self.assertIn('  Parent DS lookup failed: ', out)

    def test_undelegated(self):
        # a DS at the parent but no delegation, the sample in docs/dnssec.rst
        details = self._details([VERIFY_DS], undelegated=True)
        self.assertEqual(
            'undelegated', details['signed.tests.']['verdict']['status']
        )
        self.assertEqual(VERIFY_UNDELEGATED, to_text(details, True, True))
        data = to_json(details)
        self.assertEqual(
            'undelegated', data['signed.tests.']['verdict']['status']
        )
        self.assertEqual(
            ('delegation', 'warning'),
            tuple(
                data['signed.tests.']['checks'][0][k] for k in ('id', 'status')
            ),
        )
        records = to_records(details, True, True)
        self.assertIn(
            '''# DS records for signed.tests.
# Verdict: Not delegated: the parent zone has no NS records for the zone, so
''',
            records,
        )
        self.assertIn(
            '''# Warning: The parent has a DS record for the zone but doesn't delegate it
''',
            records,
        )

        # without a DS it's info, the provider's still signing
        details = self._details([], undelegated=True)
        zone = details['signed.tests.']
        self.assertEqual('undelegated', zone['verdict']['status'])
        self.assertEqual(
            'Not delegated: the parent zone has no NS records for the zone, '
            'so resolvers don\'t use it. Next step: add the NS records at the '
            'parent.',
            zone['verdict']['summary'],
        )
        checks = {check['id']: check for check in zone['checks']}
        self.assertEqual('info', checks['delegation']['status'])
        self.assertEqual(
            'The zone isn\'t delegated from its parent',
            checks['delegation']['summary'],
        )

        # neither changes the exit status
        for parent in ([VERIFY_DS], []):
            code, out = self._main(
                '--verify', 'signed.tests.', parent=parent, undelegated=True
            )
            self.assertEqual(0, code)
            self.assertIn('  Verdict: Not delegated: ', out)

    def _main(
        self,
        *args,
        parent=(),
        unsigned_ns2=False,
        undelegated=False,
        silent=False,
    ):
        out = StringIO()
        servers, resolve = _verify_servers(
            parent, unsigned_ns2, undelegated, silent=silent
        )
        with (
            patch(
                'sys.argv', ['octodns-dnssec', '--config-file', CONFIG, *args]
            ),
            patch('sys.stdout', out),
            patch('octodns.cmds.dnssec.stdout', out),
            patch('dns.resolver.resolve', side_effect=resolve),
            patch('octodns.dnssec_verify.time', return_value=VERIFY_NOW),
            patch(
                'helpers.DnssecProvider._dnssec_keys', return_value=VERIFY_KEYS
            ),
            servers.patch(),
        ):
            try:
                main()
            except SystemExit as e:
                return e.code, out.getvalue()
        return 0, out.getvalue()

    def test_main(self):
        # healthy, and signed without a DS yet
        for parent in ([VERIFY_DS], []):
            code, out = self._main('--verify', 'signed.tests.', parent=parent)
            self.assertEqual(0, code)
            self.assertTrue(out.startswith('Zone signed.tests.\n  Verdict: '))
            # it implies --check-parent
            self.assertIn('  Parent DS lookup found ', out)
            self.assertNotIn('weren\'t checked: add --check-parent', out)

        # a problem exits 1, after the full report
        code, out = self._main(
            '--verify', 'signed.tests.', parent=[VERIFY_DS], unsigned_ns2=True
        )
        self.assertEqual(1, code)
        self.assertIn('  Verdict: Broken: ', out)
        self.assertTrue(out.endswith('has to serve the signed zone.\n'))

        for output_format in ('json', 'records'):
            code, out = self._main(
                '--verify',
                '--output-format',
                output_format,
                'signed.tests.',
                parent=[VERIFY_DS],
                unsigned_ns2=True,
            )
            self.assertEqual(1, code)
            self.assertIn('Broken: ', out)

        # an ordinary secure zone's record is the parent's DS RRset
        code, out = self._main(
            '--verify',
            '--output-format',
            'records',
            'signed.tests.',
            parent=[VERIFY_DS],
        )
        self.assertEqual(0, code)
        self.assertEqual(dict(VERIFY_DS), safe_load(out)['signed']['value'])

        # a warning doesn't
        code, out = self._main(
            '--verify', 'signed.tests.', parent=[VERIFY_DS, FOREIGN]
        )
        self.assertEqual(0, code)
        self.assertIn('    Warning: ', out)

        # nor a DS the provider's keys don't match while no nameserver
        # answers, that's no evidence the zone fails
        code, out = self._main(
            '--verify', 'signed.tests.', parent=[FOREIGN], silent=True
        )
        self.assertEqual(0, code)
        self.assertIn('  Verdict: Couldn\'t be verified: ', out)
        self.assertNotIn('Problem: ', out)

        # without --verify the checks aren't made
        code, out = self._main('signed.tests.', parent=[VERIFY_DS])
        self.assertEqual(0, code)
        self.assertNotIn('Verdict', out)
        self.assertTrue(
            out.endswith(
                'The parent and the served zone weren\'t checked: add '
                '--check-parent to look up each zone\'s DS records at its '
                'parent, or --verify to also check its delegation, '
                'nameservers, keys and signatures with live DNS queries.\n'
            )
        )
