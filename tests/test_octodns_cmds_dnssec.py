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

import dns.resolver
from dns.rdata import from_text as Rdata_from_text
from helpers import TemporaryDirectory, ds_no_answer

from octodns.cmds.dnssec import (
    main,
    publish_blocker,
    to_json,
    to_records,
    to_text,
)
from octodns.idna import idna_decode
from octodns.manager import Manager
from octodns.provider.base import BaseProvider
from octodns.provider.yaml import YamlProvider
from octodns.record import Record
from octodns.record.dnskey import DnskeyValue
from octodns.record.ds import DsValue
from octodns.yaml import safe_dump, safe_load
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
    Parent DS seen by the provider: unknown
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
  Parent DS records that can't be checked against these keys:
    signed.tests. IN DS {UNVERIFIED.to_rdata_text()}

Zone scoped.tests.
  dnssec.enabled: true
  Parent DS lookup failed: All nameservers failed to answer the query.
  Target signer2
    Signing: unknown
    In progress: yes
    DS withdrawal requested: no
    Parent DS seen by the provider: unknown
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
            '''  Parent DS records that can't be checked against these keys:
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
    Parent DS seen by the provider: unknown
    Can stop signing: yes
    Provider state: ACTIVE
    Key csk, key tag 2000, algorithm 8, state unknown
      DNSKEY not available from the provider
      signed.tests. IN DS {other.to_rdata_text()} ; not published at parent
    Key ksk, key tag 55648, algorithm 13, state active
      DNSKEY not available from the provider
      signed.tests. IN DS {SHA256.to_rdata_text()} ; published at parent
      signed.tests. IN DS {SHA384.to_rdata_text()} ; not published at parent
  Parent DS records that can't be checked against these keys:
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
                self.assertTrue(out.endswith('has to serve the signed zone.\n'))
            code, out = self._main('--output-format', 'json', 'signed.tests.')
            self.assertEqual(1, code)
            self.assertEqual(
                'forbidden',
                loads(out)['signed.tests.']['targets']['signer']['error'],
            )


RECORDS_CONFIG = join(dirname(__file__), 'config', 'dnssec-records.yaml')

# the comment each records group has after the one naming its parent zone
GROUP_NOTE = '''\
# The --- and this group are a complete file only for a parent with no other
# records. Where the parent has an entry for a name, normally its NS records,
# make it a list holding both records, not a second entry with the same name.\
'''

# the whole records output for the dnssec-records.yaml fixture
RECORDS = f'''---
# Records for the parent zone ., not in this config
{GROUP_NOTE}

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
{GROUP_NOTE}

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
{GROUP_NOTE}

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
{GROUP_NOTE}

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
                '---\n# Records for the parent zone ., not in this config\n'
                f'{GROUP_NOTE}\n\n# DS records for test.\n'
            )
        )
        self.assertIn(
            '\n---\n# Records for the parent zone example.com.\n'
            f'{GROUP_NOTE}\n\n# DS records for a.b.example.com.\n',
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
{GROUP_NOTE}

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
{GROUP_NOTE}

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
{GROUP_NOTE}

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
            f'''---
# Records for the parent zone example.com.
{GROUP_NOTE}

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
            f'''---
# Records for the parent zone example.com.
{GROUP_NOTE}

# DS records for dnssec.example.com.
# Nothing to publish.
# Target signer: no keys reported yet.
''',
            to_records(details, False),
        )

        # a target with only a zone-signing key, which has no DS
        details = self._details(('dnssec.example.com.',))
        target = details['dnssec.example.com.']['targets']['signer']
        zsk = [key for key in target['keys'] if key['role'] == 'zsk']
        self.assertEqual([], zsk[0]['ds'])
        target['keys'] = zsk
        self.assertEqual(
            f'''---
# Records for the parent zone example.com.
{GROUP_NOTE}

# DS records for dnssec.example.com.
# Nothing to publish.
# Target signer: reported 1 key(s), none with a DS record (only keys with the
# SEP flag, key-signing keys, get one).
''',
            to_records(details, False),
        )

        # alongside a target with a DS, it's still named
        details['dnssec.example.com.']['targets']['ksk'] = self._details(
            ('dnssec.example.com.',)
        )['dnssec.example.com.']['targets']['signer']
        records = to_records(details, False)
        self.assertIn(
            '# Target signer: reported 1 key(s), none with a DS record (only '
            'keys with the\n# SEP flag, key-signing keys, get one).\n',
            records,
        )
        self.assertIn('# No record: the zone has several signing ', records)
        self.assertNotIn('type: DS', records)

    def test_to_records_several_targets(self):
        details = self._details(('dnssec.example.com.',))
        zone = details['dnssec.example.com.']
        targets = zone['targets']
        signer = deepcopy(targets['signer'])
        ds = DNSSEC_SHA256.to_rdata_text()
        other = DsValue(DsValue.from_rdata_text(f'4000 13 2 {"44" * 32}'))
        third = {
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
        unsigned = deepcopy(signer)
        unsigned['state']['signing'] = False
        broken = {'state': None, 'keys': [], 'error': 'forbidden'}

        def output(**others):
            targets.clear()
            targets['signer'] = deepcopy(signer)
            targets.update(deepcopy(others))
            return to_records(details, False)

        def expected(*body):
            return '\n'.join(
                (
                    '---',
                    '# Records for the parent zone example.com.',
                    GROUP_NOTE,
                    '',
                    '# DS records for dnssec.example.com.',
                    '# No record: the zone has several signing targets. '
                    'octoDNS doesn\'t support',
                    '# signing a zone at several providers, name the one '
                    'signing provider in the',
                    '# zone\'s dnssec.targets.',
                    *body,
                    '',
                )
            )

        # two targets sharing a KSK, each with its own ZSK, report the same
        # DS records, that doesn't show they serve the same signed zone
        second = deepcopy(signer)
        second['keys'][1]['key_tag'] = 1234
        self.assertEqual(
            expected(
                f'# would publish, target signer: {ds}',
                f'# would publish, target second: {ds}',
            ),
            output(second=second),
        )

        # a third with its own key that isn't signing, as in the docs
        unsigned_third = deepcopy(third)
        unsigned_third['state']['signing'] = False
        self.assertEqual(
            expected(
                f'# would publish, target signer: {ds}',
                f'# would publish, target second: {ds}',
                f'# not included, target third: {other.to_rdata_text()} '
                'don\'t publish, the target isn\'t signing',
            ),
            output(second=signer, third=unsigned_third),
        )

        # a second target with the same key, a third with its own, one that
        # isn't signing, one without keys yet, one that couldn't be read
        self.assertEqual(
            expected(
                f'# would publish, target signer: {ds}',
                f'# would publish, target second: {ds}',
                f'# would publish, target third: {other.to_rdata_text()}',
                '# Target fresh: no keys reported yet.',
                '# Target broken: unable to get its DNSSEC details: forbidden',
                f'# not included, target unsigned: {ds} don\'t publish, the '
                'target isn\'t signing',
            ),
            output(
                second=signer,
                third=third,
                unsigned=unsigned,
                fresh={**third, 'keys': []},
                broken=broken,
            ),
        )

        # several targets with nothing to publish still get the note
        targets.clear()
        targets.update(deepcopy({'unsigned': unsigned, 'broken': broken}))
        self.assertEqual(
            expected(
                '# Target broken: unable to get its DNSSEC details: forbidden',
                f'# not included, target unsigned: {ds} don\'t publish, the '
                'target isn\'t signing',
            ),
            to_records(details, False),
        )

        # the parent has the shared key's SHA-1 DS and its SHA-256, each is
        # listed once, without referring to a record
        output(second=signer, third=third, unsigned=unsigned)
        zone.update(
            parent_ds=[DNSSEC_SHA256, DNSSEC_SHA1],
            parent_ds_unmatched=[],
            parent_ds_unverified=[],
        )
        for target in targets.values():
            for key in target['keys']:
                key['parent_ds'] = (
                    [DNSSEC_SHA256, DNSSEC_SHA1]
                    if key['key_tag'] == 55648
                    else []
                )
        records = to_records(details, True)
        self.assertEqual(
            expected(
                f'# would publish, target signer: {ds}',
                f'# would publish, target second: {ds}',
                f'# would publish, target third: {other.to_rdata_text()}',
                f'# not included, target unsigned: {ds} don\'t publish, the '
                'target isn\'t signing',
                '# Parent DS lookup found 2 DS record(s), one resolver\'s view, '
                'it may be cached',
                f'# published at parent: {ds}',
                f'# not published at parent: {other.to_rdata_text()}',
                '# at parent, not listed as fine to publish: '
                f'{DNSSEC_SHA1.to_rdata_text()}',
            ),
            records,
        )
        self.assertNotIn('this record', records)

        # one target with nothing to publish has no record either
        targets.clear()
        targets['unsigned'] = deepcopy(unsigned)
        for key in targets['unsigned']['keys']:
            key['parent_ds'] = [DNSSEC_SHA1] if key['role'] == 'ksk' else []
        zone.update(parent_ds=[DNSSEC_SHA1])
        records = to_records(details, True)
        self.assertIn(
            '# at parent, not listed as fine to publish: '
            f'{DNSSEC_SHA1.to_rdata_text()}\n',
            records,
        )
        self.assertNotIn('this record', records)

    def test_to_records_unsafe_text(self):
        # provider error text, and a target id, with characters that would
        # end a comment line or that YAML forbids
        error = 'bad\u2028name: x\u0085- y\x1b[31mred\r\nz: 1\x7f'
        with patch(
            'helpers.DnssecProvider._dnssec_keys', side_effect=Exception(error)
        ):
            details = self._details(('dnssec.example.com.',))
        records = to_records(details, False)
        self.assertIn(
            '# Target signer: unable to get its DNSSEC details: bad name: x '
            '- y\\x1b[31mred\n# z: 1\\x7f\n',
            records,
        )
        self.assertIsNone(safe_load(records))

        # alongside a healthy target, whose id is also unsafe
        healthy = self._details(('dnssec.example.com.',))
        targets = details['dnssec.example.com.']['targets']
        targets['ok\u2029: 1'] = healthy['dnssec.example.com.']['targets'][
            'signer'
        ]
        targets['ok\u2029: 1']['keys'][0]['state'] = 'retired'
        records = to_records(details, False)
        self.assertIn('# not included, target ok : 1: 55648 13 2 ', records)
        self.assertIsNone(safe_load(records))

        # the publishable target's id is made safe on its would publish line
        targets['ok\u2029: 1']['keys'][0]['state'] = 'active'
        records = to_records(details, False)
        self.assertIn(
            f'\n# would publish, target ok : 1: {DNSSEC_SHA256.to_rdata_text()}\n',
            records,
        )
        self.assertNotIn('\u2029', records)
        self.assertIsNone(safe_load(records))

        # with a record the output loads as a zone file, holding only it
        del targets['signer']
        records = to_records(details, False)
        self.assertIn('# From target ok : 1, key tag 55648. ', records)
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'example.com.yaml'), 'w') as fh:
                fh.write(records)
            zone = Zone('example.com.', [])
            YamlProvider('test', td.dirname).populate(zone)
        self.assertEqual(
            [('dnssec', 'DS', [DNSSEC_SHA256])],
            [(r.name, r._type, r.values) for r in zone.records],
        )

    def test_to_records_next_to_delegation(self):
        # the parent already has the zone's NS records, the DS record goes
        # into that name's list as the docs and comments say
        records = to_records(self._details(('dnssec.example.com.',)), False)
        ds = safe_load(records)['dnssec']
        parent = {
            'dnssec': [ds, {'type': 'NS', 'values': ['ns1.example.net.']}]
        }
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'example.com.yaml'), 'w') as fh:
                safe_dump(parent, fh)
            zone = Zone('example.com.', [])
            YamlProvider('test', td.dirname).populate(zone)
        self.assertEqual(
            [
                ('dnssec', 'DS', [DNSSEC_SHA256]),
                ('dnssec', 'NS', ['ns1.example.net.']),
            ],
            sorted((r.name, r._type, r.values) for r in zone.records),
        )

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
# Parent DS records that can't be checked against these keys:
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
