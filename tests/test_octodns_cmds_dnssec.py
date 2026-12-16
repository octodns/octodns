#
#
#

from io import StringIO
from json import dumps, loads
from os.path import dirname, join
from unittest import TestCase
from unittest.mock import patch

import dns.resolver
from dns.rdata import from_text as Rdata_from_text
from helpers import ds_no_answer

from octodns.cmds.dnssec import main, publish_blocker, to_json, to_text
from octodns.manager import Manager
from octodns.provider.base import BaseProvider
from octodns.record.dnskey import DnskeyValue
from octodns.record.ds import DsValue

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
