#
#
#

import sys
from subprocess import run
from unittest import TestCase

from octodns.record import Record
from octodns.record.dnskey import DnskeyValue, parse_ds
from octodns.record.ds import DsValue
from octodns.record.rr import RdataParseError

# Root zone KSK-2017 and KSK-2024, with DS digests from IANA's
# https://data.iana.org/root-anchors/root-anchors.xml
ROOT_KSK_2017 = (
    'AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7Hrx'
    'RixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyW'
    'bRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b5'
    '8Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmS'
    'VIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1Ak'
    'UTV74bU='
)
ROOT_KSK_2017_DS = (
    'E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D'
)
ROOT_KSK_2024 = (
    'AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJN'
    'nOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6'
    'irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5o'
    'UKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX'
    '2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayff'
    'KC73PYc='
)
ROOT_KSK_2024_DS = (
    '683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16'
)

# RFC 6605 section 6.1, ECDSA P-256 with SHA-256 and a SHA-256 DS
RFC6605_P256 = (
    'GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb'
    'krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=='
)
RFC6605_P256_DS = (
    'b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17'
)
# RFC 6605 section 6.2, ECDSA P-384 with SHA-384 and a SHA-384 DS
RFC6605_P384 = (
    'xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1'
    'w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8'
    '/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40'
)
RFC6605_P384_DS = (
    '72d7b62976ce06438e9c0bf319013cf801f09ecc84b8'
    'd7e9495f27e305c6a9b0563a9b5f4d288405c3008a94'
    '6df983d6'
)

# RFC 4034 section 5.4, an RSA/SHA-1 ZSK, key id 60485
RFC4034_ZSK = (
    'AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxe'
    'YCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2'
    'wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw=='
)
# and its SHA-1 DS, owner dskey.example.com.
RFC4034_ZSK_DS = '2BB183AF5F22588179A53B0A98631FAD1A292118'


def _key(flags, algorithm, public_key):
    return DnskeyValue(
        {
            'flags': flags,
            'protocol': 3,
            'algorithm': algorithm,
            'public_key': public_key,
        }
    )


class TestDnskeyValue(TestCase):
    def test_not_a_record_type(self):
        self.assertNotIn('DNSKEY', Record.registered_types())

    def test_fields(self):
        value = DnskeyValue(
            {
                'flags': '257',
                'protocol': '3',
                'algorithm': '13',
                # whitespace is stripped
                'public_key': ' GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb\n'
                'krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== ',
            }
        )
        self.assertEqual(257, value.flags)
        self.assertEqual(3, value.protocol)
        self.assertEqual(13, value.algorithm)
        self.assertEqual(RFC6605_P256, value.public_key)
        self.assertEqual(
            {
                'flags': 257,
                'protocol': 3,
                'algorithm': 13,
                'public_key': RFC6605_P256,
            },
            dict(value),
        )
        self.assertEqual(f'257 3 13 {RFC6605_P256}', value.to_rdata_text())
        self.assertEqual(f'257 3 13 {RFC6605_P256}', repr(value))
        # copy
        self.assertEqual(value, DnskeyValue(value))

    def test_invalid(self):
        good = {
            'flags': 257,
            'protocol': 3,
            'algorithm': 13,
            'public_key': RFC6605_P256,
        }
        for field, bad, msg in (
            ('flags', 'abc', 'invalid DNSKEY flags "abc"'),
            ('flags', None, 'invalid DNSKEY flags "None"'),
            ('flags', 65536, 'invalid DNSKEY flags "65536", must be 0-65535'),
            ('protocol', -1, 'invalid DNSKEY protocol "-1", must be 0-255'),
            # RFC 4034 section 2.1.2
            ('protocol', 2, 'invalid DNSKEY protocol "2", must be 3'),
            ('protocol', 255, 'invalid DNSKEY protocol "255", must be 3'),
            ('algorithm', 256, 'invalid DNSKEY algorithm "256", must be 0-255'),
            (
                'public_key',
                'not base64!',
                'invalid DNSKEY public_key, not valid base64',
            ),
            (
                'public_key',
                'abc',
                'invalid DNSKEY public_key, not valid base64',
            ),
            ('public_key', '  ', 'invalid DNSKEY public_key, empty'),
            # not strings, str() would turn these into valid looking base64
            (
                'public_key',
                None,
                'invalid DNSKEY public_key, expected a string',
            ),
            (
                'public_key',
                True,
                'invalid DNSKEY public_key, expected a string',
            ),
            (
                'public_key',
                1234,
                'invalid DNSKEY public_key, expected a string',
            ),
            (
                'public_key',
                RFC6605_P256.encode(),
                'invalid DNSKEY public_key, expected a string',
            ),
        ):
            data = dict(good)
            data[field] = bad
            with self.assertRaises(ValueError) as ctx:
                DnskeyValue(data)
            self.assertEqual(msg, str(ctx.exception))

        for field in good:
            data = dict(good)
            del data[field]
            with self.assertRaises(ValueError) as ctx:
                DnskeyValue(data)
            self.assertEqual(
                f'invalid DNSKEY, missing {field}', str(ctx.exception)
            )

    def test_rdata_text(self):
        self.assertEqual(
            {
                'flags': 257,
                'protocol': 3,
                'algorithm': 13,
                'public_key': RFC6605_P256,
            },
            DnskeyValue.from_rdata_text(f'257 3 13 {RFC6605_P256}'),
        )
        # presentation format with the key split up
        self.assertEqual(
            {
                'flags': 256,
                'protocol': 3,
                'algorithm': 5,
                'public_key': RFC4034_ZSK,
            },
            DnskeyValue.from_rdata_text(
                '256 3 5 '
                + ' '.join(RFC4034_ZSK[i : i + 24] for i in range(0, 200, 24))
            ),
        )
        # non-int fields are left for the constructor to reject
        self.assertEqual(
            {
                'flags': 'a',
                'protocol': 'b',
                'algorithm': 'c',
                'public_key': 'd',
            },
            DnskeyValue.from_rdata_text('a b c d'),
        )
        for bad in ('', '257', '257 3 13'):
            with self.assertRaises(RdataParseError):
                DnskeyValue.from_rdata_text(bad)

        # round trip
        value = DnskeyValue(
            DnskeyValue.from_rdata_text(f'257 3 13 {RFC6605_P256}')
        )
        self.assertEqual(
            value, DnskeyValue(DnskeyValue.from_rdata_text(repr(value)))
        )

    def test_equality(self):
        a = _key(257, 13, RFC6605_P256)
        self.assertEqual(a, _key(257, 13, RFC6605_P256))
        self.assertNotEqual(a, _key(256, 13, RFC6605_P256))
        self.assertNotEqual(a, _key(257, 14, RFC6605_P256))
        self.assertNotEqual(a, _key(257, 13, RFC6605_P384))
        self.assertTrue(_key(256, 13, RFC6605_P256) < a)

    def test_sep(self):
        self.assertTrue(_key(257, 13, RFC6605_P256).sep)
        self.assertFalse(_key(256, 13, RFC6605_P256).sep)
        # only the SEP bit matters
        self.assertTrue(_key(1, 13, RFC6605_P256).sep)
        self.assertFalse(_key(0, 13, RFC6605_P256).sep)

    def test_ds_eligible(self):
        self.assertEqual(0x0100, DnskeyValue.ZONE_KEY_FLAG)
        self.assertEqual(0x0001, DnskeyValue.SEP_FLAG)
        self.assertEqual(0x0080, DnskeyValue.REVOKE_FLAG)
        for flags, sep, eligible in (
            # zone key with SEP, KSK or CSK
            (257, True, True),
            # ZSK
            (256, False, False),
            # revoked KSK, RFC 5011
            (385, True, False),
            # SEP without the zone key bit
            (1, True, False),
            (0, False, False),
            # other bits don't matter
            (257 | 0x8000, True, True),
        ):
            key = _key(flags, 13, RFC6605_P256)
            self.assertEqual(sep, key.sep, flags)
            self.assertEqual(eligible, key.ds_eligible, flags)

    def test_no_dnssec_import(self):
        # dns.dnssec loads the optional cryptography package when it's
        # installed, and its deprecation warnings fail anything that treats
        # warnings as errors. The provider base class imports this module, so
        # it has to stay out of everything loaded with it, as does the parent
        # DS lookup the manager loads. Checked in a fresh interpreter since
        # other tests may have loaded it already.
        code = (
            'import sys; import octodns.provider.base; import octodns.dnssec; '
            'loaded = [m for m in ("dns.dnssec", "cryptography") '
            'if m in sys.modules]; '
            'sys.exit(", ".join(loaded) or 0)'
        )
        got = run(
            [sys.executable, '-W', 'error', '-c', code],
            capture_output=True,
            text=True,
        )
        self.assertEqual('', got.stderr)
        self.assertEqual(0, got.returncode)

    def test_key_tag(self):
        self.assertEqual(20326, _key(257, 8, ROOT_KSK_2017).key_tag)
        self.assertEqual(38696, _key(257, 8, ROOT_KSK_2024).key_tag)
        self.assertEqual(55648, _key(257, 13, RFC6605_P256).key_tag)
        self.assertEqual(10771, _key(257, 14, RFC6605_P384).key_tag)
        # RFC 4034 section 5.4 example
        self.assertEqual(60485, _key(256, 5, RFC4034_ZSK).key_tag)
        # RSA/MD5, algorithm 1, is the exception in RFC 4034 appendix B.1:
        # the tag is the most significant 16 of the least significant 24
        # bits of the key, here 0x03 0x04 of 01 02 03 04 05
        self.assertEqual(0x0304, _key(256, 1, 'AQIDBAU=').key_tag)
        # an odd number of octets, the last one counts as a high octet
        odd = _key(256, 13, 'AQID')
        self.assertEqual(7, len(odd._rdata_wire()))
        # 0x0100 + 0x030d + 0x0102 + 0x0300
        self.assertEqual(0x080F, odd.key_tag)

    def test_ds(self):
        for key, zone_name, digest_type, expected in (
            (
                _key(257, 8, ROOT_KSK_2017),
                '.',
                2,
                f'20326 8 2 {ROOT_KSK_2017_DS}',
            ),
            (
                _key(257, 8, ROOT_KSK_2024),
                '.',
                2,
                f'38696 8 2 {ROOT_KSK_2024_DS}',
            ),
            (
                _key(257, 13, RFC6605_P256),
                'example.net.',
                2,
                f'55648 13 2 {RFC6605_P256_DS}',
            ),
            # owner name case and a missing trailing dot don't matter
            (
                _key(257, 13, RFC6605_P256),
                'Example.NET',
                2,
                f'55648 13 2 {RFC6605_P256_DS}',
            ),
            (
                _key(257, 14, RFC6605_P384),
                'example.net.',
                4,
                f'10771 14 4 {RFC6605_P384_DS}',
            ),
        ):
            ds = key.ds(zone_name, digest_type=digest_type)
            self.assertIsInstance(ds, DsValue)
            self.assertEqual(
                DsValue(DsValue.from_rdata_text(expected.lower())), ds
            )
            # lower-case hex
            self.assertEqual(ds.digest.lower(), ds.digest)

        # SHA-256 is the default
        key = _key(257, 13, RFC6605_P256)
        self.assertEqual(key.ds('example.net.', 2), key.ds('example.net.'))

        # SHA-1 and unknown digest types aren't supported
        for digest_type in (1, 3, 5, '2'):
            with self.assertRaises(ValueError) as ctx:
                key.ds('example.net.', digest_type)
            self.assertEqual(
                f'unsupported DS digest_type "{digest_type}", supported: 2 (SHA-256), 4 (SHA-384)',
                str(ctx.exception),
            )

    def test_matches_ds(self):
        def ds(text):
            return DsValue(DsValue.from_rdata_text(text))

        zsk = _key(256, 5, RFC4034_ZSK)
        p256 = _key(257, 13, RFC6605_P256)
        p384 = _key(257, 14, RFC6605_P384)

        for key, zone_name, text in (
            # RFC 4034 section 5.4, SHA-1, upper-case hex
            (zsk, 'dskey.example.com.', f'60485 5 1 {RFC4034_ZSK_DS}'),
            # lower-case and owner name case don't matter
            (zsk, 'DSKEY.Example.com', f'60485 5 1 {RFC4034_ZSK_DS.lower()}'),
            # RFC 6605, SHA-256 and SHA-384
            (p256, 'example.net.', f'55648 13 2 {RFC6605_P256_DS}'),
            (p384, 'example.net.', f'10771 14 4 {RFC6605_P384_DS}'),
            # root KSKs
            (_key(257, 8, ROOT_KSK_2017), '.', f'20326 8 2 {ROOT_KSK_2017_DS}'),
            (_key(257, 8, ROOT_KSK_2024), '.', f'38696 8 2 {ROOT_KSK_2024_DS}'),
        ):
            self.assertIs(True, key.matches_ds(zone_name, ds(text)), text)
            # the same DS doesn't match another key or owner
            other = p384 if key is not p384 else p256
            self.assertIs(False, other.matches_ds(zone_name, ds(text)), text)
            self.assertIs(
                False, key.matches_ds('other.example.', ds(text)), text
            )

        # what ds() computes matches
        for digest_type in (2, 4):
            self.assertIs(
                True,
                p256.matches_ds(
                    'example.net.', p256.ds('example.net.', digest_type)
                ),
            )

        # right digest, wrong key tag or algorithm
        self.assertIs(
            False,
            p256.matches_ds(
                'example.net.', ds(f'55649 13 2 {RFC6605_P256_DS}')
            ),
        )
        self.assertIs(
            False,
            p256.matches_ds('example.net.', ds(f'55648 8 2 {RFC6605_P256_DS}')),
        )
        # right key tag and algorithm, wrong digest
        self.assertIs(
            False,
            zsk.matches_ds('dskey.example.com.', ds(f'60485 5 1 {"0" * 40}')),
        )
        # different flags make a different key
        self.assertIs(
            False,
            _key(257, 5, RFC4034_ZSK).matches_ds(
                'dskey.example.com.', ds(f'60485 5 1 {RFC4034_ZSK_DS}')
            ),
        )

        self.assertEqual([1, 2, 4], sorted(DnskeyValue.MATCH_DS_DIGEST_TYPES))

        # digest types that can't be computed can't be verified for the key's
        # tag and algorithm, another key tag or algorithm is still no match
        for digest_type in (0, 3, 5, 6, 255):
            self.assertIsNone(
                p256.matches_ds(
                    'example.net.',
                    ds(f'55648 13 {digest_type} {RFC6605_P256_DS}'),
                )
            )
            self.assertIs(
                False,
                p256.matches_ds(
                    'example.net.',
                    ds(f'55649 13 {digest_type} {RFC6605_P256_DS}'),
                ),
            )
            self.assertIs(
                False,
                p256.matches_ds(
                    'example.net.',
                    ds(f'55648 8 {digest_type} {RFC6605_P256_DS}'),
                ),
            )

        # ds() still refuses SHA-1
        with self.assertRaises(ValueError):
            zsk.ds('dskey.example.com.', 1)

    def test_ds_algorithm_warning(self):
        self.assertEqual(
            {5: 'RSASHA1', 7: 'RSASHA1-NSEC3-SHA1'},
            DnskeyValue.NO_DS_ALGORITHMS,
        )
        self.assertEqual(
            'key tag 60485 uses RSASHA1 (algorithm 5), which RFC 9905 says '
            'not to publish DS records for; move the zone to a current '
            'algorithm such as 13',
            DnskeyValue.ds_algorithm_warning(60485, 5),
        )
        self.assertEqual(
            'key tag 1234 uses RSASHA1-NSEC3-SHA1 (algorithm 7), which RFC '
            '9905 says not to publish DS records for; move the zone to a '
            'current algorithm such as 13',
            DnskeyValue.ds_algorithm_warning(1234, 7),
        )
        for algorithm in (8, 13, 14, 15):
            self.assertIsNone(DnskeyValue.ds_algorithm_warning(1, algorithm))


class TestParseDs(TestCase):
    def test_parse(self):
        expected = DsValue(
            {
                'key_tag': 55648,
                'algorithm': 13,
                'digest_type': 2,
                'digest': RFC6605_P256_DS,
            }
        )
        upper = RFC6605_P256_DS.upper()
        for value in (
            # rdata text, the digest lower-cased
            f'55648 13 2 {upper}',
            # with the digest split into chunks, as dnspython does
            f'55648  13 2 {upper[:32]} {upper[32:]}',
            # dict, ints as strs are fine
            {
                'key_tag': '55648',
                'algorithm': 13,
                'digest_type': 2,
                'digest': upper,
            },
            # DsValue
            DsValue(dict(expected)),
        ):
            got = parse_ds(value)
            self.assertIsInstance(got, DsValue)
            self.assertEqual(expected, got)
            self.assertEqual(RFC6605_P256_DS, got.digest)

        # only the DS fields are kept, legacy field names aren't a DS
        self.assertEqual(
            {
                'key_tag': 55648,
                'algorithm': 13,
                'digest_type': 2,
                'digest': RFC6605_P256_DS,
            },
            dict(parse_ds({**expected, 'flags': 257, 'other': 'x'})),
        )

    def test_invalid(self):
        valid = {
            'key_tag': 55648,
            'algorithm': 13,
            'digest_type': 2,
            'digest': RFC6605_P256_DS,
        }
        for value, msg in (
            (
                '55648 13 2',
                'invalid DS "55648 13 2", expected key_tag algorithm '
                'digest_type digest',
            ),
            ('', 'invalid DS "", expected'),
            (42, 'invalid DS, expected a dict or RDATA text'),
            (None, 'invalid DS, expected a dict or RDATA text'),
            (['55648 13 2 ab'], 'invalid DS, expected a dict or RDATA text'),
            (f'x 13 2 {RFC6605_P256_DS}', 'invalid DS key_tag "x"'),
            (
                f'65536 13 2 {RFC6605_P256_DS}',
                'invalid DS key_tag "65536", must be 0-65535',
            ),
            (
                f'55648 256 2 {RFC6605_P256_DS}',
                'invalid DS algorithm "256", must be 0-255',
            ),
            (
                f'55648 13 -1 {RFC6605_P256_DS}',
                'invalid DS digest_type "-1", must be 0-255',
            ),
            ('55648 13 2 xyz', 'invalid DS digest "xyz", must be hex'),
            ({**valid, 'digest': ''}, 'invalid DS digest "", must be hex'),
            ({**valid, 'digest': 'ab\n'}, 'invalid DS digest "ab\n", must'),
            ({**valid, 'digest': 42}, 'invalid DS digest "42", must be hex'),
            ({**valid, 'digest_type': None}, 'invalid DS digest_type "None"'),
        ):
            with self.assertRaises(ValueError) as ctx:
                parse_ds(value)
            self.assertTrue(
                str(ctx.exception).startswith(msg), str(ctx.exception)
            )
        for field in ('key_tag', 'algorithm', 'digest_type', 'digest'):
            value = dict(valid)
            del value[field]
            with self.assertRaises(ValueError) as ctx:
                parse_ds(value)
            self.assertEqual(f'invalid DS, missing {field}', str(ctx.exception))

    def test_digest_length(self):
        # each fixed-length digest type, the right length is fine, any other
        # isn't
        for digest_type, length in ((1, 40), (2, 64), (4, 96)):
            digest = 'ab' * (length // 2)
            self.assertEqual(
                digest, parse_ds(f'1 13 {digest_type} {digest}').digest
            )
            for bad in (digest[:4], digest[:-2], digest + 'ab', digest + 'a'):
                with self.assertRaises(ValueError) as ctx:
                    parse_ds(f'1 13 {digest_type} {bad}')
                self.assertEqual(
                    f'invalid DS digest "{bad}", must be {length} hex '
                    f'characters for digest_type {digest_type}',
                    str(ctx.exception),
                )
                # lenient mode only checks the structure
                self.assertEqual(
                    bad, parse_ds(f'1 13 {digest_type} {bad}', False).digest
                )
        # the truncated DS of a key reported only by its DS
        with self.assertRaises(ValueError) as ctx:
            parse_ds('55648 13 2 b4c8')
        self.assertEqual(
            'invalid DS digest "b4c8", must be 64 hex characters for '
            'digest_type 2',
            str(ctx.exception),
        )

        # other digest types need an even length
        for digest_type in (3, 5, 255):
            self.assertEqual(
                'abcd', parse_ds(f'1 13 {digest_type} abcd').digest
            )
            with self.assertRaises(ValueError) as ctx:
                parse_ds(
                    {
                        'key_tag': 1,
                        'algorithm': 13,
                        'digest_type': digest_type,
                        'digest': 'abc',
                    }
                )
            self.assertEqual(
                'invalid DS digest "abc", must have an even number of hex '
                'characters',
                str(ctx.exception),
            )
            self.assertEqual(
                'abc', parse_ds(f'1 13 {digest_type} abc', strict=False).digest
            )

        # digest type 0 is reserved
        with self.assertRaises(ValueError) as ctx:
            parse_ds(f'1 13 0 {"ab" * 32}')
        self.assertEqual(
            'invalid DS digest_type "0", it\'s reserved', str(ctx.exception)
        )
        self.assertEqual(0, parse_ds('1 13 0 abc', strict=False).digest_type)
