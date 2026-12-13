#
#
#

from unittest import TestCase

from octodns.record import Record
from octodns.record.dnskey import DnskeyValue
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

        # deprecated aliases
        with self.assertWarns(DeprecationWarning):
            self.assertEqual(
                value,
                DnskeyValue(
                    DnskeyValue.parse_rdata_text(f'257 3 13 {RFC6605_P256}')
                ),
            )
        with self.assertWarns(DeprecationWarning):
            self.assertEqual(f'257 3 13 {RFC6605_P256}', value.rdata_text)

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

    def test_key_tag(self):
        self.assertEqual(20326, _key(257, 8, ROOT_KSK_2017).key_tag)
        self.assertEqual(38696, _key(257, 8, ROOT_KSK_2024).key_tag)
        self.assertEqual(55648, _key(257, 13, RFC6605_P256).key_tag)
        self.assertEqual(10771, _key(257, 14, RFC6605_P384).key_tag)
        # RFC 4034 section 5.4 example
        self.assertEqual(60485, _key(256, 5, RFC4034_ZSK).key_tag)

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
