#
#
#

from unittest import TestCase

from helpers import SimpleProvider

from octodns.record import Record
from octodns.record.exception import ValidationError
from octodns.record.rr import RdataParseError
from octodns.record.uri import (
    UriNameRfcValidator,
    UriRecord,
    UriValue,
    UriValueRfcValidator,
)
from octodns.zone import Zone


class TestRecordUri(TestCase):
    zone = Zone('unit.tests.', [])

    def test_uri(self):
        a_values = [
            UriValue(
                {
                    'priority': 10,
                    'weight': 11,
                    'target': 'https://server1/foo/bar',
                }
            ),
            UriValue(
                {
                    'priority': 20,
                    'weight': 21,
                    'target': 'https://server2/foo/bar',
                }
            ),
        ]
        a_data = {'ttl': 30, 'values': a_values}
        a = UriRecord(self.zone, '_a._tcp', a_data)
        self.assertEqual('_a._tcp', a.name)
        self.assertEqual('_a._tcp.unit.tests.', a.fqdn)
        self.assertEqual(30, a.ttl)
        self.assertEqual(a_values[0]['priority'], a.values[0].priority)
        self.assertEqual(a_values[0]['weight'], a.values[0].weight)
        self.assertEqual(a_values[0]['target'], a.values[0].target)
        self.assertEqual(a_data, a.data)

        b_value = UriValue(
            {'priority': 30, 'weight': 31, 'target': 'ftp://server3/here'}
        )
        b_data = {'ttl': 30, 'value': b_value}
        b = UriRecord(self.zone, '_b._tcp', b_data)
        self.assertEqual(b_value['priority'], b.values[0].priority)
        self.assertEqual(b_value['weight'], b.values[0].weight)
        self.assertEqual(b_value['target'], b.values[0].target)
        self.assertEqual(b_data, b.data)

        target = SimpleProvider()
        # No changes with self
        self.assertFalse(a.changes(a, target))
        # Diff in priority causes change
        other = UriRecord(
            self.zone, '_a._icmp', {'ttl': 30, 'values': a_values}
        )
        other.values[0].priority = 22
        change = a.changes(other, target)
        self.assertEqual(change.existing, a)
        self.assertEqual(change.new, other)
        # Diff in weight causes change
        other.values[0].priority = a.values[0].priority
        other.values[0].weight = 33
        change = a.changes(other, target)
        self.assertEqual(change.existing, a)
        self.assertEqual(change.new, other)
        # Diff in target causes change
        other.values[0].target = 'ftp://serverX/there'
        change = a.changes(other, target)
        self.assertEqual(change.existing, a)
        self.assertEqual(change.new, other)

        # __repr__ doesn't blow up
        a.__repr__()

    def test_uri_value_rdata_text(self):
        # empty string won't parse
        with self.assertRaises(RdataParseError):
            UriValue.parse_rdata_text('')

        # single word won't parse
        with self.assertRaises(RdataParseError):
            UriValue.parse_rdata_text('nope')

        # 2nd word won't parse
        with self.assertRaises(RdataParseError):
            UriValue.parse_rdata_text('1 2')

        # 4th word won't parse
        with self.assertRaises(RdataParseError):
            UriValue.parse_rdata_text('1 2 3 4')

        # priority and weight not ints
        self.assertEqual(
            {
                'priority': 'one',
                'weight': 'two',
                'target': 'http://uri.unit.tests./',
            },
            UriValue.parse_rdata_text('one two "http://uri.unit.tests./"'),
        )

        # valid
        self.assertEqual(
            {'priority': 1, 'weight': 2, 'target': 'http://uri.unit.tests./'},
            UriValue.parse_rdata_text('1 2 "http://uri.unit.tests./"'),
        )

        # quoted
        self.assertEqual(
            {
                'priority': 1,
                'weight': 2,
                'target': 'ftp://uri.unit.tests./there',
            },
            UriValue.parse_rdata_text('1 2 "ftp://uri.unit.tests./there"'),
        )

        zone = Zone('unit.tests.', [])
        a = UriRecord(
            zone,
            '_uri._tcp',
            {
                'ttl': 32,
                'value': {
                    'priority': 1,
                    'weight': 2,
                    'target': 'ssh://uri.unit.tests./',
                },
            },
        )
        self.assertEqual(1, a.values[0].priority)
        self.assertEqual(2, a.values[0].weight)
        self.assertEqual('ssh://uri.unit.tests./', a.values[0].target)
        self.assertEqual('1 2 "ssh://uri.unit.tests./"', a.values[0].rdata_text)

        # both directions should match
        rdata = '1 2 "https://uri.unit.tests./path/to/it"'
        record = UriRecord(
            zone,
            '_uri._tcp',
            {'ttl': 32, 'value': UriValue.parse_rdata_text(rdata)},
        )
        self.assertEqual(rdata, record.values[0].rdata_text)

    def test_target_case(self):
        zone = Zone('unit.tests.', [])

        # case is preserved, paths etc. are case-sensitive
        target = 'krb5srv:m:kkdcp:https://KDC.unit.tests/KdcProxy'
        record = Record.new(
            zone,
            '_kerberos',
            {
                'type': 'URI',
                'ttl': 32,
                'value': {'priority': 1, 'weight': 2, 'target': target},
            },
        )
        self.assertEqual(target, record.values[0].target)
        self.assertEqual(target, record.data['value']['target'])
        self.assertEqual([f'1 2 "{target}"'], record.to_rrset().rdatas)

    def test_target_encoding(self):
        for target, expected in (
            # the host is idna encoded, the case of the path is preserved
            (
                'https://www.Déjà.unit.tests/Some/Path',
                'https://www.xn--dj-kia8a.unit.tests/Some/Path',
            ),
            # including its first label
            (
                'https://Déjà.unit.tests/Path',
                'https://xn--dj-kia8a.unit.tests/Path',
            ),
            # it's lowercased as a whole, the last letter matters here
            ('https://www.ΟΔΟΣ.gr/Path', 'https://www.xn--pxavbq.gr/Path'),
            # user and port are kept
            (
                'https://User@Déjà.unit.tests:8443/Path',
                'https://User@xn--dj-kia8a.unit.tests:8443/Path',
            ),
            (
                'https://Usér:Pass@www.unit.tests:8443/Path',
                'https://Us%C3%A9r:Pass@www.unit.tests:8443/Path',
            ),
            # everything else is percent-encoded
            (
                'https://www.unit.tests/a.Été.html?Q=é&b#Fé',
                'https://www.unit.tests/a.%C3%89t%C3%A9.html?Q=%C3%A9&b#F%C3%A9',
            ),
            # there's no host here
            ('mailto:André@unit.tests', 'mailto:Andr%C3%A9@unit.tests'),
            # existing escapes are left alone, with and without utf-8
            (
                'https://www.unit.tests/%C3%89t%c3%a9/É',
                'https://www.unit.tests/%C3%89t%c3%a9/%C3%89',
            ),
            (
                'https://www.unit.tests/%C3%89t%c3%a9',
                'https://www.unit.tests/%C3%89t%c3%a9',
            ),
        ):
            value = UriValue({'priority': 1, 'weight': 2, 'target': target})
            self.assertEqual(expected, value.target)
            # encoding it again doesn't change it
            self.assertEqual(expected, UriValue(value).target)

        # template placeholders still work
        value = UriValue(
            {
                'priority': 1,
                'weight': 2,
                'target': 'https://Déjà.{zone_name}/É/{needle}',
            }
        )
        self.assertEqual(
            'https://xn--dj-kia8a.unit.tests/%C3%89/42',
            value.template({'zone_name': 'unit.tests', 'needle': 42}).target,
        )

    def test_uri_value(self):
        a = UriValue({'priority': 0, 'weight': 0, 'target': 'tel:123-123-1234'})
        b = UriValue({'priority': 1, 'weight': 0, 'target': 'tel:123-123-1234'})
        c = UriValue({'priority': 0, 'weight': 2, 'target': 'tel:123-123-1234'})
        e = UriValue({'priority': 0, 'weight': 0, 'target': 'news:mmm.blip'})

        self.assertEqual(a, a)
        self.assertEqual(b, b)
        self.assertEqual(c, c)
        self.assertEqual(e, e)

        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertNotEqual(a, e)
        self.assertNotEqual(b, a)
        self.assertNotEqual(b, c)
        self.assertNotEqual(b, e)
        self.assertNotEqual(c, a)
        self.assertNotEqual(c, b)
        self.assertNotEqual(c, e)
        self.assertNotEqual(e, a)
        self.assertNotEqual(e, b)
        self.assertNotEqual(e, c)

        self.assertTrue(a < b)
        self.assertTrue(a < c)

        self.assertTrue(b > a)
        self.assertTrue(b > c)

        self.assertTrue(c > a)
        self.assertTrue(c < b)

        self.assertTrue(a <= b)
        self.assertTrue(a <= c)
        self.assertTrue(a <= a)
        self.assertTrue(a >= a)

        self.assertTrue(b >= a)
        self.assertTrue(b >= c)
        self.assertTrue(b >= b)
        self.assertTrue(b <= b)

        self.assertTrue(c >= a)
        self.assertTrue(c <= b)
        self.assertTrue(c >= c)
        self.assertTrue(c <= c)

        # Hash
        values = set()
        values.add(a)
        self.assertIn(a, values)
        self.assertNotIn(b, values)
        values.add(b)
        self.assertIn(b, values)

    def test_valiation(self):
        # doesn't blow up
        Record.new(
            self.zone,
            '_uri._tcp',
            {
                'type': 'URI',
                'ttl': 600,
                'value': {
                    'priority': 1,
                    'weight': 2,
                    'target': 'telnet://foo.bar.baz.',
                },
            },
        )

        # permit wildcard entries
        Record.new(
            self.zone,
            '*._tcp',
            {
                'type': 'URI',
                'ttl': 600,
                'value': {
                    'priority': 1,
                    'weight': 2,
                    'target': 'http://food.bar.baz.',
                },
            },
        )

        # permit a bare service label, e.g. Kerberos KDC discovery
        # (_kerberos.REALM, MIT krb5 / FreeIPA)
        for name in ('_kerberos', '_kpasswd', '_kerberos-adm'):
            Record.new(
                self.zone,
                name,
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {
                        'priority': 0,
                        'weight': 100,
                        'target': 'krb5srv:m:udp:kdc1.unit.tests.',
                    },
                },
            )

        # bare wildcard is still invalid
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                '*',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {
                        'priority': 1,
                        'weight': 2,
                        'target': 'http://foo.bar.baz.',
                    },
                },
            )
        self.assertEqual(['invalid name for URI record'], ctx.exception.reasons)

        # invalid name
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'neup',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {
                        'priority': 1,
                        'weight': 2,
                        'target': 'http://foo.bar.baz.',
                    },
                },
            )
        self.assertEqual(['invalid name for URI record'], ctx.exception.reasons)

        # missing priority
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                '_uri._tcp',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {'weight': 2, 'target': 'blip://foo.bar.baz.'},
                },
            )
        self.assertEqual(['missing priority'], ctx.exception.reasons)

        # invalid priority
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                '_uri._tcp',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {
                        'priority': 'foo',
                        'weight': 2,
                        'target': 'http://foo.bar.baz.',
                    },
                },
            )
        self.assertEqual(['invalid priority "foo"'], ctx.exception.reasons)

        # missing weight
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                '_uri._tcp',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {'priority': 1, 'target': 'telnet://foo.bar.baz.'},
                },
            )
        self.assertEqual(['missing weight'], ctx.exception.reasons)
        # invalid weight
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                '_uri._tcp',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {
                        'priority': 1,
                        'weight': 'foo',
                        'target': 'http://foo.bar.baz.',
                    },
                },
            )
        self.assertEqual(['invalid weight "foo"'], ctx.exception.reasons)

        # missing target
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                '_uri._tcp',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {'priority': 1, 'weight': 2},
                },
            )
        self.assertEqual(['missing target'], ctx.exception.reasons)
        # invalid target
        # pretty much anything is valid in the general case for a URI

        # falsey target
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                '_uri._tcp',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {'priority': 1, 'weight': 2, 'target': ''},
                },
            )
        self.assertEqual(['missing target'], ctx.exception.reasons)

        # target must be a valid URI

    def test_rfc_value_validator_not_in_defaults(self):
        registered = Record.registered_validators()
        uri_value_ids = set(v.id for v in registered['value'].get('URI', []))
        self.assertNotIn('uri-value-rfc', uri_value_ids)

    def test_value_rfc_validator(self):
        validate = UriValueRfcValidator('uri-value-rfc').validate

        # valid
        self.assertEqual(
            [],
            validate(
                UriValue,
                [{'priority': 0, 'weight': 65535, 'target': 'http://x.'}],
                'URI',
            ),
        )

        # priority out of range
        self.assertEqual(
            ['invalid priority "70000"; must be 0-65535'],
            validate(
                UriValue,
                [{'priority': 70000, 'weight': 2, 'target': 'http://x.'}],
                'URI',
            ),
        )

        # weight out of range
        self.assertEqual(
            ['invalid weight "70000"; must be 0-65535'],
            validate(
                UriValue,
                [{'priority': 1, 'weight': 70000, 'target': 'http://x.'}],
                'URI',
            ),
        )

        # priority non-integer
        self.assertEqual(
            ['invalid priority "nope"'],
            validate(
                UriValue,
                [{'priority': 'nope', 'weight': 2, 'target': 'http://x.'}],
                'URI',
            ),
        )

        # weight non-integer
        self.assertEqual(
            ['invalid weight "nope"'],
            validate(
                UriValue,
                [{'priority': 1, 'weight': 'nope', 'target': 'http://x.'}],
                'URI',
            ),
        )

        # missing target
        self.assertEqual(
            ['missing target'],
            validate(UriValue, [{'priority': 1, 'weight': 2}], 'URI'),
        )

        # empty target
        self.assertEqual(
            ['missing target'],
            validate(
                UriValue, [{'priority': 1, 'weight': 2, 'target': ''}], 'URI'
            ),
        )

        # missing all fields
        self.assertEqual(
            ['missing priority', 'missing weight', 'missing target'],
            validate(UriValue, [{}], 'URI'),
        )

    def test_rfc_value_validator_opt_in(self):
        zone = Zone('unit.tests.', [])
        Record.enable_validators(['legacy'])
        Record.enable_validator('uri-value-rfc', types=['URI'])
        try:
            # priority out of range — only RFC validator catches
            with self.assertRaises(ValidationError) as ctx:
                Record.new(
                    zone,
                    '_uri._tcp',
                    {
                        'type': 'URI',
                        'ttl': 600,
                        'value': {
                            'priority': 70000,
                            'weight': 2,
                            'target': 'http://x.',
                        },
                    },
                )
            self.assertEqual(
                ['invalid priority "70000"; must be 0-65535'],
                ctx.exception.reasons,
            )
            # weight out of range — only RFC validator catches
            with self.assertRaises(ValidationError) as ctx:
                Record.new(
                    zone,
                    '_uri._tcp',
                    {
                        'type': 'URI',
                        'ttl': 600,
                        'value': {
                            'priority': 1,
                            'weight': 70000,
                            'target': 'http://x.',
                        },
                    },
                )
            self.assertEqual(
                ['invalid weight "70000"; must be 0-65535'],
                ctx.exception.reasons,
            )
            # valid passes
            Record.new(
                zone,
                '_uri._tcp',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {
                        'priority': 1,
                        'weight': 2,
                        'target': 'http://x.',
                    },
                },
            )
        finally:
            Record.disable_validator('uri-value-rfc', types=['URI'])

    def test_rfc_name_validator_not_in_defaults(self):
        registered = Record.registered_validators()
        uri_record_ids = set(v.id for v in registered['record'].get('URI', []))
        self.assertNotIn('uri-name-rfc', uri_record_ids)

    def test_name_rfc_validator(self):
        validate = UriNameRfcValidator('uri-name-rfc').validate

        def check(name):
            return validate(UriRecord, name, f'{name}.unit.tests.', {})

        for name in (
            # RFC 6335 service + protocol
            '_ftp._tcp',
            '_http._tcp',
            '_xmpp-client._tcp',
            '_a._tcp',
            '_a1._tcp',
            # RFC 6335 allows a leading digit
            '_9pfs._tcp',
            '_3com-amp3',
            # Enumservice type with no subtype, e.g. Kerberos KDC discovery
            '_kerberos',
            '_kpasswd',
            '_kerberos-adm',
            # Enumservice type and subtypes, reversed, one label each
            '_c._b._a',
            # Enumservice labels may be up to 32 characters
            '_' + 'a' * 32,
            '_sixteen-chars-xx',
            # Enumservice allows `--`, RFC 6335 doesn't, either is enough
            '_f--p._tcp',
            # service labels below the zone apex, at host `corp`/`region1`
            '_kerberos.corp',
            '_ftp._tcp.region1',
            '_ftp.tcp',
            # wildcard first label
            '*._tcp',
            '*._kerberos.corp',
            # case-insensitive
            '_FTP._TCP',
        ):
            self.assertEqual([], check(name), name)

        # no leading _ label
        for name in ('', 'kerberos', 'ftp._tcp', 'ftp.tcp', '*', '*.corp'):
            self.assertEqual(
                ['URI name must start with a _service label'], check(name), name
            )

        for label in (
            # empty after the underscore
            '_',
            # too long
            '_' + 'a' * 33,
            # leading or trailing hyphen
            '_-ftp',
            '_ftp-',
            # non US-ASCII
            '_kérberos',
            '_krb٣',
            # other characters
            '_ftp_x',
            '_ftp*',
            # E2U is reserved (RFC 6117 §11.8)
            '_e2u',
            '_E2U',
            '_e2u-sip',
        ):
            self.assertEqual(
                [f'invalid URI service label "{label}"'], check(label), label
            )

        # every label in the leading run is checked, in order
        self.assertEqual(
            [
                'invalid URI service label "_b-"',
                'invalid URI service label "_e2u"',
            ],
            check('_c._b-._e2u.host'),
        )

    def test_rfc_name_validator_opt_in(self):
        zone = Zone('unit.tests.', [])
        Record.enable_validators(['legacy'])
        Record.enable_validator('uri-name-rfc', types=['URI'])
        try:
            with self.assertRaises(ValidationError) as ctx:
                Record.new(
                    zone,
                    '_ftp-._tcp',
                    {
                        'type': 'URI',
                        'ttl': 600,
                        'value': {
                            'priority': 1,
                            'weight': 2,
                            'target': 'ftp://x.',
                        },
                    },
                )
            self.assertEqual(
                ['invalid URI service label "_ftp-"'], ctx.exception.reasons
            )

            Record.new(
                zone,
                '_ftp._tcp',
                {
                    'type': 'URI',
                    'ttl': 600,
                    'value': {'priority': 1, 'weight': 2, 'target': 'ftp://x.'},
                },
            )
        finally:
            Record.disable_validator('uri-name-rfc', types=['URI'])


class TestUriValue(TestCase):

    def test_template(self):
        value = UriValue(
            {'priority': 10, 'weight': 11, 'target': 'no_placeholders'}
        )
        got = value.template({'needle': 42})
        self.assertIs(value, got)

        value = UriValue(
            {
                'priority': 10,
                'weight': 11,
                'target': 'http://has_{needle}_placeholder/some/path',
            }
        )
        got = value.template({'needle': 42})
        self.assertIsNot(value, got)
        self.assertEqual('http://has_42_placeholder/some/path', got.target)
