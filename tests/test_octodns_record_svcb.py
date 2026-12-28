#
#
#

import warnings
from io import StringIO
from unittest import TestCase

from dns.rdata import from_text as dns_rdata_from_text
from helpers import SimpleProvider

from octodns.processor.templating import Templating
from octodns.record import Record
from octodns.record.exception import ValidationError
from octodns.record.https import HttpsValue
from octodns.record.rr import RdataParseError, Rrset
from octodns.record.svcb import (
    SUPPORTED_PARAMS,
    SvcbRecord,
    SvcbValue,
    SvcbValueBestPracticeValidator,
    _canonical_svcparam,
    _canonical_svcparamkey,
    _charstring_decode,
    _svcparamvalue_list_from_rdata_text,
    parse_rdata_text_svcparamvalue_list,
    svcparam_to_generic_rdata_text,
    svcparam_value_to_rdata_text,
    validate_svcparam_alpn,
    validate_svcparam_ech,
    validate_svcparam_mandatory,
    validate_svcparam_port,
    validate_svcparam_tls_supported_groups,
)
from octodns.yaml import safe_dump, safe_load
from octodns.zone import Zone


class TestRecordSvcb(TestCase):
    zone = Zone('unit.tests.', [])

    def test_svcb(self):
        aliasmode_value = SvcbValue(
            {'svcpriority': 0, 'targetname': 'foo.example.com.'}
        )
        aliasmode_data = {'ttl': 300, 'value': aliasmode_value}
        a = SvcbRecord(self.zone, 'alias', aliasmode_data)
        self.assertEqual('alias', a.name)
        self.assertEqual('alias.unit.tests.', a.fqdn)
        self.assertEqual(300, a.ttl)
        self.assertEqual(
            aliasmode_value['svcpriority'], a.values[0].svcpriority
        )
        self.assertEqual(aliasmode_value['targetname'], a.values[0].targetname)
        self.assertEqual(aliasmode_value['svcparams'], a.values[0].svcparams)
        self.assertEqual(aliasmode_data, a.data)

        servicemode_values = [
            SvcbValue(
                {
                    'svcpriority': 1,
                    'targetname': 'foo.example.com.',
                    'svcparams': {'port': 8002},
                }
            ),
            SvcbValue(
                {
                    'svcpriority': 2,
                    'targetname': 'foo.example.net.',
                    'svcparams': {'port': 8080},
                }
            ),
        ]
        servicemode_data = {'ttl': 300, 'values': servicemode_values}
        b = SvcbRecord(self.zone, 'service', servicemode_data)
        self.assertEqual('service', b.name)
        self.assertEqual('service.unit.tests.', b.fqdn)
        self.assertEqual(300, b.ttl)
        self.assertEqual(
            servicemode_values[0]['svcpriority'], b.values[0].svcpriority
        )
        self.assertEqual(
            servicemode_values[0]['targetname'], b.values[0].targetname
        )
        self.assertEqual(
            servicemode_values[0]['svcparams'], b.values[0].svcparams
        )
        self.assertEqual(
            servicemode_values[1]['svcpriority'], b.values[1].svcpriority
        )
        self.assertEqual(
            servicemode_values[1]['targetname'], b.values[1].targetname
        )
        self.assertEqual(
            servicemode_values[1]['svcparams'], b.values[1].svcparams
        )
        self.assertEqual(servicemode_data, b.data)

        target = SimpleProvider()
        # No changes with self
        self.assertFalse(b.changes(b, target))
        # Diff in priority causes change
        other = SvcbRecord(
            self.zone, 'service2', {'ttl': 30, 'values': servicemode_values}
        )
        other.values[0].svcpriority = 22
        change = b.changes(other, target)
        self.assertEqual(change.existing, b)
        self.assertEqual(change.new, other)
        # Diff in target causes change
        other.values[0].svcpriority = b.values[0].svcpriority
        other.values[0].targetname = 'blabla.example.com.'
        change = b.changes(other, target)
        self.assertEqual(change.existing, b)
        self.assertEqual(change.new, other)
        # Diff in params causes change
        other.values[0].targetname = b.values[0].targetname
        other.values[0].svcparams = {'port': '8888'}
        change = b.changes(other, target)
        self.assertEqual(change.existing, b)
        self.assertEqual(change.new, other)

        # __repr__ doesn't blow up
        a.__repr__()
        b.__repr__()

    def test_supported_params_legacy_parse_rdata_text_key(self):
        # SUPPORTED_PARAMS is the extension point 3rd-parties use to register
        # custom svcparams. Entries using the pre-1.22.0 `parse_rdata_text`
        # key must keep working, otherwise their parser is silently skipped
        # and the value comes back as a str rather than the expected list.
        SUPPORTED_PARAMS['legacyparam'] = {
            'key_num': 99,
            'validate': lambda *args, **kwargs: [],
            'parse_rdata_text': _svcparamvalue_list_from_rdata_text,
        }
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                data = SvcbValue.from_rdata_text(
                    '1 foo.example.com. legacyparam=x,y'
                )
            self.assertEqual(['x', 'y'], data['svcparams']['legacyparam'])
            self.assertEqual(
                [
                    'The `parse_rdata_text` key in '
                    'SUPPORTED_PARAMS["legacyparam"] is DEPRECATED. Use '
                    '`from_rdata_text` instead. Will be removed in 2.0.'
                ],
                [str(warning.message) for warning in caught],
            )
        finally:
            SUPPORTED_PARAMS.pop('legacyparam')

        # the current key parses the same way without any deprecation notice
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            data = SvcbValue.from_rdata_text('1 foo.example.com. alpn=h2,h3')
        self.assertEqual(['h2', 'h3'], data['svcparams']['alpn'])
        self.assertEqual([], [str(w.message) for w in caught])

    def test_parse_rdata_text_svcparamvalue_list_alias(self):
        # the 1.x alias splits the same way, and still unquotes raw
        # presentation text for anything calling it directly
        for value in ('h2,h3', r'f\\oo\,bar,h2', ''):
            self.assertEqual(
                _svcparamvalue_list_from_rdata_text(value),
                parse_rdata_text_svcparamvalue_list(value),
            )
        self.assertEqual(
            ['h2', 'h3'], parse_rdata_text_svcparamvalue_list('"h2,h3"')
        )
        self.assertEqual(
            ['h2', 'h3'], parse_rdata_text_svcparamvalue_list("'h2,h3'")
        )

    def test_svcb_value_rdata_text(self):
        # empty string won't parse
        with self.assertRaises(RdataParseError):
            SvcbValue.parse_rdata_text('')

        # single word won't parse
        with self.assertRaises(RdataParseError):
            SvcbValue.parse_rdata_text('nope')

        # Double keys are not allowed
        with self.assertRaises(RdataParseError):
            SvcbValue.parse_rdata_text('1 foo.example.com port=8080 port=8084')

        # priority not int
        self.assertEqual(
            {
                'svcpriority': 'one',
                'targetname': 'foo.example.com',
                'svcparams': dict(),
            },
            SvcbValue.parse_rdata_text('one foo.example.com'),
        )

        # valid with params
        self.assertEqual(
            {
                'svcpriority': 1,
                'targetname': 'svcb.unit.tests.',
                'svcparams': {'port': '8080', 'no-default-alpn': None},
            },
            SvcbValue.parse_rdata_text(
                '1 svcb.unit.tests. port=8080 no-default-alpn'
            ),
        )

        # quoted target
        self.assertEqual(
            {
                'svcpriority': 1,
                'targetname': 'svcb.unit.tests.',
                'svcparams': dict(),
            },
            SvcbValue.parse_rdata_text('1 "svcb.unit.tests."'),
        )

        zone = Zone('unit.tests.', [])
        a = SvcbRecord(
            zone,
            'svc',
            {
                'ttl': 32,
                'value': {
                    'svcpriority': 1,
                    'targetname': 'svcb.unit.tests.',
                    'svcparams': {'port': '8080'},
                },
            },
        )
        self.assertEqual(1, a.values[0].svcpriority)
        self.assertEqual('svcb.unit.tests.', a.values[0].targetname)
        self.assertEqual({'port': '8080'}, a.values[0].svcparams)

        # both directions should match
        rdata = '1 svcb.unit.tests. no-default-alpn port=8080 ipv4hint=192.0.2.2,192.0.2.53 key3333=foobar'
        record = SvcbRecord(
            zone, 'svc', {'ttl': 32, 'value': SvcbValue.parse_rdata_text(rdata)}
        )
        self.assertEqual(rdata, record.values[0].rdata_text)

        # both directions should match
        rdata = '0 svcb.unit.tests.'
        record = SvcbRecord(
            zone, 'svc', {'ttl': 32, 'value': SvcbValue.parse_rdata_text(rdata)}
        )
        self.assertEqual(rdata, record.values[0].rdata_text)

        # quoted params need to be correctly handled
        rdata = '1 svcb.unit.tests. no-default-alpn port=8080 ipv4hint="192.0.2.2,192.0.2.53" key3333="foobar"'
        record = SvcbRecord(
            zone, 'svc', {'ttl': 32, 'value': SvcbValue.parse_rdata_text(rdata)}
        )
        self.assertEqual(rdata.replace('"', ''), record.values[0].rdata_text)

    def test_svcb_value_rdata_text_ech_and_quoted_params(self):
        ech = 'dG90YWxseUZha2VFQ0hPcHRpb24='

        # base64 `ech` values can end with a padding `=`, this must be preserved
        self.assertEqual(
            {'svcpriority': 1, 'targetname': '.', 'svcparams': {'ech': ech}},
            SvcbValue.from_rdata_text(f'1 . ech={ech}'),
        )

        # base64 is wrapped in quotes
        self.assertEqual(
            {'svcpriority': 1, 'targetname': '.', 'svcparams': {'ech': ech}},
            SvcbValue.from_rdata_text(f'1 . ech="{ech}"'),
        )

        # full round-trip test
        value = SvcbValue(
            {
                'svcpriority': 1,
                'targetname': 'svcb.unit.tests.',
                'svcparams': {'ech': ech},
            }
        )
        self.assertEqual(f'1 svcb.unit.tests. ech={ech}', value.to_rdata_text())

    def test_svcb_value_rdata_text_dohpath_ohttp(self):
        # dnspython quotes values, and renders key7 and key8 with these names
        rdata = '1 svcb.unit.tests. alpn="h2,h3" dohpath="/dns-query{?dns}" ohttp key3333="foobar"'
        value = SvcbValue.from_rdata_text(rdata)
        self.assertEqual(
            {
                'svcpriority': 1,
                'targetname': 'svcb.unit.tests.',
                'svcparams': {
                    'alpn': ['h2', 'h3'],
                    'dohpath': '/dns-query{?dns}',
                    'ohttp': None,
                    'key3333': 'foobar',
                },
            },
            value,
        )
        record = Record.new(
            self.zone, 'foo', {'type': 'SVCB', 'ttl': 600, 'value': value}
        )
        self.assertEqual(
            rdata.replace('"', ''), record.values[0].to_rdata_text()
        )

        # they can be mandatory, and are sorted by their key numbers
        value['svcparams'] = {
            'key10': 'foo',
            'ohttp': None,
            'dohpath': '/{?dns}',
            'ipv6hint': ['2001:db8::1'],
            'mandatory': ['ohttp', 'dohpath'],
        }
        record = Record.new(
            self.zone, 'foo', {'type': 'SVCB', 'ttl': 600, 'value': value}
        )
        self.assertEqual(
            '1 svcb.unit.tests. mandatory=ohttp,dohpath ipv6hint=2001:db8::1 dohpath=/{?dns} ohttp key10=foo',
            record.values[0].to_rdata_text(),
        )

    def test_svcb_value_unknown_svcparam_lenient(self):
        # an unknown SvcParam comes after the ones that have a key number
        value = {
            'svcpriority': 1,
            'targetname': 'svcb.unit.tests.',
            'svcparams': {
                'nope': 'foo',
                'keyfoo': 'baz',
                'key3333': 'bar',
                'port': 8080,
            },
        }
        record = Record.new(
            self.zone,
            'foo',
            {'type': 'SVCB', 'ttl': 600, 'value': value},
            lenient=True,
        )
        self.assertEqual(
            '1 svcb.unit.tests. port=8080 key3333=bar nope=foo keyfoo=baz',
            record.values[0].to_rdata_text(),
        )
        self.assertIn('nope=foo', repr(record))

    def test_svcb_value_rdata_text_equals_in_value(self):
        # only the first `=` separates the key from the value, any others are
        # part of the value
        for rdata, expected in (
            ('1 . key65000=a=b', 'a=b'),
            ('1 . key65000="a=b"', 'a=b'),
            ('1 . key65000=a==b=', 'a==b='),
        ):
            self.assertEqual(
                {
                    'svcpriority': 1,
                    'targetname': '.',
                    'svcparams': {'key65000': expected},
                },
                SvcbValue.from_rdata_text(rdata),
            )

    # (svcparams, their presentation format), in both directions
    CANONICAL_PARAMS = (
        # safe values are left bare
        ({'alpn': ['h2', 'h3']}, 'alpn=h2,h3'),
        ({'ipv6hint': ['2001:db8::1', '::1']}, 'ipv6hint=2001:db8::1,::1'),
        ({'dohpath': '/dns-query{?dns}'}, 'dohpath=/dns-query{?dns}'),
        ({'dohpath': "it's"}, "dohpath=it's"),
        ({'dohpath': "'"}, "dohpath='"),
        ({'ech': 'dG90YWxseUY='}, 'ech=dG90YWxseUY='),
        # specials
        ({'dohpath': '/q{;dns}', 'ohttp': None}, 'dohpath="/q{;dns}" ohttp'),
        ({'dohpath': '/a(b){?dns}'}, 'dohpath="/a(b){?dns}"'),
        ({'key667': 'hello world'}, 'key667="hello world"'),
        ({'key667': '  x  y ', 'key668': 'z'}, 'key667="  x  y " key668=z'),
        ({'key667': 'say "hi"'}, r'key667="say \"hi\""'),
        ({'key667': '"quoted"'}, r'key667="\"quoted\""'),
        ({'key667': 'a\\b'}, r'key667="a\\b"'),
        ({'key667': 'a\\'}, r'key667="a\\"'),
        ({'key667': r'\097'}, r'key667="\\097"'),
        ({'key667': ''}, 'key667=""'),
        ({'key667': 'a\tb\nc\x7f'}, r'key667="a\009b\010c\127"'),
        ({'key667': 'h\u00e9llo'}, r'key667="h\195\169llo"'),
        ({'key667': "'x'"}, 'key667="\'x\'"'),
        ({'key667': "''"}, 'key667="\'\'"'),
        ({'key667': 'a=b c=d'}, 'key667="a=b c=d"'),
        # RFC 9460 figure 6, an octet that isn't valid UTF-8
        ({'key667': 'hello\udcd2qoo'}, r'key667="hello\210qoo"'),
        # lists, the first is RFC 9460 figure 10
        ({'alpn': [r'f\oo,bar', 'h2']}, r'alpn="f\\\\oo\\,bar,h2"'),
        ({'alpn': ['a;b', 'c d']}, 'alpn="a;b,c d"'),
        ({'alpn': ['a\\', 'b']}, r'alpn="a\\\\,b"'),
        ({'alpn': ['']}, 'alpn=""'),
        ({'alpn': ['', '']}, 'alpn=,'),
    )

    def test_svcparams_quoting_and_escaping(self):
        for params, text in self.CANONICAL_PARAMS:
            with self.subTest(text=text):
                value = SvcbValue(
                    {'svcpriority': 1, 'targetname': '.', 'svcparams': params}
                )
                rdata = f'1 . {text}'
                self.assertEqual(rdata, value.to_rdata_text())
                self.assertEqual(
                    params, SvcbValue.from_rdata_text(rdata)['svcparams']
                )

        # non-str values are rendered as-is
        value = SvcbValue(
            {'svcpriority': 1, 'targetname': '.', 'svcparams': {'port': 443}}
        )
        self.assertEqual('1 . port=443', value.to_rdata_text())

    def test_svcparams_dnspython_round_trip(self):
        # an independent parser sees the same data that we do
        for params, text in self.CANONICAL_PARAMS:
            if params == {'alpn': ['']} or params == {'alpn': ['', '']}:
                # empty alpn ids are invalid on the wire
                continue
            if 'ech' in params:
                # not a real ECHConfigList
                continue
            if '' in params.values():
                # empty and no value are the same thing on the wire, dnspython
                # gives the latter
                continue
            with self.subTest(text=text):
                other = dns_rdata_from_text('IN', 'SVCB', f'1 . {text}')
                got = SvcbValue.from_rdata_text(other.to_text())['svcparams']
                self.assertEqual(params, got)

    def test_svcparams_parsing(self):
        for text, expected in (
            # RFC 9460 figure 5
            ('key667=hello', {'key667': 'hello'}),
            # RFC 9460 figure 7
            (
                'ipv6hint="2001:db8::1,2001:db8::53:1"',
                {'ipv6hint': ['2001:db8::1', '2001:db8::53:1']},
            ),
            # RFC 9460 figure 10, second form
            (r'alpn=f\\\092oo\092,bar,h2', {'alpn': [r'f\oo,bar', 'h2']}),
            # undefined and incomplete list escapes are kept
            (r'alpn="a\\b,c\\"', {'alpn': [r'a\b', 'c\\']}),
            # escapes outside of quotes
            (r'key667=a\ b\;c\"d\032e', {'key667': 'a b;c"d e'}),
            # escapes inside of quotes
            (r'key667="a\ b\;c\"d\032e"', {'key667': 'a b;c"d e'}),
            # only 3 digits are part of the escape
            (r'key667=\0651', {'key667': 'A1'}),
            # raw non-ASCII
            ('key667=h\u00e9llo', {'key667': 'h\u00e9llo'}),
            # empty values
            ('key667= key668=""', {'key667': '', 'key668': ''}),
            ('alpn=', {'alpn': ['']}),
            # single quotes
            ("key667='foo' key668='", {'key667': 'foo', 'key668': "'"}),
            ("alpn='h2,h3'", {'alpn': ['h2', 'h3']}),
            # whitespace
            (
                '  key667=a \t key668\t\tkey669="b \t c" \t',
                {'key667': 'a', 'key668': None, 'key669': 'b \t c'},
            ),
        ):
            with self.subTest(text=text):
                self.assertEqual(
                    {
                        'svcpriority': 1,
                        'targetname': '.',
                        'svcparams': expected,
                    },
                    SvcbValue.from_rdata_text(f' 1\t .  {text}'),
                )

    def test_svcparams_parsing_errors(self):
        for rdata, expected in (
            ('', 'failed to parse'),
            (' \t ', 'failed to parse'),
            ('1 ', 'failed to parse'),
            ('1 . key667="a" key667="b c"', 'key667 is specified twice'),
            ('1 . key667="a b', 'unterminated quoted string'),
            (r'1 . key667="a\"', 'unterminated quoted string'),
            ('1 . key667=a\\', 'trailing backslash'),
            (r'1 . key667=a\12', 'invalid escape'),
            (r'1 . key667="a\12"', 'invalid escape'),
            (r'1 . key667=\1x2', 'invalid escape'),
            (r'1 . key667=\999', 'invalid escape'),
            (r'1 . key667=\256', 'invalid escape'),
        ):
            with self.subTest(rdata=rdata):
                with self.assertRaises(RdataParseError) as ctx:
                    SvcbValue.from_rdata_text(rdata)
                self.assertIn(expected, str(ctx.exception))

    def test_svcparams_rrset_round_trip(self):
        params = {
            'alpn': ['h2', 'f,oo'],
            'port': '443',
            'dohpath': '/q{;dns}',
            'ohttp': None,
            'key667': 'hello "world"',
        }
        for _type in ('SVCB', 'HTTPS'):
            with self.subTest(_type=_type):
                record = Record.new(
                    self.zone,
                    'svc',
                    {
                        'type': _type,
                        'ttl': 300,
                        'value': {
                            'svcpriority': 1,
                            'targetname': 'foo.example.com.',
                            'svcparams': params,
                        },
                    },
                )
                rrset = record.to_rrset()
                self.assertEqual(
                    Rrset(
                        'svc.unit.tests.',
                        _type,
                        300,
                        [
                            r'1 foo.example.com. alpn="h2,f\\,oo" port=443 '
                            r'dohpath="/q{;dns}" ohttp key667="hello \"world\""'
                        ],
                    ),
                    rrset,
                )
                got = Record.from_rrset(self.zone, rrset)
                self.assertEqual(params, got.values[0].svcparams)
                self.assertFalse(record.changes(got, SimpleProvider()))

    def test_svcparams_list_equality(self):
        def value(alpn):
            return SvcbValue(
                {
                    'svcpriority': 1,
                    'targetname': '.',
                    'svcparams': {'alpn': alpn},
                }
            )

        self.assertEqual(value(['f,oo', 'h2']), value(['f,oo', 'h2']))
        self.assertNotEqual(value(['f,oo', 'h2']), value(['f', 'oo', 'h2']))
        self.assertNotEqual(value(['f\\', 'oo']), value(['f,oo']))

    def test_svcparams_to_rdata_text(self):
        def value(svcparams):
            return SvcbValue(
                {
                    'svcpriority': 1,
                    'targetname': 'foo.example.com.',
                    'svcparams': svcparams,
                }
            )

        # none
        self.assertEqual('', value({}).svcparams_to_rdata_text())
        self.assertEqual('1 foo.example.com.', value({}).to_rdata_text())

        # sorted by key number, quoted and escaped as in to_rdata_text
        v = value(
            {
                'key667': 'hello world',
                'port': 443,
                'no-default-alpn': None,
                'alpn': ['h2', 'f,oo'],
            }
        )
        expected = (
            r'alpn="h2,f\\,oo" no-default-alpn port=443 key667="hello world"'
        )
        self.assertEqual(expected, v.svcparams_to_rdata_text())
        self.assertEqual(f'1 foo.example.com. {expected}', v.to_rdata_text())

    def test_svcparam_value_to_rdata_text(self):
        for value, expected, quoted in (
            ('hello', 'hello', '"hello"'),
            ('hello world', '"hello world"', '"hello world"'),
            ('/q{;dns}', '"/q{;dns}"', '"/q{;dns}"'),
            ('a"b\\c', r'"a\"b\\c"', r'"a\"b\\c"'),
            ('', '""', '""'),
            (443, '443', '"443"'),
            (['h2', 'h3'], 'h2,h3', '"h2,h3"'),
            (['f,oo', 'h2'], r'"f\\,oo,h2"', r'"f\\,oo,h2"'),
        ):
            with self.subTest(value=value):
                self.assertEqual(expected, svcparam_value_to_rdata_text(value))
                self.assertEqual(
                    quoted, svcparam_value_to_rdata_text(value, quote=True)
                )
                # either form parses back to the same thing
                for text in (expected, quoted):
                    data = SvcbValue.from_rdata_text(f'1 . key667={text}')
                    got = data['svcparams']['key667']
                    if isinstance(value, list):
                        got = _svcparamvalue_list_from_rdata_text(got)
                    else:
                        value = str(value)
                    self.assertEqual(value, got)

    def test_svcparam_value_to_rdata_text_none(self):
        # no value means the key alone, there's nothing to render
        for quote in (False, True):
            with self.assertRaises(ValueError):
                svcparam_value_to_rdata_text(None, quote=quote)

    def test_svcparams_list_non_string_items(self):
        def value(svcparams):
            return SvcbValue(
                {'svcpriority': 1, 'targetname': '.', 'svcparams': svcparams}
            )

        # converted with str, as scalars are
        self.assertEqual(
            '1 . key667=1,2', value({'key667': [1, 2]}).to_rdata_text()
        )
        self.assertEqual(
            value({'key667': [1, 2]}), value({'key667': ['1', '2']})
        )

    def test_svcparams_list_invalid_items(self):
        def reasons(svcparams):
            with self.assertRaises(ValidationError) as ctx:
                Record.new(
                    self.zone,
                    'foo',
                    {
                        'type': 'SVCB',
                        'ttl': 600,
                        'value': {
                            'svcpriority': 1,
                            'targetname': 'foo.bar.com.',
                            'svcparams': svcparams,
                        },
                    },
                )
            return ctx.exception.reasons

        # these would otherwise be published as their python representation
        for key in ('key667', 'alpn', 'mandatory', 'ipv4hint'):
            for item in (None, True, [1, 2], {'a': 1}):
                with self.subTest(key=key, item=item):
                    self.assertEqual(
                        [f'SvcParam {key} has an invalid list item'],
                        reasons({key: ['x', item]}),
                    )

        # integers aren't addresses in presentation format
        self.assertEqual(
            ['ipv4hint "1" is not a valid IPv4 address'],
            reasons({'ipv4hint': [1]}),
        )
        self.assertEqual(
            ['ipv6hint "1" is not a valid IPv6 address'],
            reasons({'ipv6hint': [1]}),
        )

        # numbers are fine where the key takes them
        record = Record.new(
            self.zone,
            'foo',
            {
                'type': 'SVCB',
                'ttl': 600,
                'value': {
                    'svcpriority': 1,
                    'targetname': 'foo.bar.com.',
                    'svcparams': {'key667': [1, 2.5, 'x']},
                },
            },
        )
        self.assertEqual(
            '1 foo.bar.com. key667=1,2.5,x', record.values[0].to_rdata_text()
        )

    def test_svcparams_single_quote_stripping(self):
        for rdata, expected in (
            ("1 . key667='abc'", 'abc'),
            ("1 . key667=''", ''),
            ("1 . key667='", "'"),
            ("1 . key667='abc", "'abc"),
            # an escaped final quote is part of the value, so nothing wraps it
            (r"1 . key667='abc\'", "'abc'"),
            (r"1 . key667='\'", "''"),
            # an escaped backslash before the final quote doesn't escape it
            (r"1 . key667='abc\\'", 'abc\\'),
            (r"1 . key667='abc\\\'", "'abc\\'"),
        ):
            with self.subTest(rdata=rdata):
                got = SvcbValue.from_rdata_text(rdata)['svcparams']['key667']
                self.assertEqual(expected, got)
                # matches the wire octets a nameserver would use, other than
                # where the quotes are stripped
                value = SvcbValue(
                    {
                        'svcpriority': 1,
                        'targetname': '.',
                        'svcparams': {'key667': got},
                    }
                )
                again = SvcbValue.from_rdata_text(value.to_rdata_text())
                self.assertEqual(got, again['svcparams']['key667'])

    def test_charstring_decode_trailing_backslash(self):
        # _split_fields catches this first when parsing a whole value
        with self.assertRaises(RdataParseError) as ctx:
            _charstring_decode('a\\')
        self.assertIn('trailing backslash', str(ctx.exception))

    def test_svcparam_ech_not_ascii(self):
        # decodes to an octet that isn't Base64, or even ASCII
        zone = Zone('unit.tests.', [])
        for _type in ('SVCB', 'HTTPS'):
            rrset = Rrset('foo.unit.tests.', _type, 300, [r'1 . ech="\255"'])
            with self.assertRaises(ValidationError) as ctx:
                Record.from_rrset(zone, rrset)
            self.assertEqual(
                ['ech SvcParam is invalid Base64'], ctx.exception.reasons
            )
            record = Record.from_rrset(zone, rrset, lenient=True)
            self.assertEqual({'ech': '\udcff'}, record.values[0].svcparams)

    def test_svcparams_non_utf8_yaml_round_trip(self):
        # octets that aren't valid UTF-8 survive a trip through YAML
        data = SvcbValue.from_rdata_text(r'1 . key667="hello\210qoo"')
        buf = StringIO()
        safe_dump({'value': data}, buf)
        loaded = safe_load(buf.getvalue())['value']
        self.assertEqual(data, loaded)
        self.assertEqual(
            r'1 . key667="hello\210qoo"', SvcbValue(loaded).to_rdata_text()
        )

    def test_svcparams_empty_value_equality(self):
        def value(key667):
            return SvcbValue(
                {
                    'svcpriority': 1,
                    'targetname': '.',
                    'svcparams': {'key667': key667},
                }
            )

        # the same on the wire, nameservers render `key667=""` as `key667`
        self.assertEqual(value(''), value(None))
        # as are empty lists, which also render as `key667=""`
        for empty in ([], ['']):
            self.assertEqual(value(empty), value(''))
            self.assertEqual(value(empty), value(None))
            self.assertEqual('1 . key667=""', value(empty).to_rdata_text())
        self.assertNotEqual(value(['x']), value(''))
        self.assertNotEqual(value(''), value('x'))
        self.assertNotEqual(value(None), value('x'))
        self.assertEqual(
            {'key667': None},
            SvcbValue.from_rdata_text(
                dns_rdata_from_text(
                    'IN', 'SVCB', value('').to_rdata_text()
                ).to_text()
            )['svcparams'],
        )

    def test_validate_svcparam_alpn(self):
        # ids are literal values, so there's nothing to escape
        for alpn in (['h2'], ['a;b', 'h2'], ['a\\;b'], ['f,oo', 'c d'], ['😅']):
            self.assertEqual([], validate_svcparam_alpn(alpn))

        self.assertEqual(['missing value(s)'], validate_svcparam_alpn([]))
        self.assertEqual(
            ['missing value(s)'], validate_svcparam_alpn(['h2', None])
        )
        self.assertEqual(['alpn is not a list'], validate_svcparam_alpn('h2'))
        reasons = validate_svcparam_alpn([None, None], validator_id='xyz')
        self.assertEqual(['xyz', 'xyz'], [r.validator_id for r in reasons])

    def test_supported_params_parser_gets_decoded_value(self):
        seen = []

        def parser(value):
            seen.append(value)
            return value.upper()

        SUPPORTED_PARAMS['customparam'] = {
            'key_num': 99,
            'validate': lambda *args, **kwargs: [],
            'from_rdata_text': parser,
        }
        try:
            data = SvcbValue.from_rdata_text(
                r'1 . customparam="a \"b\"\059c" key667'
            )
        finally:
            SUPPORTED_PARAMS.pop('customparam')
        self.assertEqual(['a "b";c'], seen)
        self.assertEqual(
            {'customparam': 'A "B";C', 'key667': None}, data['svcparams']
        )

    def test_svcb_value(self):
        a = SvcbValue(
            {'svcpriority': 0, 'targetname': 'foo.', 'svcparams': dict()}
        )
        b = SvcbValue(
            {'svcpriority': 1, 'targetname': 'foo.', 'svcparams': dict()}
        )
        c = SvcbValue(
            {
                'svcpriority': 0,
                'targetname': 'foo.',
                'svcparams': {'port': 8080, 'no-default-alpn': None},
            }
        )
        d = SvcbValue(
            {
                'svcpriority': 0,
                'targetname': 'foo.',
                'svcparams': {'alpn': ['h2', 'h3'], 'port': 8080},
            }
        )
        e = SvcbValue(
            {
                'svcpriority': 0,
                'targetname': 'mmm.',
                'svcparams': {'ipv4hint': ['192.0.2.1']},
            }
        )

        self.assertEqual(a, a)
        self.assertEqual(b, b)
        self.assertEqual(c, c)
        self.assertEqual(d, d)
        self.assertEqual(e, e)

        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertNotEqual(a, d)
        self.assertNotEqual(a, e)
        self.assertNotEqual(b, a)
        self.assertNotEqual(b, c)
        self.assertNotEqual(b, d)
        self.assertNotEqual(b, e)
        self.assertNotEqual(c, a)
        self.assertNotEqual(c, b)
        self.assertNotEqual(c, d)
        self.assertNotEqual(c, e)
        self.assertNotEqual(d, a)
        self.assertNotEqual(d, b)
        self.assertNotEqual(d, c)
        self.assertNotEqual(d, e)
        self.assertNotEqual(e, a)
        self.assertNotEqual(e, b)
        self.assertNotEqual(e, c)
        self.assertNotEqual(e, d)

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

    def test_svcb_value_equality_tuple_total_order(self):
        # disjoint svcparams used to compare as sets (subset comparison)
        # rather than a total order, so two unequal values could be mutually
        # "not less than" each other
        a = SvcbValue(
            {
                'svcpriority': 1,
                'targetname': 'x.unit.tests.',
                'svcparams': {'alpn': ['h2']},
            }
        )
        b = SvcbValue(
            {
                'svcpriority': 1,
                'targetname': 'x.unit.tests.',
                'svcparams': {'port': '443'},
            }
        )

        self.assertNotEqual(a, b)
        # exactly one direction should hold, not neither
        self.assertTrue(a < b or b < a)
        self.assertFalse(a < b and b < a)

        # ordering is deterministic regardless of the order values are
        # sorted in, since it no longer depends on set iteration order
        self.assertEqual(sorted([a, b]), sorted([b, a]))

    def test_svcb_value_equality_tuple_svcparams_order_independent(self):
        # same svcparams, inserted in different orders, should be equal and
        # produce the same hash
        a = SvcbValue(
            {
                'svcpriority': 1,
                'targetname': 'x.unit.tests.',
                'svcparams': {'alpn': ['h2'], 'port': '443'},
            }
        )
        b = SvcbValue(
            {
                'svcpriority': 1,
                'targetname': 'x.unit.tests.',
                'svcparams': {'port': '443', 'alpn': ['h2']},
            }
        )

        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))

    def test_validation(self):
        # doesn't blow up
        Record.new(
            self.zone,
            'svcb',
            {
                'type': 'SVCB',
                'ttl': 600,
                'value': {'svcpriority': 1, 'targetname': 'foo.bar.baz.'},
            },
        )

        # Wildcards are fine
        Record.new(
            self.zone,
            '*',
            {
                'type': 'SVCB',
                'ttl': 600,
                'value': {'svcpriority': 1, 'targetname': 'foo.bar.baz.'},
            },
        )

        # missing priority
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {'targetname': 'foo.bar.baz.'},
                },
            )
        self.assertEqual(['missing svcpriority'], ctx.exception.reasons)

        # invalid priority
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 'foo',
                        'targetname': 'foo.bar.baz.',
                    },
                },
            )
        self.assertEqual(['invalid priority "foo"'], ctx.exception.reasons)

        # invalid priority (out of range)
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 100000,
                        'targetname': 'foo.bar.baz.',
                    },
                },
            )
        self.assertEqual(['invalid priority "100000"'], ctx.exception.reasons)

        # missing target
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {'type': 'SVCB', 'ttl': 600, 'value': {'svcpriority': 1}},
            )
        self.assertEqual(['missing targetname'], ctx.exception.reasons)

        # missing trailing . is a best-practice check, not legacy
        Record.new(
            self.zone,
            'foo',
            {
                'type': 'SVCB',
                'ttl': 600,
                'value': {'svcpriority': 1, 'targetname': 'foo.bar.baz'},
            },
        )

        # falsey target
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {'svcpriority': 1, 'targetname': ''},
                },
            )
        self.assertEqual(['missing targetname'], ctx.exception.reasons)

        # target must be a valid FQDN
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'bla foo.bar.com.',
                    },
                },
            )
        self.assertEqual(
            ['SVCB targetname "bla foo.bar.com." is not a valid FQDN'],
            ctx.exception.reasons,
        )

        # target can be root label
        Record.new(
            self.zone,
            'foo',
            {
                'type': 'SVCB',
                'ttl': 600,
                'value': {'svcpriority': 1, 'targetname': '.'},
            },
        )

        # Params can't be set for AliasMode
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 0,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {'port': '8000'},
                    },
                },
            )
        self.assertEqual(
            ['svcparams set on AliasMode SVCB record'], ctx.exception.reasons
        )

        # Unknown param
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {'blablabla': '222'},
                    },
                },
            )
        self.assertEqual(['Unknown SvcParam blablabla'], ctx.exception.reasons)

        # Port number invalid
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {'port': 100000},
                    },
                },
            )
        self.assertEqual(
            ['port 100000 is not a valid number'], ctx.exception.reasons
        )

        # Port number not an int
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {'port': 'foo'},
                    },
                },
            )
        self.assertEqual(['port is not a number'], ctx.exception.reasons)

        # no-default-alpn set
        Record.new(
            self.zone,
            'foo',
            {
                'type': 'SVCB',
                'ttl': 600,
                'value': {
                    'svcpriority': 1,
                    'targetname': 'foo.bar.com.',
                    'svcparams': {'no-default-alpn': None},
                },
            },
        )

        # no-default-alpn has value
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {'no-default-alpn': 'foobar'},
                    },
                },
            )
        self.assertEqual(
            ['SvcParam no-default-alpn has value when it should not'],
            ctx.exception.reasons,
        )

        # alpn is broken
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {'alpn': ['h2', None]},
                    },
                },
            )
        self.assertEqual(
            ['SvcParam alpn has an invalid list item'], ctx.exception.reasons
        )

        # svcbvaluelist that is not a list
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {
                            'ipv4hint': '192.0.2.1,192.0.2.2',
                            'ipv6hint': '2001:db8::1',
                            'mandatory': 'ipv6hint',
                            'alpn': 'h2,h3',
                        },
                    },
                },
            )
        self.assertEqual(
            [
                'ipv4hint is not a list',
                'ipv6hint is not a list',
                'mandatory is not a list',
                'alpn is not a list',
            ],
            ctx.exception.reasons,
        )

        # ipv4hint
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {
                            'ipv4hint': ['192.0.2.0', '500.500.30.30']
                        },
                    },
                },
            )
        self.assertEqual(
            ['ipv4hint "500.500.30.30" is not a valid IPv4 address'],
            ctx.exception.reasons,
        )

        # ipv6hint
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {
                            'ipv6hint': ['2001:db8:43::1', 'notanip']
                        },
                    },
                },
            )
        self.assertEqual(
            ['ipv6hint "notanip" is not a valid IPv6 address'],
            ctx.exception.reasons,
        )

        # mandatory
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {
                            'mandatory': ['ipv4hint', 'unknown', 'key4444']
                        },
                    },
                },
            )
        self.assertEqual(
            ['unsupported SvcParam "unknown" in mandatory'],
            ctx.exception.reasons,
        )

        # ech
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {'ech': ' dG90YWxseUZha2VFQ0hPcHRpb24'},
                    },
                },
            )
        self.assertEqual(
            ['ech SvcParam is invalid Base64'], ctx.exception.reasons
        )

        # broken keyNNNN format
        with self.assertRaises(ValidationError) as ctx:
            Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {
                            'key100000': 'foo',
                            'key3333': 'bar',
                            'keyXXX': 'foo',
                        },
                    },
                },
            )
        self.assertEqual(
            [
                'SvcParam key "key100000" has wrong key number',
                'SvcParam key "keyXXX" has wrong format',
            ],
            ctx.exception.reasons,
        )

    def test_validation_dohpath_ohttp(self):
        def new(svcparams):
            return Record.new(
                self.zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': svcparams,
                    },
                },
            )

        def reasons(svcparams):
            with self.assertRaises(ValidationError) as ctx:
                new(svcparams)
            return ctx.exception.reasons

        self.assertEqual(
            ['dohpath "dns-query{?dns}" does not start with "/"'],
            reasons({'dohpath': 'dns-query{?dns}'}),
        )
        for value in ('/dns-query', '/q{?other}', '/q{?foo.dns}', '/q{?dns2}'):
            self.assertEqual(
                [f'dohpath "{value}" does not contain a "dns" variable'],
                reasons({'dohpath': value}),
            )
        for value in (None, 42, ['/dns-query{?dns}']):
            self.assertEqual(
                ['dohpath is not a string'], reasons({'dohpath': value})
            )
        # any RFC 6570 expression with the variable will do
        for value in ('/{dns}', '/q{?dns}', '/q{?foo,dns}', '/q{&dns,foo}'):
            record = new({'dohpath': value})
            self.assertEqual({'dohpath': value}, record.values[0].svcparams)
        self.assertEqual(
            ['SvcParam ohttp has value when it should not'],
            reasons({'ohttp': 'foobar'}),
        )

    def _svcb_value(self, svcparams):
        return SvcbValue(
            {'svcpriority': 1, 'targetname': '.', 'svcparams': svcparams}
        )

    def _svcb_record(self, svcparams, lenient=False):
        return Record.new(
            self.zone,
            'foo',
            {
                'type': 'SVCB',
                'ttl': 600,
                'value': {
                    'svcpriority': 1,
                    'targetname': 'foo.bar.com.',
                    'svcparams': svcparams,
                },
            },
            lenient=lenient,
        )

    def test_canonical_svcparamkey(self):
        for name, param in SUPPORTED_PARAMS.items():
            self.assertEqual(
                name, _canonical_svcparamkey(f'key{param["key_num"]}')
            )
            self.assertEqual(name, _canonical_svcparamkey(name))
        for key, expected in (
            # the digits are compared by value
            ('key07', 'dohpath'),
            ('key00000007', 'dohpath'),
            ('key000', 'mandatory'),
            ('key9', 'tls-supported-groups'),
            # not registered, without leading zeros
            ('key10', 'key10'),
            ('key667', 'key667'),
            ('key0667', 'key667'),
            ('key000065000', 'key65000'),
            ('key100007', 'key100007'),
            # more digits than int() accepts
            (f'key{"7" * 5000}', f'key{"7" * 5000}'),
            # malformed
            ('key', 'key'),
            ('keyx', 'keyx'),
            ('key7x', 'key7x'),
            ('key7\n', 'key7\n'),
            ('key-7', 'key-7'),
            ('key 7', 'key 7'),
            ('KEY7', 'KEY7'),
            ('nope', 'nope'),
            ('', ''),
            # not strings
            (7, 7),
            (None, None),
        ):
            with self.subTest(key=key):
                self.assertEqual(expected, _canonical_svcparamkey(key))

        # registered at runtime
        self.assertEqual('key99', _canonical_svcparamkey('key99'))
        SUPPORTED_PARAMS['customparam'] = {'key_num': 99, 'has_arg': False}
        try:
            self.assertEqual('customparam', _canonical_svcparamkey('key99'))
        finally:
            SUPPORTED_PARAMS.pop('customparam')
        self.assertEqual('key99', _canonical_svcparamkey('key99'))

    def test_svcparams_canonical_keys(self):
        params = {
            'key8': None,
            'key667': 'foo',
            'key7': '/q{?dns}',
            'mandatory': ['key1', 'port', 'key0667', 'key08', 42],
            'port': 443,
            'key1': '\x02h2',
            'key0668': ['a'],
        }
        expected = {
            'ohttp': None,
            'key667': 'foo',
            'dohpath': '/q{?dns}',
            'mandatory': ['alpn', 'port', 'key667', 'ohttp', 42],
            'port': 443,
            'alpn': ['h2'],
            'key668': ['a'],
        }
        value = self._svcb_value(params)
        # as lists to check the order too
        self.assertEqual(list(expected.items()), list(value.svcparams.items()))
        # what was passed in is left alone
        self.assertEqual('key1', params['mandatory'][0])
        self.assertIn('key7', params)

        # setter
        value = self._svcb_value({})
        value.svcparams = params
        self.assertEqual(list(expected.items()), list(value.svcparams.items()))

        # only lists have items to look at
        for mandatory in ('key1', None):
            value = self._svcb_value({'mandatory': mandatory})
            self.assertEqual({'mandatory': mandatory}, value.svcparams)

    def test_svcparams_both_spellings(self):
        # the registered name wins, whatever the order
        for params in (
            {'key7': '/generic{?dns}', 'dohpath': '/named{?dns}'},
            {'dohpath': '/named{?dns}', 'key7': '/generic{?dns}'},
        ):
            with self.subTest(params=params):
                expected = {'dohpath': '/named{?dns}'}
                self.assertEqual(expected, self._svcb_value(params).svcparams)
                value = self._svcb_value({})
                value.svcparams = params
                self.assertEqual(expected, value.svcparams)

                spellings = '" and "'.join(params)
                with self.assertRaises(ValidationError) as ctx:
                    self._svcb_record(params)
                self.assertEqual(
                    [
                        'SvcParam dohpath is specified twice, as '
                        f'"{spellings}"'
                    ],
                    ctx.exception.reasons,
                )
                record = self._svcb_record(params, lenient=True)
                self.assertEqual(expected, record.values[0].svcparams)

    def test_svcparams_generic_numbers_round_trip(self):
        # numbers and lists under a generic key are converted from the octets
        # they'd be rendered as, so what's stored is what reading it back gives
        zone = Zone('unit.tests.', [])
        for svcparams, expected in (
            ({'key3': 12}, {'port': '12594'}),
            ({'key4': 1234}, {'ipv4hint': ['49.50.51.52']}),
            ({'key4': [1234]}, {'ipv4hint': ['49.50.51.52']}),
            # not valid for the key, as written
            ({'key3': 443}, {'key3': 443}),
            ({'key4': [1, 2]}, {'key4': [1, 2]}),
            ({'key667': 12}, {'key667': 12}),
        ):
            with self.subTest(svcparams=svcparams):
                record = Record.new(
                    zone,
                    'foo',
                    {
                        'type': 'SVCB',
                        'ttl': 300,
                        'value': {
                            'svcpriority': 1,
                            'targetname': 'foo.unit.tests.',
                            'svcparams': svcparams,
                        },
                    },
                    # the ones that don't convert aren't valid
                    lenient=True,
                )
                self.assertEqual(expected, record.values[0].svcparams)
                again = Record.from_rrset(zone, record.to_rrset(), lenient=True)
                self.assertFalse(record.changes(again, SimpleProvider()))
                self.assertFalse(again.changes(record, SimpleProvider()))

    def test_svcparams_list_comparison_lenient(self):
        def value(svcparams):
            return SvcbValue(
                {'svcpriority': 1, 'targetname': '.', 'svcparams': svcparams}
            )

        # a number isn't an address, even though the address class takes one
        numeric = value({'ipv6hint': [1]})
        self.assertEqual('1 . ipv6hint=1', numeric.to_rdata_text())
        self.assertNotEqual(numeric, value({'ipv6hint': ['::1']}))
        self.assertEqual(numeric, value({'ipv6hint': ['1']}))

        # a key number with more digits than int() takes
        huge = f'key{"7" * 5000}'
        a = value({'mandatory': [huge, 'alpn']})
        b = value({'mandatory': [huge, 'port']})
        self.assertNotEqual(a, b)
        self.assertEqual(a, value({'mandatory': [huge, 'alpn']}))
        # two values, so that they're sorted while the record is created
        record = Record.new(
            Zone('unit.tests.', []),
            'foo',
            {
                'type': 'SVCB',
                'ttl': 300,
                'values': [
                    {
                        'svcpriority': 1,
                        'targetname': 'foo.unit.tests.',
                        'svcparams': {'mandatory': [huge, 'alpn']},
                    },
                    {
                        'svcpriority': 1,
                        'targetname': 'foo.unit.tests.',
                        'svcparams': {'mandatory': [huge, 'port']},
                    },
                ],
            },
            lenient=True,
        )
        self.assertEqual(2, len(record.values))

    def test_svcparams_list_comparison_normalized(self):
        def value(svcparams):
            return SvcbValue(
                {'svcpriority': 1, 'targetname': '.', 'svcparams': svcparams}
            )

        # mandatory is sorted by key number on the wire
        a = value({'mandatory': ['ipv4hint', 'alpn', 'key667']})
        b = value({'mandatory': ['key667', 'key1', 'ipv4hint']})
        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))
        self.assertNotEqual(a, value({'mandatory': ['ipv4hint', 'alpn']}))
        # rendered as written
        self.assertEqual(
            '1 . mandatory=ipv4hint,alpn,key667', a.to_rdata_text()
        )

        # ipv6 addresses have more than one spelling
        a = value({'ipv6hint': ['2001:0DB8:0:0::1', '::1']})
        b = value({'ipv6hint': ['2001:db8::1', '0:0:0:0:0:0:0:1']})
        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))
        # their order is significant
        self.assertNotEqual(a, value({'ipv6hint': ['::1', '2001:db8::1']}))
        self.assertNotEqual(a, value({'ipv6hint': ['2001:db8::2', '::1']}))
        self.assertEqual('1 . ipv6hint=2001:0DB8:0:0::1,::1', a.to_rdata_text())

        # other lists are compared as written
        self.assertNotEqual(
            value({'alpn': ['h2', 'h3']}), value({'alpn': ['h3', 'h2']})
        )

        # things lenient let through are compared as written
        for svcparams in (
            {'ipv6hint': ['nope', '::1']},
            {'ipv6hint': [1]},
            {'mandatory': [1, 'alpn']},
            {'mandatory': ['alpn', None]},
        ):
            with self.subTest(svcparams=svcparams):
                self.assertEqual(value(svcparams), value(svcparams))
        self.assertNotEqual(
            value({'ipv6hint': ['nope', '::1']}),
            value({'ipv6hint': ['::1', 'nope']}),
        )

    def test_svcparams_both_spellings_not_converted(self):
        # the generic one isn't a valid port, so it stays as written, but it's
        # still key 3 twice on the wire
        params = {'key3': None, 'port': 443}
        with self.assertRaises(ValidationError) as ctx:
            self._svcb_record(params)
        self.assertEqual(
            [
                'SvcParam key3 value is not valid wire-format data for port',
                'SvcParam port is specified twice, as "key3" and "port"',
            ],
            ctx.exception.reasons,
        )
        record = self._svcb_record(params, lenient=True)
        self.assertEqual(params, record.values[0].svcparams)
        self.assertEqual(
            '1 foo.bar.com. key3 port=443', record.values[0].to_rdata_text()
        )

    def test_svcparams_mandatory_item_names(self):
        # items are named the way a generic param with that number would be
        def mandatory(items):
            value = SvcbValue(
                {
                    'svcpriority': 1,
                    'targetname': '.',
                    'svcparams': {'mandatory': items},
                }
            )
            return value.svcparams['mandatory']

        self.assertEqual(['alpn', 'key667'], mandatory(['key1', 'key0667']))
        SUPPORTED_PARAMS['customparam'] = {'key_num': 99, 'has_arg': False}
        try:
            # no from_wire, so `key99` params stay `key99`, as do the items
            self.assertEqual(['key99'], mandatory(['key99']))
            self.assertEqual(['customparam'], mandatory(['customparam']))
            self.assertEqual(
                {'mandatory': ['key99']},
                SvcbValue.from_rdata_text(r'1 . key0="\000\099"')['svcparams'],
            )
            SUPPORTED_PARAMS['customparam']['from_wire'] = lambda octets: None
            self.assertEqual(['customparam'], mandatory(['key99']))
            self.assertEqual(
                {'mandatory': ['customparam']},
                SvcbValue.from_rdata_text(r'1 . key0="\000\099"')['svcparams'],
            )
        finally:
            SUPPORTED_PARAMS.pop('customparam')

    # (key, wire-format octets, registered name, value)
    WIRE_PARAMS = (
        ('key0', b'\x00\x01\x00\x04', 'mandatory', ['alpn', 'ipv4hint']),
        ('key0', b'\x02\x9b\x00\x07', 'mandatory', ['key667', 'dohpath']),
        # duplicates are up to validation
        ('key0', b'\x00\x01\x00\x01', 'mandatory', ['alpn', 'alpn']),
        ('key1', b'\x02h2\x02h3', 'alpn', ['h2', 'h3']),
        ('key1', b'\x03a,b\x02\xd2\\', 'alpn', ['a,b', '\udcd2\\']),
        ('key1', b'\xff' + b'x' * 255, 'alpn', ['x' * 255]),
        ('key2', b'', 'no-default-alpn', None),
        ('key3', b'\x01\xbb', 'port', '443'),
        ('key3', b'\x00\x00', 'port', '0'),
        ('key4', b'\xc0\x00\x02\x01', 'ipv4hint', ['192.0.2.1']),
        (
            'key4',
            b'\xc0\x00\x02\x01\x01\x02\x03\x04',
            'ipv4hint',
            ['192.0.2.1', '1.2.3.4'],
        ),
        ('key5', b'\x00\xfe\xffhi', 'ech', 'AP7/aGk='),
        (
            'key6',
            b' \x01\r\xb8' + b'\x00' * 11 + b'\x01',
            'ipv6hint',
            ['2001:db8::1'],
        ),
        (
            'key6',
            b' \x01\r\xb8' + b'\x00' * 11 + b'\x01' + b'\x00' * 15 + b'\x01',
            'ipv6hint',
            ['2001:db8::1', '::1'],
        ),
        ('key7', b'/q{?dns}', 'dohpath', '/q{?dns}'),
        ('key7', b'/\xc3\xa9\xd2', 'dohpath', '/\u00e9\udcd2'),
        ('key8', b'', 'ohttp', None),
        ('key9', b'\x00\x1d\x00\x17', 'tls-supported-groups', ['29', '23']),
        ('key9', b'\x11\xec', 'tls-supported-groups', ['4588']),
    )

    def test_svcparams_from_wire(self):
        for key, octets, name, expected in self.WIRE_PARAMS:
            with self.subTest(key=key, octets=octets):
                from_wire = SUPPORTED_PARAMS[name]['from_wire']
                self.assertEqual(expected, from_wire(octets))
                value = octets.decode('utf-8', 'surrogateescape')
                self.assertEqual(
                    (name, expected), _canonical_svcparam(key, value)
                )
                self.assertEqual(
                    {name: expected}, self._svcb_value({key: value}).svcparams
                )
                text = ''.join(f'\\{o:03d}' for o in octets)
                self.assertEqual(
                    {name: expected},
                    SvcbValue.from_rdata_text(f'1 . {key}="{text}"')[
                        'svcparams'
                    ],
                )

        # no value is the same as an empty one
        self.assertEqual(('ohttp', None), _canonical_svcparam('key8', None))
        self.assertEqual(('ohttp', None), _canonical_svcparam('key08', ''))

    def test_svcparams_to_wire(self):
        for key, octets, name, expected in self.WIRE_PARAMS:
            with self.subTest(key=key, octets=octets):
                to_wire = SUPPORTED_PARAMS[name]['to_wire']
                from_wire = SUPPORTED_PARAMS[name]['from_wire']
                if expected == ['alpn', 'alpn']:
                    # decodes, but isn't something to send
                    with self.assertRaises(ValueError):
                        to_wire(expected)
                    continue
                # mandatory is sorted on the way out, so compare as values
                self.assertEqual(
                    self._svcb_value({name: expected}),
                    self._svcb_value({name: from_wire(to_wire(expected))}),
                )
                generic = svcparam_to_generic_rdata_text(name, expected)
                self.assertTrue(
                    generic == key or generic.startswith(f'{key}='), generic
                )
                self.assertEqual(
                    self._svcb_value({name: expected}),
                    SvcbValue(SvcbValue.from_rdata_text(f'1 . {generic}')),
                )
                # the same thing on the wire as the named form, for the
                # params dnspython knows and takes on their own
                if name in (
                    'mandatory',
                    'no-default-alpn',
                    'ech',
                    'tls-supported-groups',
                ):
                    continue
                named = self._svcb_value({name: expected}).to_rdata_text()
                self.assertEqual(
                    dns_rdata_from_text('IN', 'SVCB', named),
                    dns_rdata_from_text('IN', 'SVCB', f'1 . {generic}'),
                )

        # sorted, whatever order and spelling the items are in
        self.assertEqual(
            b'\x00\x01\x00\x07\x02\x9b',
            SUPPORTED_PARAMS['mandatory']['to_wire'](
                ['key667', 'dohpath', 'key01']
            ),
        )
        # numbers as well as strings
        self.assertEqual(b'\x01\xbb', SUPPORTED_PARAMS['port']['to_wire'](443))
        # an empty value is no value
        self.assertEqual(b'', SUPPORTED_PARAMS['ohttp']['to_wire'](''))

    def test_svcparam_to_generic_rdata_text(self):
        for key, value, expected in (
            ('ohttp', None, 'key8'),
            ('no-default-alpn', None, 'key2'),
            ('dohpath', '/dns-query{?dns}', 'key7=/dns-query{?dns}'),
            ('dohpath', '/q{;dns}', 'key7="/q{;dns}"'),
            ('port', 443, r'key3="\001\187"'),
            ('port', '443', r'key3="\001\187"'),
            ('alpn', ['h2', 'h3'], r'key1="\002h2\002h3"'),
            ('mandatory', ['ipv4hint', 'alpn'], r'key0="\000\001\000\004"'),
            ('ipv4hint', ['192.0.2.1'], r'key4="\192\000\002\001"'),
            ('ech', 'aGk=', 'key5=hi'),
            # numbers in a list are their text, as when rendered by name
            ('alpn', [1, 2.5], r'key1="\0011\0032.5"'),
            ('key65535', 'x', 'key65535=x'),
            # already generic, the value is the octets
            ('key667', 'hello', 'key667=hello'),
            ('key0667', 'a b', 'key667="a b"'),
            ('key667', None, 'key667'),
            ('key667', '', 'key667'),
        ):
            with self.subTest(key=key, value=value):
                self.assertEqual(
                    expected, svcparam_to_generic_rdata_text(key, value)
                )

        self.assertEqual(
            'key7="/dns-query{?dns}"',
            svcparam_to_generic_rdata_text(
                'dohpath', '/dns-query{?dns}', quote=True
            ),
        )
        self.assertEqual(
            'key667="hello"',
            svcparam_to_generic_rdata_text('key667', 'hello', quote=True),
        )
        # nothing to quote
        self.assertEqual(
            'key8', svcparam_to_generic_rdata_text('ohttp', None, quote=True)
        )

    def test_svcparam_to_generic_rdata_text_errors(self):
        for key, value in (
            # not registered
            ('foo', 'bar'),
            ('keyx', 'bar'),
            (42, 'bar'),
            # not valid for the key
            ('ohttp', 'x'),
            ('port', 'nope'),
            ('port', 65536),
            ('port', -1),
            ('port', True),
            ('port', 4.5),
            ('port', None),
            ('port', [443]),
            ('alpn', []),
            ('alpn', 'h2'),
            ('alpn', ['']),
            ('alpn', ['x' * 256]),
            ('alpn', [True]),
            ('alpn', [None]),
            ('ipv4hint', [1]),
            ('key65536', 'x'),
            ('key99999', None),
            ('ipv4hint', ['nope']),
            ('ipv4hint', []),
            ('ipv6hint', ['192.0.2.1']),
            ('ech', 'not base64'),
            ('ech', ''),
            ('ech', 123),
            ('dohpath', ''),
            ('dohpath', None),
            ('mandatory', ['foo']),
            ('mandatory', [42]),
            ('mandatory', ['key65536']),
            ('mandatory', ['alpn', 'key1']),
            ('mandatory', ['alpn', 'mandatory']),
            ('ipv6hint', ['fe80::1%eth0']),
            ('mandatory', []),
        ):
            with self.subTest(key=key, value=value):
                with self.assertRaises(ValueError) as ctx:
                    svcparam_to_generic_rdata_text(key, value)
                self.assertIn('generic form', str(ctx.exception))

        # registered without a to_wire, or without a number
        try:
            for param in ({'key_num': 667}, {'to_wire': lambda v: b'x'}):
                SUPPORTED_PARAMS['foo'] = param
                with self.assertRaises(ValueError):
                    svcparam_to_generic_rdata_text('foo', 'bar')
            # still without a number
            with self.assertRaises(ValueError):
                svcparam_to_generic_rdata_text('mandatory', ['foo'])
        finally:
            del SUPPORTED_PARAMS['foo']

    def test_svcparams_ech_comparison(self):
        # the same octets in different Base64 text
        canonical = self._svcb_value({'ech': 'aGk='})
        for ech in ('aGl=', 'aGn='):
            with self.subTest(ech=ech):
                other = self._svcb_value({'ech': ech})
                self.assertEqual(canonical, other)
                self.assertEqual(hash(canonical), hash(other))
                # stored and rendered in the canonical spelling
                self.assertEqual('aGk=', other.svcparams['ech'])
                self.assertEqual('1 . ech=aGk=', other.to_rdata_text())
                # as is one changed after the fact
                other.svcparams['ech'] = ech
                self.assertEqual(canonical, other)
        self.assertNotEqual(canonical, self._svcb_value({'ech': 'aGo='}))
        # bytes, as YAML's !!binary gives, are Base64 text all the same
        binary = self._svcb_value({'ech': b'aGl='})
        self.assertEqual(canonical, binary)
        self.assertEqual('1 . ech=aGk=', binary.to_rdata_text())
        # not valid, compared as written
        for ech in ('aGk', 123, None):
            with self.subTest(ech=ech):
                self.assertEqual(
                    self._svcb_value({'ech': ech}),
                    self._svcb_value({'ech': ech}),
                )
                self.assertNotEqual(canonical, self._svcb_value({'ech': ech}))

    def test_tls_supported_groups(self):
        # written by name, as numbers or as their text
        for groups in ([29, 23], ['29', '23']):
            with self.subTest(groups=groups):
                record = self._svcb_record({'tls-supported-groups': groups})
                value = record.values[0]
                self.assertEqual(
                    '1 foo.bar.com. tls-supported-groups=29,23',
                    value.to_rdata_text(),
                )
                self.assertEqual(
                    self._svcb_value({'tls-supported-groups': ['29', '23']}),
                    self._svcb_value(value.svcparams),
                )
                self.assertEqual(
                    r'key9="\000\029\000\023"',
                    svcparam_to_generic_rdata_text(
                        'tls-supported-groups', groups, quote=True
                    ),
                )

        # parsed from either spelling, the generic one is the wire-format
        for text in (
            'tls-supported-groups=29,23',
            'tls-supported-groups="29,23"',
            r'key9="\000\029\000\023"',
            r'key09=\000\029\000\023',
        ):
            with self.subTest(text=text):
                self.assertEqual(
                    {'tls-supported-groups': ['29', '23']},
                    SvcbValue.from_rdata_text(f'1 . {text}')['svcparams'],
                )

        # no escape sequences by name, they are how the generic form is
        # written
        for text in (
            r'tls-supported-groups=\050\057,23',
            r'tls-supported-groups="29\,23"',
        ):
            with self.subTest(text=text):
                with self.assertRaises(RdataParseError) as ctx:
                    SvcbValue.from_rdata_text(f'1 . {text}')
                self.assertEqual(
                    "tls-supported-groups can't have escape sequences",
                    str(ctx.exception),
                )

        # a repeated group isn't valid on the wire, so it stays generic
        params = {'key9': '\x00\x1d\x00\x1d'}
        with self.assertRaises(ValidationError) as ctx:
            self._svcb_record(params)
        self.assertEqual(
            [
                'SvcParam key9 value is not valid wire-format data for tls-supported-groups'
            ],
            ctx.exception.reasons,
        )
        value = self._svcb_record(params, lenient=True).values[0]
        self.assertEqual(params, value.svcparams)
        self.assertEqual(
            r'key9="\000\029\000\029"',
            svcparam_to_generic_rdata_text('key9', value.svcparams['key9']),
        )

        # any amount of zero padding is still the same number
        padded = '0' * 5000 + '29'
        self.assertEqual(
            [],
            validate_svcparam_tls_supported_groups(
                [padded], validator_id='xyz'
            ),
        )
        self.assertEqual(
            self._svcb_value({'tls-supported-groups': ['29']}),
            self._svcb_value({'tls-supported-groups': [padded]}),
        )
        self.assertEqual(
            [],
            validate_svcparam_tls_supported_groups(['000'], validator_id='xyz'),
        )

        # in mandatory, in either spelling
        params = {'mandatory': ['key9'], 'key9': '\x00\x1d'}
        self.assertEqual(
            {
                'mandatory': ['tls-supported-groups'],
                'tls-supported-groups': ['29'],
            },
            self._svcb_record(params).values[0].svcparams,
        )

        # the order is the server's preference, so it's part of the value
        self.assertNotEqual(
            self._svcb_value({'tls-supported-groups': ['29', '23']}),
            self._svcb_value({'tls-supported-groups': ['23', '29']}),
        )
        # leading zeros aren't
        self.assertEqual(
            self._svcb_value({'tls-supported-groups': ['29', '23']}),
            self._svcb_value({'tls-supported-groups': ['029', 23]}),
        )
        # values that aren't valid are compared as written
        self.assertNotEqual(
            self._svcb_value({'tls-supported-groups': ['29']}),
            self._svcb_value({'tls-supported-groups': ['x']}),
        )

    def test_validation_tls_supported_groups(self):
        for value, expected in (
            ('29', ['tls-supported-groups is not a list']),
            ([], ['missing value(s)']),
            (
                ['x25519'],
                [
                    'tls-supported-groups "x25519" is not a valid TLS group number'
                ],
            ),
            (
                ['65536', -1, 2.5, '\u0663'],
                [
                    'tls-supported-groups "65536" is not a valid TLS group number',
                    'tls-supported-groups "-1" is not a valid TLS group number',
                    'tls-supported-groups "2.5" is not a valid TLS group number',
                    'tls-supported-groups "\u0663" is not a valid TLS group number',
                ],
            ),
            # in either form, and reported once
            (
                [29, '29', '029', 23],
                ['tls-supported-groups "29" is listed twice'],
            ),
        ):
            with self.subTest(value=value):
                self.assertEqual(
                    expected,
                    validate_svcparam_tls_supported_groups(
                        value, validator_id='xyz'
                    ),
                )
                with self.assertRaises(ValidationError) as ctx:
                    self._svcb_record({'tls-supported-groups': value})
                self.assertEqual(expected, ctx.exception.reasons)

        # stopped by the list item check, but not an error on its own
        self.assertEqual(
            ['tls-supported-groups "True" is not a valid TLS group number'],
            validate_svcparam_tls_supported_groups([True], validator_id='xyz'),
        )
        self._svcb_record({'tls-supported-groups': [0, 65535]})

        # not valid as wire-format, or for the generic form
        with self.assertRaises(ValidationError) as ctx:
            self._svcb_record({'key9': '29,23'})
        self.assertEqual(
            [
                'SvcParam key9 value is not valid wire-format data for tls-supported-groups'
            ],
            ctx.exception.reasons,
        )
        for value in (['29', '29'], ['x'], [], [65536]):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    svcparam_to_generic_rdata_text(
                        'tls-supported-groups', value
                    )

    def test_svcparams_from_wire_malformed(self):
        for key, name, malformed in (
            ('key0', 'mandatory', (b'', b'\x01', b'\x00\x01\x00')),
            (
                'key1',
                'alpn',
                (
                    b'',
                    b'\x00',
                    b'\x02h2\x00',
                    b'\x03h2',
                    b'\x02h2\x03h3',
                    b'h2',
                ),
            ),
            ('key2', 'no-default-alpn', (b'x', b'\x00')),
            ('key3', 'port', (b'', b'\x01', b'\x00\x01\xbb', b'443')),
            ('key4', 'ipv4hint', (b'', b'\x01', b'\x01\x02\x03\x04\x05')),
            ('key5', 'ech', (b'',)),
            ('key6', 'ipv6hint', (b'', b'\x01' * 15, b'\x01' * 17)),
            ('key7', 'dohpath', (b'',)),
            ('key8', 'ohttp', (b'x', b'\x00')),
        ):
            for octets in malformed:
                with self.subTest(key=key, octets=octets):
                    with self.assertRaises(ValueError):
                        SUPPORTED_PARAMS[name]['from_wire'](octets)
                    value = octets.decode('utf-8', 'surrogateescape')
                    self.assertEqual(
                        (key, value), _canonical_svcparam(key, value)
                    )

    def test_svcparams_not_converted(self):
        # rendered the way it was written
        for text, params in (
            ('key3=443', {'key3': '443'}),
            ('key3', {'key3': None}),
            ('key1=h2,h3', {'key1': 'h2,h3'}),
            (r'key4="\001"', {'key4': '\x01'}),
            ('key2=x', {'key2': 'x'}),
        ):
            with self.subTest(text=text):
                data = SvcbValue.from_rdata_text(f'1 . {text}')
                self.assertEqual(params, data['svcparams'])
                value = SvcbValue(data)
                self.assertEqual(params, value.svcparams)
                self.assertEqual(f'1 . {text}', value.to_rdata_text())
                # the key has a converter, so validation wants wire-format
                key = list(params)[0]
                name = _canonical_svcparamkey(key)
                with self.assertRaises(ValidationError) as ctx:
                    self._svcb_record(params)
                self.assertEqual(
                    [
                        f'SvcParam {key} value is not valid wire-format data for {name}'
                    ],
                    ctx.exception.reasons,
                )
                record = self._svcb_record(params, lenient=True)
                self.assertEqual(params, record.values[0].svcparams)

        for params, expected in (
            # not strings, so not octets
            ({'key3': 443}, 'key3=443'),
            ({'key1': ['h2']}, 'key1=h2'),
            # leading zeros are dropped regardless
            ({'key03': 443}, 'key3=443'),
            # a surrogate that doesn't stand for an octet
            ({'key7': '\ud800'}, None),
        ):
            with self.subTest(params=params):
                with self.assertRaises(ValidationError):
                    self._svcb_record(params)
                record = self._svcb_record(params, lenient=True)
                key = 'key7' if expected is None else expected.split('=')[0]
                self.assertEqual(
                    {key: list(params.values())[0]}, record.values[0].svcparams
                )
                if expected is not None:
                    self.assertEqual(
                        f'1 foo.bar.com. {expected}',
                        record.values[0].to_rdata_text(),
                    )

    def test_svcparams_from_wire_custom_param(self):
        text = '1 . key99=abc'

        def parser(value):
            return f'parsed {value}'

        param = {
            'key_num': 99,
            'validate': lambda *args, **kwargs: [],
            'from_rdata_text': parser,
        }
        SUPPORTED_PARAMS['customparam'] = param
        try:
            # can't be converted, and its value isn't what the parser expects
            data = SvcbValue.from_rdata_text(text)
            self.assertEqual({'key99': 'abc'}, data['svcparams'])
            self.assertEqual(text, SvcbValue(data).to_rdata_text())
            record = self._svcb_record({'key99': 'abc'})
            self.assertEqual({'key99': 'abc'}, record.values[0].svcparams)

            param['from_wire'] = lambda octets: octets.decode('ascii').upper()
            data = SvcbValue.from_rdata_text(text)
            self.assertEqual({'customparam': 'ABC'}, data['svcparams'])
            record = self._svcb_record({'key99': 'abc'})
            self.assertEqual({'customparam': 'ABC'}, record.values[0].svcparams)
        finally:
            SUPPORTED_PARAMS.pop('customparam')

        # a param whose registered name looks generic keeps its own parser
        SUPPORTED_PARAMS['key99'] = param
        try:
            data = SvcbValue.from_rdata_text(text)
            self.assertEqual({'key99': 'parsed abc'}, data['svcparams'])
        finally:
            SUPPORTED_PARAMS.pop('key99')

    def test_svcparams_spelling_equality(self):
        # octets that aren't valid UTF-8 are surrogate escaped
        for generic, named, text in (
            ({'key7': '/q{?dns}'}, {'dohpath': '/q{?dns}'}, 'dohpath=/q{?dns}'),
            ({'key1': '\x02h2\x02h3'}, {'alpn': ['h2', 'h3']}, 'alpn=h2,h3'),
            ({'key8': None}, {'ohttp': None}, 'ohttp'),
            ({'key3': '\x01\udcbb'}, {'port': 443}, 'port=443'),
            (
                {'key4': '\udcc0\x00\x02\x01'},
                {'ipv4hint': ['192.0.2.1']},
                'ipv4hint=192.0.2.1',
            ),
            (
                {'key5': '\x00\udcfe\udcffhi'},
                {'ech': 'AP7/aGk='},
                'ech=AP7/aGk=',
            ),
            (
                {'mandatory': ['key3'], 'key3': '\x01\udcbb'},
                {'key0': '\x00\x03', 'port': 443},
                'mandatory=port port=443',
            ),
        ):
            with self.subTest(text=text):
                a = self._svcb_value(generic)
                b = self._svcb_value(named)
                self.assertEqual(a, b)
                self.assertEqual(hash(a), hash(b))
                self.assertEqual(f'1 . {text}', a.to_rdata_text())
                self.assertEqual(f'1 . {text}', b.to_rdata_text())
                self.assertEqual(text, a.svcparams_to_rdata_text())

                a = self._svcb_record(generic)
                b = self._svcb_record(named)
                self.assertFalse(a.changes(b, SimpleProvider()))
                self.assertFalse(b.changes(a, SimpleProvider()))

        self.assertNotEqual(
            self._svcb_value({'key7': '/a{?dns}'}),
            self._svcb_value({'dohpath': '/b{?dns}'}),
        )

        # as written in a YAML file
        loaded = safe_load(r'key3: "\x01\udcbb"')
        self.assertEqual({'port': '443'}, self._svcb_value(loaded).svcparams)

    def test_svcparams_canonical_keys_parsing(self):
        for text, expected in (
            (r'key1="\002h2\002h3"', {'alpn': ['h2', 'h3']}),
            ('key7=/q{?dns} key8', {'dohpath': '/q{?dns}', 'ohttp': None}),
            (
                'mandatory=key1,ipv4hint,key667',
                {'mandatory': ['alpn', 'ipv4hint', 'key667']},
            ),
            (r'key0="\000\001"', {'mandatory': ['alpn']}),
            ('key667=a,b', {'key667': 'a,b'}),
            ('key0667=a,b', {'key667': 'a,b'}),
        ):
            with self.subTest(text=text):
                self.assertEqual(
                    expected,
                    SvcbValue.from_rdata_text(f'1 . {text}')['svcparams'],
                )

        for text, name in (
            ('key7=a dohpath=b', 'dohpath'),
            ('dohpath=a key7=b', 'dohpath'),
            ('key7=a key07=b', 'dohpath'),
            (r'alpn=h2 key1="\002h2"', 'alpn'),
            # by key number, whether or not the values convert
            ('key3=443 key03=443', 'port'),
            ('key7 key7=/q{?dns}', 'dohpath'),
            ('key7=/q{?dns} key7', 'dohpath'),
            ('key3=443 port=443', 'port'),
            ('port=443 key3=443', 'port'),
            ('key667=a key0667=b', 'key667'),
            ('key667 key667', 'key667'),
        ):
            with self.subTest(text=text):
                with self.assertRaises(RdataParseError) as ctx:
                    SvcbValue.from_rdata_text(f'1 . {text}')
                self.assertIn(f'{name} is specified twice', str(ctx.exception))

    def test_svcparams_canonical_keys_dnspython(self):
        def wire(rdata):
            return dns_rdata_from_text('IN', 'SVCB', rdata).to_wire()

        # what we render is the same on the wire as what we were given
        for generic, expected in (
            (
                r'key0="\000\001\000\004" key1="\002h2" '
                r'key4="\192\000\002\001"',
                'mandatory=alpn,ipv4hint alpn=h2 ipv4hint=192.0.2.1',
            ),
            (r'key1="\002h2\002h3"', 'alpn=h2,h3'),
            (r'key1="\005f\\oo,\002\210x"', r'alpn="f\\\\oo\\,,\210x"'),
            (r'key1="\002h2" key2', 'alpn=h2 no-default-alpn'),
            (r'key3="\001\187"', 'port=443'),
            (
                r'key4="\192\000\002\001\001\002\003\004"',
                'ipv4hint=192.0.2.1,1.2.3.4',
            ),
            # dnspython checks the length prefix, and wants at least 4 octets
            (r'key5="\000\004\254\255hi"', 'ech=AAT+/2hp'),
            (
                r'key6="\032\001\013\184\000\000\000\000'
                r'\000\000\000\000\000\000\000\001"',
                'ipv6hint=2001:db8::1',
            ),
            ('key7="/dns-query{?dns}"', 'dohpath=/dns-query{?dns}'),
            ('key8', 'ohttp'),
            (r'key667="\000\210"', r'key667="\000\210"'),
        ):
            with self.subTest(generic=generic):
                rdata = f'1 . {generic}'
                got = SvcbValue(SvcbValue.from_rdata_text(rdata))
                self.assertEqual(f'1 . {expected}', got.to_rdata_text())
                self.assertEqual(wire(rdata), wire(got.to_rdata_text()))
                # and dnspython's own rendering gives us an equal value
                other = dns_rdata_from_text('IN', 'SVCB', rdata).to_text()
                self.assertEqual(
                    got, SvcbValue(SvcbValue.from_rdata_text(other))
                )

    def test_validation_canonical_keys(self):
        for svcparams, expected in (
            (
                {'key7': 'nonsense'},
                [
                    'dohpath "nonsense" does not start with "/"',
                    'dohpath "nonsense" does not contain a "dns" variable',
                ],
            ),
            (
                {'key0': '\x00\x01\x00\x01', 'alpn': ['h2']},
                ['SvcParam "alpn" is listed twice in mandatory'],
            ),
            (
                {'alpn': ['h2'], 'key1': '\x02h2'},
                ['SvcParam alpn is specified twice, as "alpn" and "key1"'],
            ),
            (
                {'key1': [None]},
                [
                    'SvcParam key1 value must be a string of wire-format octets, use "alpn" to give the value in its usual form',
                    'SvcParam key1 has an invalid list item',
                ],
            ),
            (
                {'key3': '8443'},
                ['SvcParam key3 value is not valid wire-format data for port'],
            ),
            (
                {'key01': 'h2,h3'},
                ['SvcParam key01 value is not valid wire-format data for alpn'],
            ),
            ({'key667': [None]}, ['SvcParam key667 has an invalid list item']),
            # list items are checked as written, before the list is converted
            (
                {'key7': ['/dns-query{?dns}', None]},
                [
                    'SvcParam key7 value must be a string of wire-format octets, use "dohpath" to give the value in its usual form',
                    'SvcParam key7 has an invalid list item',
                ],
            ),
            (
                {'key4': [True]},
                [
                    'SvcParam key4 value must be a string of wire-format octets, use "ipv4hint" to give the value in its usual form',
                    'SvcParam key4 has an invalid list item',
                ],
            ),
            (
                {'key5': [{'a': 'b'}]},
                [
                    'SvcParam key5 value must be a string of wire-format octets, use "ech" to give the value in its usual form',
                    'SvcParam key5 has an invalid list item',
                ],
            ),
            # numbers and lists aren't octets, even when their text converts
            (
                {'key3': 80},
                [
                    'SvcParam key3 value must be a string of wire-format octets, use "port" to give the value in its usual form'
                ],
            ),
            (
                {'key4': [1234]},
                [
                    'SvcParam key4 value must be a string of wire-format octets, use "ipv4hint" to give the value in its usual form'
                ],
            ),
            # the rest are not registered and only have their number checked
            (
                {'key100007': 'foo'},
                ['SvcParam key "key100007" has wrong key number'],
            ),
            ({'keyx': 'foo'}, ['SvcParam key "keyx" has wrong format']),
            (
                {f'key{"7" * 5000}': 'foo'},
                [f'SvcParam key "key{"7" * 5000}" has wrong format'],
            ),
        ):
            with self.subTest(svcparams=svcparams):
                with self.assertRaises(ValidationError) as ctx:
                    self._svcb_record(svcparams)
                self.assertEqual(expected, ctx.exception.reasons)

        record = self._svcb_record(
            {'key667': 'nonsense', 'mandatory': ['key1', 'key667']}
        )
        self.assertEqual(
            {'key667': 'nonsense', 'mandatory': ['alpn', 'key667']},
            record.values[0].svcparams,
        )

    def test_validation_mandatory_duplicates(self):
        for mandatory, keys in (
            (['key1', 'alpn'], ['alpn']),
            (['alpn', 'alpn'], ['alpn']),
            (['alpn', 'key1', 'key01', 'alpn'], ['alpn']),
            (['key667', 'key0667'], ['key667']),
            (['port', 'alpn', 'key3', 'key1'], ['port', 'alpn']),
        ):
            with self.subTest(mandatory=mandatory):
                with self.assertRaises(ValidationError) as ctx:
                    self._svcb_record({'mandatory': mandatory})
                self.assertEqual(
                    [
                        f'SvcParam "{key}" is listed twice in mandatory'
                        for key in keys
                    ],
                    ctx.exception.reasons,
                )

        rrset = Rrset(
            'foo.unit.tests.', 'SVCB', 300, ['1 . mandatory=key1,alpn alpn=h2']
        )
        with self.assertRaises(ValidationError) as ctx:
            Record.from_rrset(self.zone, rrset)
        self.assertEqual(
            ['SvcParam "alpn" is listed twice in mandatory'],
            ctx.exception.reasons,
        )
        record = Record.from_rrset(self.zone, rrset, lenient=True)
        self.assertEqual(
            {'mandatory': ['alpn', 'alpn'], 'alpn': ['h2']},
            record.values[0].svcparams,
        )

    def test_validation_unexpected_types(self):
        # reported rather than raising
        for key, validate, values, expected in (
            (
                'port',
                validate_svcparam_port,
                (None, [443], {}, float('inf')),
                'port is not a number',
            ),
            (
                'ech',
                validate_svcparam_ech,
                (None, 123, ['abcd']),
                'ech SvcParam is invalid Base64',
            ),
            (
                'mandatory',
                validate_svcparam_mandatory,
                ([42],),
                'unsupported SvcParam "42" in mandatory',
            ),
        ):
            for value in values:
                with self.subTest(key=key, value=value):
                    self.assertEqual(
                        [expected], validate(value, validator_id='xyz')
                    )
                    with self.assertRaises(ValidationError) as ctx:
                        self._svcb_record({key: value})
                    self.assertEqual([expected], ctx.exception.reasons)

        # validation of list items stops these before the param's validator
        for item in (None, True, [1], {}):
            self.assertEqual(
                [f'unsupported SvcParam "{item}" in mandatory'],
                validate_svcparam_mandatory([item], validator_id='xyz'),
            )

    def test_validation_ech(self):
        # a valid Base64 ech passes validation
        ech = 'dG90YWxseUZha2VFQ0hPcHRpb24='
        for rtype in ('SVCB', 'HTTPS'):
            Record.new(
                self.zone,
                'foo',
                {
                    'type': rtype,
                    'ttl': 600,
                    'value': {
                        'svcpriority': 1,
                        'targetname': 'foo.bar.com.',
                        'svcparams': {'ech': ech},
                    },
                },
            )

        # every svcparam validator returns a list of reasons for a valid value
        for key, value in {
            'alpn': ['h2'],
            'port': '443',
            'ipv4hint': ['1.2.3.4'],
            'ipv6hint': ['::1'],
            'mandatory': ['alpn'],
            'ech': ech,
        }.items():
            self.assertEqual([], SUPPORTED_PARAMS[key]['validate'](value))


class TestSvcbBestPractice(TestCase):

    def test_best_practice_validator(self):
        validate = SvcbValueBestPracticeValidator(
            'svcb-value-best-practice'
        ).validate

        # targetname with trailing dot passes
        self.assertEqual(
            [],
            validate(
                SvcbValue,
                [{'svcpriority': 1, 'targetname': 'foo.example.com.'}],
                'SVCB',
            ),
        )
        # root label "." passes
        self.assertEqual(
            [],
            validate(
                SvcbValue, [{'svcpriority': 1, 'targetname': '.'}], 'SVCB'
            ),
        )
        # targetname missing trailing dot
        self.assertEqual(
            ['SVCB targetname "foo.example.com" missing trailing .'],
            validate(
                SvcbValue,
                [{'svcpriority': 1, 'targetname': 'foo.example.com'}],
                'SVCB',
            ),
        )
        # HTTPS uses same validator class with different _type
        self.assertEqual(
            ['HTTPS targetname "foo.example.com" missing trailing .'],
            validate(
                HttpsValue,
                [{'svcpriority': 1, 'targetname': 'foo.example.com'}],
                'HTTPS',
            ),
        )

        # opt-in via Record.enable_validator for SVCB
        zone = Zone('unit.tests.', [])
        Record.enable_validators(['legacy'])
        Record.enable_validator('svcb-value-best-practice', types=['SVCB'])
        try:
            with self.assertRaises(ValidationError) as ctx:
                Record.new(
                    zone,
                    'foo',
                    {
                        'type': 'SVCB',
                        'ttl': 600,
                        'value': {
                            'svcpriority': 1,
                            'targetname': 'foo.bar.baz',
                        },
                    },
                )
            self.assertEqual(
                ['SVCB targetname "foo.bar.baz" missing trailing .'],
                ctx.exception.reasons,
            )
            # trailing dot passes
            Record.new(
                zone,
                'foo',
                {
                    'type': 'SVCB',
                    'ttl': 600,
                    'value': {'svcpriority': 1, 'targetname': 'foo.bar.baz.'},
                },
            )
        finally:
            Record.disable_validator('svcb-value-best-practice', types=['SVCB'])

        # opt-in via Record.enable_validator for HTTPS
        Record.enable_validators(['legacy'])
        Record.enable_validator('https-value-best-practice', types=['HTTPS'])
        try:
            with self.assertRaises(ValidationError) as ctx:
                Record.new(
                    zone,
                    'foo',
                    {
                        'type': 'HTTPS',
                        'ttl': 600,
                        'value': {
                            'svcpriority': 1,
                            'targetname': 'foo.bar.baz',
                        },
                    },
                )
            self.assertEqual(
                ['HTTPS targetname "foo.bar.baz" missing trailing .'],
                ctx.exception.reasons,
            )
        finally:
            Record.disable_validator(
                'https-value-best-practice', types=['HTTPS']
            )


class TestSrvValue(TestCase):

    def test_template(self):
        value = SvcbValue({'svcpriority': 0, 'targetname': 'foo.example.com.'})
        got = value.template({'needle': 42})
        self.assertIs(value, got)

        value = SvcbValue(
            {'svcpriority': 0, 'targetname': 'foo.{needle}.example.com.'}
        )
        got = value.template({'needle': 42})
        self.assertIsNot(value, got)
        self.assertEqual('foo.42.example.com.', got.targetname)

    def test_template_validation(self):
        templ = Templating('test')

        zone = Zone('unit.tests.', [])
        svcb = Record.new(
            zone,
            '',
            {
                'type': 'SVCB',
                'ttl': 600,
                # Only the "targetname" field can be templated.
                'value': {
                    'svcpriority': 1,
                    'targetname': '{zone_name}example.com.',
                    'svcparams': {
                        'alpn': ['h3', 'h2'],
                        'ipv4hint': ['10.0.0.1'],
                        'ipv6hint': ['2001:db8::1'],
                        'port': 8061,
                    },
                },
            },
            lenient=False,
        )
        zone.add_record(svcb)

        # Should not raise any ValidationError related to the templating
        # variables as target value validation must takes place after variables
        # substitution.
        templ.process_source_and_target_zones(zone, None, None)

        svcb = Record.new(
            zone,
            '',
            {
                'type': 'SVCB',
                'ttl': 600,
                'value': {
                    'svcpriority': 1,
                    # "targetname" is missing a trailing dot — legacy only
                    # checks format, not trailing dot (best-practice check)
                    'targetname': '{zone_name}example.com',
                    'svcparams': {
                        'alpn': ['h3', 'h2'],
                        'ipv4hint': ['10.0.0.1'],
                        'ipv6hint': ['2001:db8::1'],
                        'port': 8061,
                    },
                },
            },
            lenient=False,
        )

        zone.add_record(svcb, replace=True)

        templ.process_source_and_target_zones(zone, None, None)
