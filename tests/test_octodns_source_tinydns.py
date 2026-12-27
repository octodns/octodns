#
#
#

from os.path import join
from unittest import TestCase

from helpers import SimpleProvider, TemporaryDirectory

from octodns.record import Record
from octodns.source.tinydns import TinyDnsFileSource
from octodns.zone import Zone


class TestTinyDnsFileSource(TestCase):
    source = TinyDnsFileSource('test', './tests/zones/tinydns')

    def test_colon_presentation_rdata(self):
        zone = Zone('example.com.', [])
        records = list(
            self.source._records_for_colon(
                zone,
                '_srv._tcp.example.com.',
                [
                    [
                        '_srv._tcp.example.com.',
                        'SRV',
                        '1 2 443 target.example.com.',
                        '30',
                    ]
                ],
            )
        )
        self.assertEqual(
            [
                (
                    'SRV',
                    '_srv._tcp.example.com.',
                    30,
                    [
                        {
                            'priority': 1,
                            'weight': 2,
                            'port': 443,
                            'target': 'target.example.com.',
                        }
                    ],
                )
            ],
            records,
        )

    def test_colon_txt_raw_value(self):
        for _type in ('SPF', 'TXT'):
            zone = Zone('example.com.', [])
            records = list(
                self.source._records_for_colon(
                    zone,
                    f'{_type.lower()}.example.com.',
                    [
                        [
                            f'{_type.lower()}.example.com.',
                            _type,
                            'value; with semicolon',
                            '30',
                        ]
                    ],
                )
            )
            self.assertEqual(
                [
                    (
                        _type,
                        f'{_type.lower()}.example.com.',
                        30,
                        ['value\\; with semicolon'],
                    )
                ],
                records,
            )

    def test_populate_normal(self):
        got = Zone('example.com.', [])
        self.source.populate(got)
        self.assertEqual(30, len(got.records))

        expected = Zone('example.com.', [])
        for name, data in (
            ('', {'type': 'A', 'ttl': 30, 'values': ['10.2.3.4', '10.2.3.5']}),
            (
                '',
                {
                    'type': 'NS',
                    'ttl': 31,
                    'values': [
                        'a.ns.example.com.',
                        'b.ns.example.com.',
                        'ns1.ns.com.',
                        'ns2.ns.com.',
                    ],
                },
            ),
            (
                'sub',
                {
                    'type': 'NS',
                    'ttl': 30,
                    'values': ['ns3.ns.com.', 'ns4.ns.com.'],
                },
            ),
            ('www', {'type': 'A', 'ttl': 3600, 'value': '10.2.3.6'}),
            (
                'cname',
                {'type': 'CNAME', 'ttl': 3600, 'value': 'www.example.com.'},
            ),
            (
                'cname2',
                {'type': 'CNAME', 'ttl': 48, 'value': 'www2.example.com.'},
            ),
            (
                'some-host-abc123',
                {'type': 'A', 'ttl': 1800, 'value': '10.2.3.7'},
            ),
            ('has-dup-def123', {'type': 'A', 'ttl': 3600, 'value': '10.2.3.8'}),
            ('www.sub', {'type': 'A', 'ttl': 3600, 'value': '1.2.3.4'}),
            ('has-dup-def456', {'type': 'A', 'ttl': 3600, 'value': '10.2.3.8'}),
            (
                '',
                {
                    'type': 'MX',
                    'ttl': 3600,
                    'values': [
                        {
                            'preference': 10,
                            'exchange': 'smtp-1-host.example.com.',
                        },
                        {
                            'preference': 0,
                            'exchange': 'smtp-2-host.example.com.',
                        },
                    ],
                },
            ),
            (
                'smtp',
                {
                    'type': 'MX',
                    'ttl': 1800,
                    'values': [
                        {
                            'preference': 30,
                            'exchange': 'smtp-3-host.mx.example.com.',
                        },
                        {
                            'preference': 40,
                            'exchange': 'smtp-4-host.mx.example.com.',
                        },
                    ],
                },
            ),
            ('', {'type': 'TXT', 'ttl': 300, 'value': 'test TXT'}),
            ('colon', {'type': 'TXT', 'ttl': 300, 'value': 'test : TXT'}),
            ('nottl', {'type': 'TXT', 'ttl': 3600, 'value': 'nottl test TXT'}),
            (
                'ipv6-3',
                {
                    'type': 'AAAA',
                    'ttl': 300,
                    'value': '2a02:1348:017c:d5d0:0024:19ff:fef3:5742',
                },
            ),
            (
                'ipv6-6',
                {
                    'type': 'AAAA',
                    'ttl': 3600,
                    'value': '2a02:1348:017c:d5d0:0024:19ff:fef3:5743',
                },
            ),
            (
                'semicolon',
                {
                    'type': 'TXT',
                    'ttl': 300,
                    'value': 'v=DKIM1\\; k=rsa\\; p=blah',
                },
            ),
            ('b.ns', {'type': 'A', 'ttl': 31, 'value': '43.44.45.46'}),
            ('a.ns', {'type': 'A', 'ttl': 3600, 'value': '42.43.44.45'}),
            (
                'smtp-3-host.mx',
                {'type': 'A', 'ttl': 1800, 'value': '21.22.23.24'},
            ),
            (
                'smtp-4-host.mx',
                {'type': 'A', 'ttl': 1800, 'value': '22.23.24.25'},
            ),
            ('ns5.ns', {'type': 'A', 'ttl': 30, 'value': '14.15.16.17'}),
            ('ns6.ns', {'type': 'A', 'ttl': 30, 'value': '15.16.17.18'}),
            (
                'other',
                {
                    'type': 'NS',
                    'ttl': 30,
                    'values': ['ns5.ns.example.com.', 'ns6.ns.example.com.'],
                },
            ),
            (
                '_a._tcp',
                {
                    'type': 'SRV',
                    'ttl': 43,
                    'values': [
                        {
                            'priority': 0,
                            'weight': 0,
                            'port': 8888,
                            'target': 'target.srv.example.com.',
                        },
                        {
                            'priority': 10,
                            'weight': 50,
                            'port': 8080,
                            'target': 'target.somewhere.else.',
                        },
                    ],
                },
            ),
            ('target.srv', {'type': 'A', 'ttl': 43, 'value': '56.57.58.59'}),
            (
                '_b._tcp',
                {
                    'type': 'SRV',
                    'ttl': 3600,
                    'values': [
                        {
                            'priority': 0,
                            'weight': 0,
                            'port': 9999,
                            'target': 'target.srv.example.com.',
                        }
                    ],
                },
            ),
            (
                'arbitrary-sshfp',
                {
                    'type': 'SSHFP',
                    'ttl': 45,
                    'values': [
                        {
                            'algorithm': 1,
                            'fingerprint_type': 1,
                            'fingerprint': '000000000000000000000000000000000047b270',
                        },
                        {
                            'algorithm': 2,
                            'fingerprint_type': 1,
                            'fingerprint': '000000000000000000000000000000000047a280',
                        },
                    ],
                },
            ),
            ('arbitrary-a', {'type': 'A', 'ttl': 3600, 'value': '80.81.82.83'}),
        ):
            record = Record.new(expected, name, data)
            expected.add_record(record)

        changes = expected.changes(got, SimpleProvider())
        self.assertEqual([], changes)

    def test_populate_normal_sub1(self):
        got = Zone('asdf.subtest.com.', [])
        self.source.populate(got)
        self.assertEqual(1, len(got.records))

        expected = Zone('asdf.subtest.com.', [])
        for name, data in (
            ('a3', {'type': 'A', 'ttl': 3600, 'values': ['10.2.3.7']}),
        ):
            record = Record.new(expected, name, data)
            expected.add_record(record)

        changes = expected.changes(got, SimpleProvider())
        self.assertEqual([], changes)

    def test_populate_normal_sub2(self):
        got = Zone('blah-asdf.subtest.com.', [])
        self.source.populate(got)
        self.assertEqual(2, len(got.records))

        expected = Zone('sub-asdf.subtest.com.', [])
        for name, data in (
            ('a1', {'type': 'A', 'ttl': 3600, 'values': ['10.2.3.5']}),
            ('a2', {'type': 'A', 'ttl': 3600, 'values': ['10.2.3.6']}),
        ):
            record = Record.new(expected, name, data)
            expected.add_record(record)

        changes = expected.changes(got, SimpleProvider())
        self.assertEqual([], changes)

    def test_populate_in_addr_arpa(self):
        got = Zone('3.2.10.in-addr.arpa.', [])
        self.source.populate(got)

        expected = Zone('3.2.10.in-addr.arpa.', [])
        for name, data in (
            ('10', {'type': 'PTR', 'ttl': 3600, 'value': 'a-ptr.example.com.'}),
            ('11', {'type': 'PTR', 'ttl': 30, 'value': 'a-ptr-2.example.com.'}),
            (
                '8',
                {
                    'type': 'PTR',
                    'ttl': 3600,
                    'values': [
                        'has-dup-def123.example.com.',
                        'has-dup-def456.example.com.',
                    ],
                },
            ),
            (
                '7',
                {
                    'type': 'PTR',
                    'ttl': 1800,
                    'value': 'some-host-abc123.example.com.',
                },
            ),
        ):
            record = Record.new(expected, name, data)
            expected.add_record(record)

        changes = expected.changes(got, SimpleProvider())
        self.assertEqual([], changes)

    def test_arpa_ptr_trailing_dot(self):
        # straight PTR lines work for both arpa zones, with or without a
        # trailing dot on the fqdn
        ip6 = f'{"0." * 23}8.b.d.0.1.0.0.2.ip6.arpa'
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w') as fh:
                fh.write(f'''^1.2.0.192.in-addr.arpa:v4-1.example.com
^2.2.0.192.in-addr.arpa.:v4-2.example.com
^1.{ip6}:v6-1.example.com
^2.{ip6}.:v6-2.example.com
''')
            source = TinyDnsFileSource('test', td.dirname)
            v4 = Zone('2.0.192.in-addr.arpa.', [])
            source.populate(v4)
            v6 = Zone(f'{ip6}.', [])
            source.populate(v6)

        self.assertEqual(
            {'1': 'v4-1.example.com.', '2': 'v4-2.example.com.'},
            {r.name: r.value for r in v4.records},
        )
        self.assertEqual(
            {'1': 'v6-1.example.com.', '2': 'v6-2.example.com.'},
            {r.name: r.value for r in v6.records},
        )

    def test_arpa_host_names(self):
        # = and 6 lines are always fqdn:ip, a host name under arpa doesn't turn
        # them into straight PTR lines
        ip6 = f'{"0." * 23}8.b.d.0.1.0.0.2.ip6.arpa'
        full = f'20010db8{"0" * 23}'
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w') as fh:
                fh.write(f'''=ns1.2.0.192.in-addr.arpa:192.0.2.1
=ns2.2.0.192.in-addr.arpa.:192.0.2.2
=ns3.{ip6}:192.0.2.3
=ns4.{ip6}.:192.0.2.4
6ns1.2.0.192.in-addr.arpa:{full}1
6ns2.2.0.192.in-addr.arpa.:{full}2
6ns3.{ip6}:{full}3
6ns4.{ip6}.:{full}4
''')
            source = TinyDnsFileSource('test', td.dirname)
            v4 = Zone('2.0.192.in-addr.arpa.', [])
            source.populate(v4)
            v6 = Zone(f'{ip6}.', [])
            source.populate(v6)

        expected = {
            '1': 'ns1.2.0.192.in-addr.arpa.',
            '2': 'ns2.2.0.192.in-addr.arpa.',
            '3': f'ns3.{ip6}.',
            '4': f'ns4.{ip6}.',
        }
        for zone in (v4, v6):
            ptrs = {r.name: r.value for r in zone.records if r._type == 'PTR'}
            self.assertEqual(expected, ptrs)

    def test_uppercase_names(self):
        # names are case-insensitive
        ip6 = f'{"0." * 23}8.b.d.0.1.0.0.2.ip6.arpa'
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w') as fh:
                fh.write(f'''^1.2.0.192.IN-ADDR.ARPA:ptr.example.com
^1.{ip6.upper()}.:ptr.example.com
+WWW.Example.COM:192.0.2.2
@Example.COM:192.0.2.3:MX.Example.COM
''')
            source = TinyDnsFileSource('test', td.dirname)
            got = {}
            for name in ('2.0.192.in-addr.arpa.', f'{ip6}.', 'example.com.'):
                zone = Zone(name, [])
                source.populate(zone)
                got[name] = {(r.name, r._type) for r in zone.records}

        self.assertEqual(
            {
                '2.0.192.in-addr.arpa.': {('1', 'PTR')},
                f'{ip6}.': {('1', 'PTR')},
                'example.com.': {('www', 'A'), ('mx', 'A'), ('', 'MX')},
            },
            got,
        )

    def test_mixed_case_names_grouped(self):
        # lines for the same name are handled together, whatever their case
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w') as fh:
                fh.write('''Ccname.example.com:first.example.com
Ccname.Example.COM:second.example.com
CCNAME.example.com:third.example.com
+www.example.com:192.0.2.1:300
+www.Example.COM:192.0.2.2:600
''')
            source = TinyDnsFileSource('test', td.dirname)
            zone = Zone('example.com.', [])
            source.populate(zone)

        records = {r.name: r for r in zone.records}
        self.assertEqual({'cname', 'www'}, set(records))
        # first one wins
        self.assertEqual('first.example.com.', records['cname'].value)
        self.assertEqual(['192.0.2.1', '192.0.2.2'], records['www'].values)
        self.assertEqual(300, records['www'].ttl)

    def test_uppercase_sigma(self):
        # names match what the same labels are as record names, e.g. in YAML
        names = ('ΑΣ', 'ΑΣ-1', 'foo.ΑΣ', 'ας')
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w', encoding='utf-8') as fh:
                for name in names:
                    fh.write(f'+{name}.example.com:192.0.2.1\n')
            source = TinyDnsFileSource('test', td.dirname)
            zone = Zone('example.com.', [])
            source.populate(zone)

        data = {'type': 'A', 'ttl': 300, 'value': '192.0.2.1'}
        self.assertEqual(
            {Record.new(zone, name, data).name for name in names},
            {r.name for r in zone.records},
        )

    def test_ignores_subs(self):
        got = Zone('example.com.', ['sub'])
        self.source.populate(got)
        # we don't see one www.sub.example.com. record b/c it's in a sub
        self.assertEqual(29, len(got.records))

    def test_first_ttl_wins_across_groups(self):
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w') as fh:
                fh.write('''+same.example.com:10.0.0.1:42
+same.example.com:10.0.0.2:300
+mixed.example.com:10.0.0.1:42
=mixed.example.com:10.0.0.2:300
+dot.example.com:10.0.0.1:42
+dot.example.com.:10.0.0.2:300
''')
            source = TinyDnsFileSource('test', td.dirname)
            got = Zone('example.com.', [])
            source.populate(got)

        expected = Zone('example.com.', [])
        for name in ('same', 'mixed', 'dot'):
            expected.add_record(
                Record.new(
                    expected,
                    name,
                    {
                        'type': 'A',
                        'ttl': 42,
                        'values': ['10.0.0.1', '10.0.0.2'],
                    },
                )
            )

        changes = expected.changes(got, SimpleProvider())
        self.assertEqual([], changes)

    def test_first_ttl_wins_by_line_order(self):
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w') as fh:
                # the unrelated + line sorts its group ahead of the = group,
                # but a's first line is still the = line with ttl 42
                fh.write('''+b.example.com:10.0.0.9:60
=a.example.com:10.0.0.1:42
+a.example.com:10.0.0.2:300
+c.example.com:10.0.0.9:60
=dot.example.com.:10.0.0.1:42
+dot.example.com:10.0.0.2:300
''')
            source = TinyDnsFileSource('test', td.dirname)
            got = Zone('example.com.', [])
            source.populate(got)

        self.assertEqual(
            {'a': 42, 'b': 60, 'c': 60, 'dot': 42},
            {r.name: r.ttl for r in got.records},
        )
        for name in ('a', 'dot'):
            self.assertEqual(
                {'10.0.0.1', '10.0.0.2'}, set(got.get_type(name, 'A').values)
            )

    def test_short_colon_line_outside_zone(self):
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w') as fh:
                fh.write('''+a.example.com:10.0.0.1:42
:x.other.com
''')
            source = TinyDnsFileSource('test', td.dirname)
            got = Zone('example.com.', [])
            source.populate(got)

        self.assertEqual({'a': 42}, {r.name: r.ttl for r in got.records})
        self.assertEqual(['10.0.0.1'], got.get_type('a', 'A').values)

        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w') as fh:
                fh.write('''+a.example.com:10.0.0.1:42
:x.other.com
''')
            source = TinyDnsFileSource('test', td.dirname)
            got = Zone('0.0.10.in-addr.arpa.', [])
            source.populate(got)

        self.assertEqual(0, len(got.records))

    def test_omitted_ttl(self):
        # ttl is optional, but its colon is required when there's a timestamp
        # and/or lo after it
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'data'), 'w') as fh:
                fh.write('''+lo.example.com:10.0.0.1:::in
+timestamp.example.com:10.0.0.2::4000000038af1379
# an omitted ttl doesn't hide one that follows it
+multi.example.com:10.0.0.3:::in
+multi.example.com:10.0.0.4:42
@mx.example.com::mail.example.com:10:::in
''')
            source = TinyDnsFileSource('test', td.dirname, default_ttl=1234)
            zone = Zone('example.com.', [])
            source.populate(zone)

        self.assertEqual(
            {'lo': 1234, 'timestamp': 1234, 'multi': 42, 'mx': 1234},
            {r.name: r.ttl for r in zone.records},
        )
        self.assertEqual(
            ['10.0.0.3', '10.0.0.4'], zone.get_type('multi', 'A').values
        )
