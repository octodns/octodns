#
#
#

from os import listdir, makedirs, remove
from os.path import dirname, isdir, isfile, join
from shutil import rmtree
from unittest import TestCase

from helpers import TemporaryDirectory
from yaml import safe_load
from yaml.constructor import ConstructorError

from octodns.idna import idna_encode
from octodns.provider import ProviderException
from octodns.provider.yaml import SplitYamlProvider, YamlProvider
from octodns.record import Create, NsValue, Record, ValuesMixin
from octodns.record.exception import ValidationError
from octodns.zone import SubzoneRecordException, Zone


def touch(filename):
    open(filename, 'w').close()


class TestYamlProvider(TestCase):
    def test_provider(self):
        source = YamlProvider('test', join(dirname(__file__), 'config'))

        zone = Zone('unit.tests.', [])
        dynamic_zone = Zone('dynamic.tests.', [])

        # With target we see everything
        source.populate(zone, target=source)
        self.assertEqual(25, len(zone.records))

        # without it we see everything
        zone = Zone('unit.tests.', [])
        source.populate(zone)
        self.assertEqual(25, len(zone.records))

        source.populate(dynamic_zone)
        self.assertEqual(6, len(dynamic_zone.records))

        # Assumption here is that a clean round-trip means that everything
        # worked as expected, data that went in came back out and could be
        # pulled in yet again and still match up. That assumes that the input
        # data completely exercises things. This assumption can be tested by
        # relatively well by running
        #   ./script/coverage tests/test_octodns_provider_yaml.py and
        # looking at the coverage file
        #   ./htmlcov/octodns_provider_yaml_py.html

        with TemporaryDirectory() as td:
            # Add some subdirs to make sure that it can create them
            directory = join(td.dirname, 'sub', 'dir')
            yaml_file = join(directory, 'unit.tests.yaml')
            dynamic_yaml_file = join(directory, 'dynamic.tests.yaml')
            target = YamlProvider(
                'test', directory, supports_root_ns=False, strict_supports=False
            )

            # We add everything
            plan = target.plan(zone)
            self.assertEqual(
                22, len([c for c in plan.changes if isinstance(c, Create)])
            )
            self.assertFalse(isfile(yaml_file))

            # Now actually do it
            self.assertEqual(22, target.apply(plan))
            self.assertTrue(isfile(yaml_file))

            # Dynamic plan
            plan = target.plan(dynamic_zone)
            self.assertEqual(
                6, len([c for c in plan.changes if isinstance(c, Create)])
            )
            self.assertFalse(isfile(dynamic_yaml_file))
            # Apply it
            self.assertEqual(6, target.apply(plan))
            self.assertTrue(isfile(dynamic_yaml_file))

            # There should be no changes after the round trip
            reloaded = Zone('unit.tests.', [])
            target.populate(reloaded)
            self.assertDictEqual(
                {'included': ['test']},
                next(iter(reloaded.get('included'))).octodns,
            )

            # manually copy over the root since it will have been ignored
            # when things were written out
            reloaded.add_record(zone.root_ns)

            self.assertFalse(zone.changes(reloaded, target=source))

            # A 2nd sync should result in no changes, thus no plan
            plan = target.plan(zone)
            self.assertFalse(plan)

            with open(yaml_file) as fh:
                data = safe_load(fh.read())

                # '' has some of both
                roots = sorted(data.pop(''), key=lambda r: r['type'])
                self.assertIn('values', roots[0])  # A
                self.assertIn('geo', roots[0])  # geo made the trip
                self.assertIn('value', roots[1])  # CAA
                self.assertIn('values', roots[2])  # SSHFP

                # these are stored as plural 'values'
                self.assertIn('values', data.pop('_srv._tcp'))
                self.assertIn('values', data.pop('mx'))
                self.assertIn('values', data.pop('naptr'))
                self.assertIn('values', data.pop('sub'))
                self.assertIn('values', data.pop('txt'))
                self.assertIn('values', data.pop('loc'))
                self.assertIn('values', data.pop('urlfwd'))
                self.assertIn('values', data.pop('sub.txt'))
                self.assertIn('values', data.pop('subzone'))
                # these are stored as singular 'value'
                self.assertIn('value', data.pop('_imap._tcp'))
                self.assertIn('value', data.pop('_pop3._tcp'))
                self.assertIn('value', data.pop('aaaa'))
                self.assertIn('value', data.pop('cname'))
                self.assertIn('value', data.pop('dname'))
                self.assertIn('value', data.pop('included'))
                self.assertIn('value', data.pop('ptr'))
                self.assertIn('value', data.pop('spf'))
                self.assertIn('value', data.pop('www'))
                self.assertIn('value', data.pop('www.sub'))

                # make sure nothing is left
                self.assertEqual([], list(data.keys()))

            with open(dynamic_yaml_file) as fh:
                data = safe_load(fh.read())

                # make sure dynamic records made the trip
                dyna = data.pop('a')
                self.assertIn('values', dyna)
                self.assertIn('dynamic', dyna)

                # make sure dynamic records made the trip
                dyna = data.pop('aaaa')
                self.assertIn('values', dyna)
                self.assertIn('dynamic', dyna)

                dyna = data.pop('cname')
                self.assertIn('value', dyna)
                self.assertIn('dynamic', dyna)

                dyna = data.pop('real-ish-a')
                self.assertIn('values', dyna)
                self.assertIn('dynamic', dyna)

                dyna = data.pop('simple-weighted')
                self.assertIn('value', dyna)
                self.assertIn('dynamic', dyna)

                dyna = data.pop('pool-only-in-fallback')
                self.assertIn('value', dyna)
                self.assertIn('dynamic', dyna)

                # make sure nothing is left
                self.assertEqual([], list(data.keys()))

    def test_idna(self):
        with TemporaryDirectory() as td:
            name = 'déjà.vu.'
            filename = f'{name}yaml'

            provider = YamlProvider('test', td.dirname)
            zone = Zone(idna_encode(name), [])

            # create a idna named file
            idna_filename = join(td.dirname, idna_encode(filename))
            with open(idna_filename, 'w') as fh:
                fh.write('''---
'':
  type: A
  value: 1.2.3.4
# something in idna notation
xn--dj-kia8a:
  type: A
  value: 2.3.4.5
# something with utf-8
これはテストです:
  type: A
  value: 3.4.5.6
''')

            # populates fine when there's just the idna version (as a fallback)
            provider.populate(zone)
            d = {r.name: r for r in zone.records}
            self.assertEqual(3, len(d))
            # verify that we loaded the expected records, including idna/utf-8
            # named ones
            self.assertEqual(['1.2.3.4'], d[''].values)
            self.assertEqual(['2.3.4.5'], d['xn--dj-kia8a'].values)
            self.assertEqual(['3.4.5.6'], d['xn--28jm5b5a8k5k8cra'].values)

            # if we plan there'll be nothing to do
            plan = provider.plan(zone)
            self.assertFalse(plan)

            # get rid of the idna file
            remove(idna_filename)
            # create a utf8 named file (provider always writes utf-8 filenames,
            # no file should have a plan now
            plan = provider.plan(zone)
            provider.apply(plan)

            with open(join(td.dirname, filename), 'r') as fh:
                content = fh.read()
                # verify that the non-ascii records were written out in utf-8
                self.assertIn('déjà:', content)
                self.assertIn('これはテストです:', content)

            # recreate the idna version of the file
            with open(idna_filename, 'w') as fh:
                fh.write('')
            # does not allow both idna and utf8 named files
            with self.assertRaises(ProviderException) as ctx:
                provider.populate(zone)
            msg = str(ctx.exception)
            self.assertIn('Both UTF-8', msg)

    def test_empty(self):
        source = YamlProvider(
            'test', join(dirname(__file__), 'config'), supports_root_ns=False
        )

        zone = Zone('empty.', [])

        # without it we see everything
        source.populate(zone)
        self.assertEqual(0, len(zone.records))

    def test_ignore_missing_zones(self):
        # Test that ignore_missing_zones prevents errors when zone files are missing
        with TemporaryDirectory() as td:
            directory = td.dirname

            # Create a provider with ignore_missing_zones disabled (default)
            provider = YamlProvider(
                'test', directory, ignore_missing_zones=False
            )
            zone = Zone('missing.zone.', [])

            # Should raise an exception when zone file is missing
            with self.assertRaises(ProviderException) as ctx:
                provider.populate(zone)
            self.assertEqual(
                'no YAMLs found for missing.zone., zone file and directory names must be lowercase',
                str(ctx.exception),
            )

            # Create a provider with ignore_missing_zones enabled
            provider = YamlProvider(
                'test', directory, ignore_missing_zones=True
            )
            zone = Zone('missing.zone.', [])

            # Should not raise an exception and should return False (zone doesn't exist)
            exists = provider.populate(zone)
            self.assertFalse(exists)
            self.assertEqual(0, len(zone.records))

            # Test with multiple sources where some have the zone and some don't
            # Create one zone file
            zone_file = join(directory, 'exists.zone.yaml')
            with open(zone_file, 'w') as fh:
                fh.write('''---
www:
  type: A
  value: 1.2.3.4
''')

            # Create a second directory without the zone file
            directory2 = join(td.dirname, 'other')
            makedirs(directory2)

            # Provider 1 has the zone
            provider1 = YamlProvider('test1', directory)
            # Provider 2 doesn't have the zone but ignores missing
            provider2 = YamlProvider(
                'test2', directory2, ignore_missing_zones=True
            )

            zone = Zone('exists.zone.', [])
            provider1.populate(zone)
            self.assertEqual(1, len(zone.records))

            # Provider 2 should not error when the zone is missing
            provider2.populate(zone)
            # Still just 1 record from provider1
            self.assertEqual(1, len(zone.records))

    def test_slash_in_zone_name(self):
        # RFC 2317
        zone = Zone('0/25.2.0.192.in-addr.arpa.', [])
        data = {'type': 'PTR', 'ttl': 60, 'value': 'www.unit.tests.'}
        zone.add_record(Record.new(zone, '1', data))

        with TemporaryDirectory() as td:
            provider = YamlProvider('test', td.dirname)
            provider.apply(provider.plan(zone))
            self.assertTrue(
                isfile(join(td.dirname, '0/25.2.0.192.in-addr.arpa.yaml'))
            )
            self.assertIsNone(provider.plan(zone))

    def test_unsorted(self):
        source = YamlProvider(
            'test', join(dirname(__file__), 'config'), supports_root_ns=False
        )

        zone = Zone('unordered.', [])

        with self.assertRaises(ConstructorError):
            source.populate(zone)

        source = YamlProvider(
            'test',
            join(dirname(__file__), 'config'),
            enforce_order=False,
            supports_root_ns=False,
        )
        # no exception
        source.populate(zone)
        self.assertEqual(2, len(zone.records))

    def test_subzone_handling(self):
        source = YamlProvider(
            'test', join(dirname(__file__), 'config'), supports_root_ns=False
        )

        # If we add `sub` as a sub-zone we'll reject `www.sub`
        zone = Zone('unit.tests.', ['sub'])
        with self.assertRaises(SubzoneRecordException) as ctx:
            source.populate(zone)
        msg = str(ctx.exception)
        self.assertTrue(
            msg.startswith(
                'Record www.sub.unit.tests. is under a managed subzone'
            )
        )
        self.assertTrue(msg.endswith('unit.tests.yaml, line 201, column 3'))

    def test_subzone_glue_default_order(self):
        with TemporaryDirectory() as td:
            with open(join(td.dirname, 'unit.tests.yaml'), 'w') as fh:
                fh.write(
                    'ns1.sub:\n'
                    '  type: A\n'
                    '  value: 1.2.3.4\n'
                    'sub:\n'
                    '  type: NS\n'
                    '  value: ns1.sub.unit.tests.\n'
                )
            source = YamlProvider('test', td.dirname)
            zone = Zone('unit.tests.', ['sub'])
            source.populate(zone)
            self.assertEqual(
                {('ns1.sub', 'A'), ('sub', 'NS')},
                {(r.name, r._type) for r in zone.records},
            )

    def test_SUPPORTS(self):
        source = YamlProvider('test', join(dirname(__file__), 'config'))
        # make sure the provider supports all the registered types
        self.assertEqual(Record.registered_types().keys(), source.SUPPORTS)

        class YamlRecord(ValuesMixin, Record):
            _type = 'YAML'
            _value_type = NsValue

        # don't know anything about a yaml type
        self.assertNotIn('YAML', source.SUPPORTS)
        # register it
        Record.register_type(YamlRecord)
        # when asked again we'll now include it in our list of supports
        self.assertIn('YAML', source.SUPPORTS)

    def test_supports(self):
        source = YamlProvider('test', join(dirname(__file__), 'config'))

        class DummyType(object):
            def __init__(self, _type):
                self._type = _type

        # No matter what we check it's always supported
        self.assertTrue(source.supports(DummyType(None)))
        self.assertTrue(source.supports(DummyType(42)))
        self.assertTrue(source.supports(DummyType('A')))
        self.assertTrue(source.supports(DummyType(source)))
        self.assertTrue(source.supports(DummyType(self)))

    def test_list_zones(self):
        # test of pre-existing config that lives on disk
        provider = YamlProvider('test', 'tests/config')
        self.assertEqual(
            [
                'dynamic.tests.',
                'sub.txt.unit.tests.',
                'subzone.unit.tests.',
                'unit.tests.',
            ],
            list(provider.list_zones()),
        )

        # some synthetic tests to explicitly exercise the full functionality
        with TemporaryDirectory() as td:
            directory = join(td.dirname)

            # noise
            touch(join(directory, 'README.txt'))
            # not a zone.name.yaml
            touch(join(directory, 'production.yaml'))
            # non-zone directories
            makedirs(join(directory, 'directory'))
            makedirs(join(directory, 'never.matches'))

            # basic yaml zone files
            touch(join(directory, 'unit.test.yaml'))
            touch(join(directory, 'sub.unit.test.yaml'))
            touch(join(directory, 'other.tld.yaml'))
            touch(join(directory, 'both.tld.yaml'))

            # split zones with .
            makedirs(join(directory, 'split.test.'))
            makedirs(join(directory, 'sub.split.test.'))
            makedirs(join(directory, 'other.split.'))
            makedirs(join(directory, 'both.tld.'))

            # split zones with .tst
            makedirs(join(directory, 'split-ext.test.tst'))
            makedirs(join(directory, 'sub.split-ext.test.tst'))
            makedirs(join(directory, 'other-ext.split.tst'))

            provider = YamlProvider('test', directory)

            # basic, should only find zone files
            self.assertEqual(
                ['both.tld.', 'other.tld.', 'sub.unit.test.', 'unit.test.'],
                list(provider.list_zones()),
            )

            # include stuff with . AND basic
            provider.split_extension = '.'
            self.assertEqual(
                [
                    'both.tld.',
                    'other.split.',
                    'other.tld.',
                    'split.test.',
                    'sub.split.test.',
                    'sub.unit.test.',
                    'unit.test.',
                ],
                list(provider.list_zones()),
            )

            # include stuff with .tst AND basic
            provider.split_extension = '.tst'
            self.assertEqual(
                [
                    'both.tld.',
                    'other-ext.split.',
                    'other.tld.',
                    'split-ext.test.',
                    'sub.split-ext.test.',
                    'sub.unit.test.',
                    'unit.test.',
                ],
                list(provider.list_zones()),
            )

            # only .tst
            provider.disable_zonefile = True
            self.assertEqual(
                ['other-ext.split.', 'split-ext.test.', 'sub.split-ext.test.'],
                list(provider.list_zones()),
            )

            # only . (and both zone)
            provider.split_extension = '.'
            self.assertEqual(
                ['both.tld.', 'other.split.', 'split.test.', 'sub.split.test.'],
                list(provider.list_zones()),
            )

    def test_split_sources(self):
        with TemporaryDirectory() as td:
            directory = join(td.dirname)

            provider = YamlProvider('test', directory, split_extension='.')

            zone = Zone('déjà.vu.', [])
            zone_utf8 = join(directory, f'{zone.decoded_name}')
            zone_idna = join(directory, f'{zone.name}')

            filenames = (
                '*.yaml',
                '.yaml',
                'www.yaml',
                f'${zone.decoded_name}yaml',
            )

            # create the utf8 zone dir
            makedirs(zone_utf8)
            # nothing in it so we should get nothing back
            self.assertEqual([], list(provider._split_sources(zone)))
            # create some record files
            for filename in filenames:
                touch(join(zone_utf8, filename))
            # make sure we see them
            expected = [join(zone_utf8, f) for f in sorted(filenames)]
            self.assertEqual(expected, sorted(provider._split_sources(zone)))

            # add a idna zone directory
            makedirs(zone_idna)
            for filename in filenames:
                touch(join(zone_idna, filename))
            with self.assertRaises(ProviderException) as ctx:
                list(provider._split_sources(zone))
            msg = str(ctx.exception)
            self.assertIn('Both UTF-8', msg)

            # delete the utf8 version
            rmtree(zone_utf8)
            expected = [join(zone_idna, f) for f in sorted(filenames)]
            self.assertEqual(expected, sorted(provider._split_sources(zone)))

    def test_zone_sources(self):
        with TemporaryDirectory() as td:
            directory = join(td.dirname)

            provider = YamlProvider('test', directory)

            zone = Zone('déjà.vu.', [])
            utf8 = join(directory, f'{zone.decoded_name}yaml')
            idna = join(directory, f'{zone.name}yaml')

            # create the utf8 version
            touch(utf8)
            # make sure that's what we get back
            self.assertEqual(utf8, provider._zone_sources(zone))

            # create idna version, both exists
            touch(idna)
            with self.assertRaises(ProviderException) as ctx:
                provider._zone_sources(zone)
            msg = str(ctx.exception)
            self.assertIn('Both UTF-8', msg)

            # delete the utf8 version
            remove(utf8)
            # make sure that we get the idna one back
            self.assertEqual(idna, provider._zone_sources(zone))

    def test_unescaped_semicolons(self):
        source = YamlProvider(
            'test',
            join(dirname(__file__), 'config-semis'),
            escaped_semicolons=False,
        )

        zone = Zone('unescaped.semis.', [])
        source.populate(zone)
        self.assertEqual(2, len(zone.records))
        one = next(iter(zone.get('one')))
        self.assertTrue(one)
        self.assertEqual(
            ["This has a semi-colon\\; that isn't escaped."], one.values
        )
        two = next(iter(zone.get('two')))
        self.assertTrue(two)
        self.assertEqual(
            ["This has a semi-colon too\\; that isn't escaped.", '\\;'],
            two.values,
        )

        escaped = Zone('escaped.semis.', [])
        with self.assertRaises(ValidationError) as ctx:
            source.populate(escaped)
        self.assertEqual(
            [
                'double escaped ; in "This has a semi-colon\\\\; that is escaped."'
            ],
            ctx.exception.reasons,
        )

        with TemporaryDirectory() as td:
            # Add some subdirs to make sure that it can create them
            target = YamlProvider(
                'target', td.dirname, escaped_semicolons=False
            )
            yaml_file = join(td.dirname, 'unescaped.semis.yaml')

            plan = target.plan(zone)
            target.apply(plan)

            with open(yaml_file) as fh:
                content = fh.read()
            self.assertIn('value: This has a semi-colon; that', content)
            self.assertIn(
                "- This has a semi-colon too; that isn't escaped.", content
            )
            self.assertIn('- ;', content)

    def test_txt_value_and_values_forms(self):
        # `value` and `values` can both hold either a single value or a list,
        # which has to work the same with and without escaped semicolons
        for escaped_semicolons, semi in ((True, '\\;'), (False, ';')):
            with TemporaryDirectory() as td:
                with open(join(td.dirname, 'unit.tests.yaml'), 'w') as fh:
                    fh.write(f'''---
list-in-value:
  type: TXT
  value:
    - a{semi} b
    - c
list-in-values:
  type: TXT
  values:
    - a{semi} b
    - c
string-in-value:
  type: TXT
  value: a{semi} b
string-in-values:
  type: TXT
  values: a{semi} b
''')
                source = YamlProvider(
                    'test', td.dirname, escaped_semicolons=escaped_semicolons
                )
                zone = Zone('unit.tests.', [])
                source.populate(zone)
                self.assertEqual(
                    {
                        'list-in-value': ['a\\; b', 'c'],
                        'list-in-values': ['a\\; b', 'c'],
                        'string-in-value': ['a\\; b'],
                        'string-in-values': ['a\\; b'],
                    },
                    {r.name: r.values for r in zone.records},
                )

    def test_txt_literal_quotes_round_trip(self):
        zone = Zone('unit.tests.', [])
        for name, _type, values in (
            ('spf', 'SPF', ['""foo""']),
            ('multi', 'TXT', ['""foo""', 'bar']),
            ('plain', 'TXT', ['"foo"']),
            ('semicolon', 'TXT', ['""foo\\; bar""']),
            # literal chunk separators
            ('separator', 'TXT', ['""x"" " "y""']),
        ):
            zone.add_record(
                Record.new(
                    zone, name, {'type': _type, 'ttl': 60, 'values': values}
                )
            )
        expected = {
            'spf': ['"foo"'],
            'multi': ['"foo"', 'bar'],
            'plain': ['foo'],
            'semicolon': ['"foo\\; bar"'],
            'separator': ['"x" "y"'],
        }
        self.assertEqual(expected, {r.name: r.values for r in zone.records})
        for escaped_semicolons in (True, False):
            with TemporaryDirectory() as td:
                target = YamlProvider(
                    'target', td.dirname, escaped_semicolons=escaped_semicolons
                )
                target.apply(target.plan(zone))

                reloaded = Zone('unit.tests.', [])
                target.populate(reloaded)
                self.assertEqual(
                    expected, {r.name: r.values for r in reloaded.records}
                )
                # nothing left to change
                self.assertIsNone(target.plan(zone))

    def test_txt_none_values(self):
        config_dir = join(dirname(__file__), 'config-txt-none')
        for escaped_semicolons in (True, False):
            source = YamlProvider(
                'test', config_dir, escaped_semicolons=escaped_semicolons
            )

            # scalar value: null
            scalar = Zone('scalar.null.', [])
            with self.assertRaises(ValidationError) as ctx:
                source.populate(scalar)
            self.assertEqual(['missing value(s)'], ctx.exception.reasons)

            # values list containing nulls alongside a valid string
            mixed = Zone('list.with.nulls.', [])
            with self.assertRaises(ValidationError) as ctx:
                source.populate(mixed)
            self.assertEqual(
                ['missing value(s)', 'missing value(s)'], ctx.exception.reasons
            )

            # values list that is entirely null
            all_null = Zone('all.null.', [])
            with self.assertRaises(ValidationError) as ctx:
                source.populate(all_null)
            self.assertEqual(
                ['missing value(s)', 'missing value(s)'], ctx.exception.reasons
            )

    def test_txt_empty_values_round_trip(self):
        zone = Zone('unit.tests.', [])
        expected = {'empty': [''], 'some-empty': ['', 'foo']}
        for name, values in expected.items():
            zone.add_record(
                Record.new(
                    zone, name, {'type': 'TXT', 'ttl': 60, 'values': values}
                )
            )
        for escaped_semicolons in (True, False):
            with TemporaryDirectory() as td:
                target = YamlProvider(
                    'target', td.dirname, escaped_semicolons=escaped_semicolons
                )
                target.apply(target.plan(zone))

                reloaded = Zone('unit.tests.', [])
                target.populate(reloaded)
                self.assertEqual(
                    expected, {r.name: r.values for r in reloaded.records}
                )
                # nothing left to change
                self.assertIsNone(target.plan(zone))

    def test_escaped_semicolons_deprecation(self):
        import warnings

        # Case 1: escaped_semicolons is not provided, should raise DeprecationWarning
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter('always')
            provider = YamlProvider('test', 'tests/config')
            self.assertTrue(provider.escaped_semicolons)

        self.assertTrue(
            any(
                'escaped_semicolons currently defaults to True, default value is DEPRECATED'
                in str(warning.message)
                for warning in w
                if issubclass(warning.category, DeprecationWarning)
            )
        )

        # Case 2: escaped_semicolons=True is explicitly provided, should NOT raise DeprecationWarning
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter('always')
            provider = YamlProvider(
                'test', 'tests/config', escaped_semicolons=True
            )
            self.assertTrue(provider.escaped_semicolons)

        self.assertFalse(
            any(
                'escaped_semicolons' in str(warning.message)
                for warning in w
                if issubclass(warning.category, DeprecationWarning)
            )
        )

        # Case 3: escaped_semicolons=False is explicitly provided, should NOT raise DeprecationWarning
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter('always')
            provider = YamlProvider(
                'test', 'tests/config', escaped_semicolons=False
            )
            self.assertFalse(provider.escaped_semicolons)

        self.assertFalse(
            any(
                'escaped_semicolons' in str(warning.message)
                for warning in w
                if issubclass(warning.category, DeprecationWarning)
            )
        )


class TestSplitYamlProvider(TestCase):
    def test_list_all_yaml_files(self):
        yaml_files = ('foo.yaml', '1.yaml', '$unit.tests.yaml')
        all_files = ('something', 'else', '1', '$$', '-f') + yaml_files
        all_dirs = ('dir1', 'dir2/sub', 'tricky.yaml')

        with TemporaryDirectory() as td:
            directory = join(td.dirname)

            # Create some files, some of them with a .yaml extension, all of
            # them empty.
            for emptyfile in all_files:
                touch(join(directory, emptyfile))
            # Do the same for some fake directories
            for emptydir in all_dirs:
                makedirs(join(directory, emptydir))

            # This isn't great, but given the variable nature of the temp dir
            # names, it's necessary.
            d = [join(directory, f) for f in yaml_files]
            self.assertEqual(len(yaml_files), len(d))

    def test_provider(self):
        source = SplitYamlProvider(
            'test',
            join(dirname(__file__), 'config/split'),
            extension='.tst',
            strict_supports=False,
        )

        zone = Zone('unit.tests.', [])
        dynamic_zone = Zone('dynamic.tests.', [])

        # With target we still see whatever is in the file
        source.populate(zone, target=source)
        self.assertEqual(20, len(zone.records))

        # without it we see everything too, doesn't make a difference
        zone = Zone('unit.tests.', [])
        source.populate(zone)
        self.assertEqual(20, len(zone.records))
        self.assertFalse([r for r in zone.records if r.name.startswith('only')])

        # temporarily enable zone file processing too, we should see one extra
        # record that came from unit.tests.
        source.disable_zonefile = False
        zone_both = Zone('unit.tests.', [])
        source.populate(zone_both)
        self.assertEqual(21, len(zone_both.records))
        n = len(zone_both.get('only-zone-file'))
        self.assertEqual(1, n)
        source.disable_zonefile = True

        # temporarily enable shared file processing, we should see one extra
        # record in the zone
        source.shared_filename = 'shared.yaml'
        zone_shared = Zone('unit.tests.', [])
        source.populate(zone_shared)
        self.assertEqual(21, len(zone_shared.records))
        n = len(zone_shared.get('only-shared'))
        self.assertEqual(1, n)
        dynamic_zone_shared = Zone('dynamic.tests.', [])
        source.populate(dynamic_zone_shared)
        self.assertEqual(6, len(dynamic_zone_shared.records))
        n = len(dynamic_zone_shared.get('only-shared'))
        self.assertEqual(1, n)
        source.shared_filename = None

        source.populate(dynamic_zone)
        self.assertEqual(5, len(dynamic_zone.records))
        self.assertFalse(
            [r for r in dynamic_zone.records if r.name.startswith('only')]
        )

        with TemporaryDirectory() as td:
            # Add some subdirs to make sure that it can create them
            directory = join(td.dirname, 'sub', 'dir')
            zone_dir = join(directory, 'unit.tests.tst')
            dynamic_zone_dir = join(directory, 'dynamic.tests.tst')
            target = SplitYamlProvider(
                'test',
                directory,
                extension='.tst',
                supports_root_ns=False,
                strict_supports=False,
            )

            # We add everything
            plan = target.plan(zone)
            self.assertEqual(
                17, len([c for c in plan.changes if isinstance(c, Create)])
            )
            self.assertFalse(isdir(zone_dir))

            # Now actually do it
            self.assertEqual(17, target.apply(plan))

            # Dynamic plan
            plan = target.plan(dynamic_zone)
            self.assertEqual(
                5, len([c for c in plan.changes if isinstance(c, Create)])
            )
            self.assertFalse(isdir(dynamic_zone_dir))
            # Apply it
            self.assertEqual(5, target.apply(plan))
            self.assertTrue(isdir(dynamic_zone_dir))

            # There should be no changes after the round trip
            reloaded = Zone('unit.tests.', [])
            target.populate(reloaded)
            self.assertDictEqual(
                {'included': ['test']},
                next(iter(reloaded.get('included'))).octodns,
            )

            # manually copy over the root since it will have been ignored
            # when things were written out
            reloaded.add_record(zone.root_ns)

            self.assertFalse(zone.changes(reloaded, target=source))

            # A 2nd sync should have nothing to do
            plan = target.plan(zone)
            self.assertFalse(plan)

            yaml_file = join(zone_dir, '$unit.tests.yaml')
            self.assertTrue(isfile(yaml_file))
            with open(yaml_file) as fh:
                data = safe_load(fh.read())
                roots = sorted(data.pop(''), key=lambda r: r['type'])
                self.assertIn('values', roots[0])  # A
                self.assertIn('geo', roots[0])  # geo made the trip
                self.assertIn('value', roots[1])  # CAA
                self.assertIn('values', roots[2])  # SSHFP

            # These records are stored as plural "values." Check each file to
            # ensure correctness.
            for record_name in (
                '_srv._tcp',
                'mx',
                'naptr',
                'sub',
                'txt',
                'urlfwd',
            ):
                yaml_file = join(zone_dir, f'{record_name}.yaml')
                self.assertTrue(isfile(yaml_file))
                with open(yaml_file) as fh:
                    data = safe_load(fh.read())
                    self.assertIn('values', data.pop(record_name))

            # These are stored as singular "value." Again, check each file.
            for record_name in (
                'aaaa',
                'cname',
                'dname',
                'included',
                'ptr',
                'spf',
                'www.sub',
                'www',
            ):
                yaml_file = join(zone_dir, f'{record_name}.yaml')
                self.assertTrue(isfile(yaml_file))
                with open(yaml_file) as fh:
                    data = safe_load(fh.read())
                    self.assertIn('value', data.pop(record_name))

            # Again with the plural, this time checking dynamic.tests.
            for record_name in ('a', 'aaaa', 'real-ish-a'):
                yaml_file = join(dynamic_zone_dir, f'{record_name}.yaml')
                self.assertTrue(isfile(yaml_file))
                with open(yaml_file) as fh:
                    data = safe_load(fh.read())
                    dyna = data.pop(record_name)
                    self.assertIn('values', dyna)
                    self.assertIn('dynamic', dyna)

            # Singular again.
            for record_name in ('cname', 'simple-weighted'):
                yaml_file = join(dynamic_zone_dir, f'{record_name}.yaml')
                self.assertTrue(isfile(yaml_file))
                with open(yaml_file) as fh:
                    data = safe_load(fh.read())
                    dyna = data.pop(record_name)
                    self.assertIn('value', dyna)
                    self.assertIn('dynamic', dyna)

    def test_deletes_remove_files(self):
        def build(*records):
            zone = Zone('unit.tests.', [])
            for name, _type, value in records:
                data = {'type': _type, 'ttl': 60, 'value': value}
                zone.add_record(Record.new(zone, name, data))
            return zone

        root = ('', 'A', '1.2.3.4')
        wildcard = ('*', 'A', '1.2.3.4')
        www = ('www', 'A', '1.2.3.4')
        www_txt = ('www', 'TXT', 'hello')
        other = ('münchen', 'A', '1.2.3.4')
        other_txt = ('münchen', 'TXT', 'hello')

        for split_catchall, catchalls in (
            (True, ['$unit.tests.yaml'] * 2),
            (False, ['.yaml', '*.yaml']),
        ):
            with TemporaryDirectory() as td:
                provider = YamlProvider(
                    'test',
                    td.dirname,
                    split_extension='.',
                    split_catchall=split_catchall,
                )
                for records, expected in (
                    (
                        (root, wildcard, www, www_txt, other, other_txt),
                        catchalls + ['www.yaml', 'münchen.yaml'],
                    ),
                    # one of the two types at www, and the wildcard
                    (
                        (root, www, other, other_txt),
                        catchalls[:1] + ['www.yaml', 'münchen.yaml'],
                    ),
                    # everything at the root and münchen
                    ((www,), ['www.yaml']),
                ):
                    desired = build(*records)
                    provider.apply(provider.plan(desired))
                    self.assertEqual(
                        sorted(set(expected)),
                        sorted(listdir(join(td.dirname, 'unit.tests.'))),
                    )
                    # nothing left to do
                    self.assertIsNone(provider.plan(desired))

    def test_empty(self):
        source = SplitYamlProvider(
            'test', join(dirname(__file__), 'config/split'), extension='.tst'
        )

        zone = Zone('empty.', [])

        # without it we see everything
        with self.assertRaises(ProviderException):
            source.populate(zone)

    def test_slash_in_names(self):
        # RFC 2317
        parent = Zone('2.0.192.in-addr.arpa.', [])
        child = Zone('0/25.2.0.192.in-addr.arpa.', [])
        for zone, name, _type, value in (
            (parent, '', 'NS', 'ns1.unit.tests.'),
            (parent, '0/25', 'NS', 'ns3.unit.tests.'),
            (child, '', 'NS', 'ns3.unit.tests.'),
            (child, '1', 'PTR', 'www.unit.tests.'),
        ):
            data = {'type': _type, 'ttl': 60, 'value': value}
            zone.add_record(Record.new(zone, name, data))

        with TemporaryDirectory() as td:
            provider = YamlProvider('test', td.dirname, split_extension='.tst')
            for zone in (parent, child):
                provider.apply(provider.plan(zone))

                # everything can be read back
                reloaded = Zone(zone.name, [])
                provider.populate(reloaded)
                self.assertEqual(
                    {(r.name, r._type): r.data for r in zone.records},
                    {(r.name, r._type): r.data for r in reloaded.records},
                )

            self.assertEqual(
                ['$2.0.192.in-addr.arpa.yaml', '0%2F25.yaml'],
                sorted(listdir(join(td.dirname, '2.0.192.in-addr.arpa.tst'))),
            )
            self.assertEqual(
                ['$0%2F25.2.0.192.in-addr.arpa.yaml', '1.yaml'],
                sorted(
                    listdir(join(td.dirname, '0/25.2.0.192.in-addr.arpa.tst'))
                ),
            )

    def test_deletes_remove_files_slash_in_names(self):
        # RFC 2317, a / is %2F in the filenames
        zone_name = '0/25.2.0.192.in-addr.arpa.'
        root = ('', 'TXT', 'hello')
        wildcard = ('*', 'TXT', 'hello')
        delegation = ('0/26', 'NS', 'ns3.unit.tests.')
        ptr = ('1', 'PTR', 'www.unit.tests.')

        with TemporaryDirectory() as td:
            provider = YamlProvider('test', td.dirname, split_extension='.tst')
            for records, expected in (
                (
                    (root, wildcard, delegation, ptr),
                    [
                        '$0%2F25.2.0.192.in-addr.arpa.yaml',
                        '0%2F26.yaml',
                        '1.yaml',
                    ],
                ),
                # the catchall and the name with a /
                ((ptr,), ['1.yaml']),
            ):
                desired = Zone(zone_name, [])
                for name, _type, value in records:
                    data = {'type': _type, 'ttl': 60, 'value': value}
                    desired.add_record(Record.new(desired, name, data))
                provider.apply(provider.plan(desired))
                self.assertEqual(
                    expected,
                    sorted(
                        listdir(
                            join(td.dirname, '0/25.2.0.192.in-addr.arpa.tst')
                        )
                    ),
                )
                # nothing left to do
                self.assertIsNone(provider.plan(desired))

    def test_unsorted(self):
        source = SplitYamlProvider(
            'test', join(dirname(__file__), 'config/split'), extension='.tst'
        )

        zone = Zone('unordered.', [])

        with self.assertRaises(ConstructorError):
            source.populate(zone)

        zone = Zone('unordered.', [])

        source = SplitYamlProvider(
            'test',
            join(dirname(__file__), 'config/split'),
            extension='.tst',
            enforce_order=False,
        )
        # no exception
        source.populate(zone)
        self.assertEqual(2, len(zone.records))

    def test_subzone_handling(self):
        source = SplitYamlProvider(
            'test', join(dirname(__file__), 'config/split'), extension='.tst'
        )

        # If we add `sub` as a sub-zone we'll reject `www.sub`
        zone = Zone('unit.tests.', ['sub'])
        with self.assertRaises(SubzoneRecordException) as ctx:
            source.populate(zone)
        msg = str(ctx.exception)
        self.assertTrue(
            msg.startswith(
                'Record www.sub.unit.tests. is under a managed subzone'
            )
        )
        self.assertTrue(msg.endswith('www.sub.yaml, line 3, column 3'))

    def test_copy(self):
        # going to put some sentinal values in here to ensure, these aren't
        # valid, but we shouldn't hit any code that cares during this test
        source = YamlProvider(
            'test',
            42,
            default_ttl=43,
            enforce_order=44,
            populate_should_replace=45,
            supports_root_ns=46,
        )
        copy = source.copy()
        self.assertEqual(source.directory, copy.directory)
        self.assertEqual(source.default_ttl, copy.default_ttl)
        self.assertEqual(source.enforce_order, copy.enforce_order)
        self.assertEqual(
            source.populate_should_replace, copy.populate_should_replace
        )
        self.assertEqual(source.supports_root_ns, copy.supports_root_ns)

        # same for split
        source = SplitYamlProvider(
            'test',
            42,
            extension=42.5,
            default_ttl=43,
            enforce_order=44,
            populate_should_replace=45,
            supports_root_ns=46,
        )
        copy = source.copy()
        self.assertEqual(source.directory, copy.directory)
        self.assertEqual(source.split_extension, copy.split_extension)
        self.assertEqual(source.default_ttl, copy.default_ttl)
        self.assertEqual(source.enforce_order, copy.enforce_order)
        self.assertEqual(
            source.populate_should_replace, copy.populate_should_replace
        )
        self.assertEqual(source.supports_root_ns, copy.supports_root_ns)

    def test_list_zones(self):
        provider = SplitYamlProvider(
            'test', 'tests/config/split', extension='.tst'
        )
        self.assertEqual(
            [
                'dynamic.tests.',
                'empty.',
                'subzone.unit.tests.',
                'unit.tests.',
                'unordered.',
            ],
            sorted(provider.list_zones()),
        )

    def test_hybrid_directory(self):
        source = YamlProvider(
            'test',
            join(dirname(__file__), 'config/hybrid'),
            split_extension='.',
            strict_supports=False,
        )

        # flat zone file only
        zone = Zone('one.test.', [])
        source.populate(zone)
        self.assertEqual(1, len(zone.records))

        # split zone only
        zone = Zone('two.test.', [])
        source.populate(zone)
        self.assertEqual(2, len(zone.records))


class TestOverridingYamlProvider(TestCase):
    def test_provider(self):
        config = join(dirname(__file__), 'config')
        override_config = join(dirname(__file__), 'config', 'override')
        base = YamlProvider(
            'base',
            config,
            populate_should_replace=False,
            supports_root_ns=False,
        )
        override = YamlProvider(
            'test',
            override_config,
            populate_should_replace=True,
            supports_root_ns=False,
        )

        zone = Zone('dynamic.tests.', [])

        # Load the base, should see the 5 records
        base.populate(zone)
        got = {r.name: r for r in zone.records}
        self.assertEqual(6, len(got))
        # We get the "dynamic" A from the base config
        self.assertIn('dynamic', got['a'].data)
        # No added
        self.assertNotIn('added', got)

        # Load the overrides, should replace one and add 1
        override.populate(zone)
        got = {r.name: r for r in zone.records}
        self.assertEqual(7, len(got))
        # 'a' was replaced with a generic record
        self.assertEqual(
            {'ttl': 3600, 'values': ['4.4.4.4', '5.5.5.5']}, got['a'].data
        )
        # And we have the new one
        self.assertIn('added', got)
