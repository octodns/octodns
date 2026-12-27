#
#
#

from asyncio import Semaphore, run
from csv import reader
from io import StringIO
from json import loads
from os.path import join
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import pytest
from dns.rdata import from_text

from octodns.cmds.report import async_resolve
from octodns.cmds.report import main as report_main
from octodns.record import Record
from octodns.zone import Zone

CONFIG = '''---
providers:
  config:
    class: octodns.provider.yaml.YamlProvider
    directory: {directory}
zones:
  unit.tests.:
    sources:
      - config
    targets:
      - config
'''

ZONE = '''---
? ''
: type: TXT
  value: v=spf1 -all
_dmarc:
  type: TXT
  value: v=DMARC1\\; p=none\\; rua=mailto:a@unit.tests,mailto:b@unit.tests
www:
  - type: A
    value: 1.2.3.4
  - type: HTTPS
    value:
      svcparams:
        alpn:
          - h2
          - h3
      svcpriority: 1
      targetname: .
xn--dj-kia8a:
  type: A
  value: 1.2.3.4
'''

ANSWERS = {
    ('unit.tests.', 'TXT'): '"v=spf1 -all"',
    (
        '_dmarc.unit.tests.',
        'TXT',
    ): '"v=DMARC1; p=none; rua=mailto:a@unit.tests,mailto:b@unit.tests"',
    ('www.unit.tests.', 'A'): '1.2.3.4',
    ('www.unit.tests.', 'HTTPS'): '1 . alpn="h2,h3"',
    ('xn--dj-kia8a.unit.tests.', 'A'): '1.2.3.4',
}


async def _resolve(self, qname, rdtype):
    return [from_text('IN', rdtype, ANSWERS[(qname, rdtype)])]


class TestAsyncResolve(TestCase):
    # asyncio's event loop needs a socket pair, no queries are sent
    @pytest.mark.enable_socket
    def test_unsupported_types(self):
        zone = Zone('unit.tests.', [])
        urlfwd = {
            'code': 302,
            'masking': 2,
            'path': '/',
            'query': 0,
            'target': 'http://www.unit.tests/',
        }
        for _type, value in (('ALIAS', 'www.unit.tests.'), ('URLFWD', urlfwd)):
            record = Record.new(
                zone, '', {'type': _type, 'ttl': 60, 'value': value}
            )
            self.assertEqual(
                [record, '192.0.2.1', ['*unsupported type*']],
                run(async_resolve(record, '192.0.2.1', 1, Semaphore(1))),
            )


class TestReport(TestCase):
    def _report(self, *args):
        with TemporaryDirectory() as directory:
            config_file = join(directory, 'config.yaml')
            with open(config_file, 'w') as fh:
                fh.write(CONFIG.format(directory=directory))
            with open(join(directory, 'unit.tests.yaml'), 'w') as fh:
                fh.write(ZONE)

            argv = [
                'octodns-report',
                '--config-file',
                config_file,
                '--zone',
                'unit.tests.',
                '--source',
                'config',
                *args,
                '192.0.2.1',
            ]
            buf = StringIO()
            with (
                patch('sys.argv', argv),
                patch('sys.stdout', buf),
                patch('octodns.cmds.report.AsyncResolver.resolve', _resolve),
            ):
                report_main()

        return buf.getvalue()

    # asyncio's event loop needs a socket pair, no queries are sent
    @pytest.mark.enable_socket
    def test_csv_values_with_commas(self):
        lines = self._report().strip().splitlines()
        self.assertEqual(
            [
                'Name,Type,TTL,192.0.2.1,Consistent',
                'unit.tests.,TXT,3600,"v=spf1 -all",True',
                '_dmarc.unit.tests.,TXT,3600,"""v=DMARC1; p=none; rua=mailto:a@unit.tests,mailto:b@unit.tests""",True',
                'www.unit.tests.,A,3600,1.2.3.4,True',
                'www.unit.tests.,HTTPS,3600,"1 . alpn=""h2,h3""",True',
                'déjà.unit.tests.,A,3600,1.2.3.4,True',
            ],
            lines,
        )

        # the values with commas read back as a single column
        rows = list(reader(lines))
        for row in (rows[2], rows[4]):
            self.assertEqual(
                [ANSWERS[(row[0], row[1])], 'True'], row[3:], row[0]
            )

    @pytest.mark.enable_socket
    def test_json_idn(self):
        report = loads(self._report('--output-format', 'json'))
        # the answers and consistent are under the same, decoded, name
        self.assertEqual(
            {'A': {'192.0.2.1': ['1.2.3.4'], 'consistent': True}},
            report['déjà.unit.tests.'],
        )
        self.assertNotIn('xn--dj-kia8a.unit.tests.', report)
