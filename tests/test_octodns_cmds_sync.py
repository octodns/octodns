#
#
#

from unittest import TestCase
from unittest.mock import patch

from octodns.cmds.sync import main


class TestCmdsSync(TestCase):
    def _sync_kwargs(self, *argv):
        with (
            patch('sys.argv', ['octodns-sync', '--config-file', 'x', *argv]),
            patch('octodns.cmds.args.ArgumentParser._setup_logging'),
            patch('octodns.cmds.sync.Manager') as manager,
        ):
            main()
        manager.assert_called_once_with('x')
        return manager.return_value.sync.call_args.kwargs

    def test_defaults(self):
        kwargs = self._sync_kwargs()
        self.assertFalse(kwargs['force'])
        self.assertFalse(kwargs['force_dnssec_disable'])

    def test_force_abbreviation(self):
        # --dnssec-force-disable doesn't make abbreviations of --force
        # ambiguous
        for abbrev in ('--f', '--fo', '--for', '--forc'):
            kwargs = self._sync_kwargs(abbrev)
            self.assertTrue(kwargs['force'], abbrev)
            self.assertFalse(kwargs['force_dnssec_disable'], abbrev)

    def test_dnssec_force_disable(self):
        kwargs = self._sync_kwargs('--dnssec-force-disable')
        self.assertFalse(kwargs['force'])
        self.assertTrue(kwargs['force_dnssec_disable'])
