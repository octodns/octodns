#
#
#

import warnings
from copy import deepcopy
from os import environ, listdir, remove
from os.path import dirname, isfile, join
from unittest import TestCase
from unittest.mock import MagicMock, call, patch

import dns.exception
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.DS
import dns.resolver
from dns.rdata import from_text as Rdata_from_text
from helpers import (
    DnssecStopSigningProvider,
    DummySecrets,
    DynamicProvider,
    GeoProvider,
    NoSshFpProvider,
    PlannableProvider,
    SimpleProvider,
    TemporaryDirectory,
)
from helpers import TestRecordValidator as _TestRecordValidator
from helpers import TestZoneValidator as _TestZoneValidator
from helpers import (
    ds_no_answer,
    resolve_no_ds,
    validators_snapshot,
    zone_validators_snapshot,
)

from octodns import __version__
from octodns.context import ContextDict
from octodns.idna import IdnaDict, idna_encode
from octodns.manager import (
    MainThreadExecutor,
    Manager,
    ManagerException,
    _AggregateTarget,
)
from octodns.merge import CaaMerger, TxtMerger
from octodns.processor.base import BaseProcessor
from octodns.processor.meta import MetaProcessor
from octodns.processor.ownership import OwnershipProcessor
from octodns.provider.plan import (
    DnssecDisableUnsafe,
    Plan,
    RootNsChange,
    UnsafePlan,
)
from octodns.provider.yaml import YamlProvider
from octodns.record import Create, Delete, Record, Update
from octodns.record.dnskey import DnskeyValue
from octodns.record.ds import DsValue
from octodns.record.exception import ValidationError as RecordValidationError
from octodns.record.validator import RecordValidator
from octodns.secret.environ import EnvironSecretsException
from octodns.yaml import safe_load
from octodns.zone import Zone
from octodns.zone.exception import ValidationError, ZoneException

config_dir = join(dirname(__file__), 'config')


def get_config_filename(which):
    return join(config_dir, which)


def reset(directory):
    for filename in listdir(directory):
        if filename.endswith('.yaml'):
            filename = join(directory, filename)
            remove(filename)


class TestManager(TestCase):
    def test_missing_provider_class(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('missing-provider-class.yaml')).sync()
        self.assertIn('missing class', str(ctx.exception))

    def test_bad_provider_class(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('bad-provider-class.yaml')).sync()
        self.assertIn('Unknown provider class', str(ctx.exception))

    def test_bad_provider_class_module(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(
                get_config_filename('bad-provider-class-module.yaml')
            ).sync()
        self.assertIn('Unknown provider class', str(ctx.exception))

    def test_bad_provider_class_no_module(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(
                get_config_filename('bad-provider-class-no-module.yaml')
            ).sync()
        self.assertIn('Unknown provider class', str(ctx.exception))

    def test_missing_provider_config(self):
        # Missing provider config
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('missing-provider-config.yaml')).sync()
        self.assertIn('provider config', str(ctx.exception))

    def test_missing_env_config(self):
        # details of the EnvironSecrets will be tested in dedicated tests
        with self.assertRaises(EnvironSecretsException) as ctx:
            Manager(get_config_filename('missing-provider-env.yaml')).sync()
        self.assertIn('missing env var', str(ctx.exception))

    def test_missing_source(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('provider-problems.yaml')).sync(
                ['missing.sources.']
            )
        self.assertIn('missing sources', str(ctx.exception))

    def test_missing_zone(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('dynamic-config.yaml')).sync(
                ['missing.zones.']
            )
        self.assertIn('Requested zone ', str(ctx.exception))

    def test_missing_targets(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('provider-problems.yaml')).sync(
                ['missing.targets.']
            )
        self.assertIn('missing targets', str(ctx.exception))

    def test_unknown_source(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('provider-problems.yaml')).sync(
                ['unknown.source.']
            )
        self.assertIn('unknown source', str(ctx.exception))

    def test_unknown_target(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('provider-problems.yaml')).sync(
                ['unknown.target.']
            )
        self.assertIn('unknown target', str(ctx.exception))

    def test_bad_plan_output_class(self):
        with self.assertRaises(ManagerException) as ctx:
            name = 'bad-plan-output-missing-class.yaml'
            Manager(get_config_filename(name)).sync()
        self.assertIn('plan_output bad is missing class', str(ctx.exception))

    def test_bad_plan_output_config(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('bad-plan-output-config.yaml')).sync()
        self.assertIn(
            'Incorrect plan_output config for bad', str(ctx.exception)
        )

    def test_validators_missing_class(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('validators-missing-class.yaml'))
        self.assertIn('missing class', str(ctx.exception))

    def test_validators_bad_class(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('validators-bad-class.yaml'))
        self.assertIn('Unknown validator class', str(ctx.exception))

    def test_validators_wrong_base(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('validators-wrong-base.yaml'))
        self.assertIn(
            'must extend RecordValidator, ValueValidator, or ZoneValidator',
            str(ctx.exception),
        )

    def test_validators_bad_config(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('validators-bad-config.yaml'))
        self.assertIn('Incorrect validator config', str(ctx.exception))

    def test_validators_unknown_name(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('validators-unknown-name.yaml'))
        self.assertIn('Unknown validator', str(ctx.exception))

    def test_validators_disable_bridge(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('validators-disable-bridge.yaml'))
        self.assertIn('Cannot disable bridge validator', str(ctx.exception))

    def test_validators_override_builtin(self):
        # A config validator whose id matches a built-in (here "name-rfc")
        # replaces the built-in rather than raising a collision error.
        with validators_snapshot():
            Manager(get_config_filename('validators-override-builtin.yaml'))
            global_validators = Record.registered_validators()['record']['*']
            replaced = next(v for v in global_validators if v.id == 'name-rfc')
            self.assertIsInstance(replaced, _TestRecordValidator)

    def test_validators_add_global(self):
        with validators_snapshot():
            Manager(get_config_filename('validators-add-global.yaml'))
            global_validators = Record.registered_validators()['record'].get(
                '*', []
            )
            self.assertTrue(
                any(v.id == 'my-test-validator' for v in global_validators)
            )

    def test_validators_add_with_kwargs(self):
        with validators_snapshot():
            Manager(get_config_filename('validators-add-with-kwargs.yaml'))
            global_validators = Record.registered_validators()['record'].get(
                '*', []
            )
            v = next(
                (v for v in global_validators if v.id == 'my-test-validator'),
                None,
            )
            self.assertIsNotNone(v)
            self.assertEqual(300, v.min_ttl)

    def test_validators_value_validator(self):
        with validators_snapshot():
            Manager(get_config_filename('validators-value-validator.yaml'))
            txt_validators = Record.registered_validators()['value'].get(
                'TXT', []
            )
            self.assertTrue(
                any(v.id == 'my-value-validator' for v in txt_validators)
            )

    def test_validators_disable(self):
        with validators_snapshot():
            Manager(get_config_filename('validators-disable.yaml'))
            global_validators = Record.registered_validators()['record'].get(
                '*', []
            )
            self.assertFalse(
                any(v.id == 'healthcheck' for v in global_validators)
            )

    def test_validators_disable_type(self):
        with validators_snapshot():
            Manager(get_config_filename('validators-disable-type.yaml'))
            mx_validators = Record.registered_validators()['value'].get(
                'MX', []
            )
            self.assertFalse(any(v.id == 'mx-value' for v in mx_validators))

    def test_validators_disable_unknown(self):
        # Disabling an id that isn't registered anywhere should warn but not
        # raise — typos in disable_validators are user-visible without
        # breaking the run.
        with validators_snapshot():
            with self.assertLogs('Manager', level='WARNING') as logs:
                Manager(get_config_filename('validators-disable-unknown.yaml'))
            self.assertTrue(
                any(
                    'this-id-does-not-exist' in msg and 'no validator' in msg
                    for msg in logs.output
                )
            )

    def test_validators_enabled_default(self):
        # Without manager.enabled, legacy validators are active.
        with validators_snapshot():
            Manager(get_config_filename('validators-disable.yaml'))
            global_validators = Record.registered_validators()['record'].get(
                '*', []
            )
            self.assertTrue(any(v.id == 'name-rfc' for v in global_validators))
            self.assertTrue(any(v.id == 'ttl-rfc' for v in global_validators))

    def test_validators_enabled_sets(self):
        # manager.enabled can include multiple set names; validators
        # belonging to any of those sets become active.
        with validators_snapshot():
            # Register a validator in a custom set so enable_validators picks it up
            class TestSetValidator(RecordValidator):
                def __init__(self):
                    super().__init__('test-set-member', sets={'test-set'})

            v = TestSetValidator()
            Record.register_validator(v, types=['A'])
            Manager(get_config_filename('validators-enabled-sets.yaml'))
            a_validators = Record.registered_validators()['record'].get('A', [])
            self.assertTrue(
                any(v.id == 'test-set-member' for v in a_validators)
            )
            # legacy validators are still active too
            global_validators = Record.registered_validators()['record'].get(
                '*', []
            )
            self.assertTrue(any(v.id == 'name-rfc' for v in global_validators))

    def test_validators_enabled_empty(self):
        # manager.enabled: [] removes all non-bridge validators from active.
        with validators_snapshot():
            Manager(get_config_filename('validators-enabled-empty.yaml'))
            active = Record.registered_validators()
            for type_validators in active['record'].values():
                for v in type_validators:
                    self.assertTrue(
                        v.id.startswith('_'),
                        f'Non-bridge validator {v.id!r} still active',
                    )

    def test_validators_enabled_string(self):
        # A bare string for manager.enabled must raise a clear error rather
        # than silently iterating its characters as set members.
        with validators_snapshot():
            with self.assertRaises(ManagerException) as ctx:
                Manager(get_config_filename('validators-enabled-string.yaml'))
            self.assertIn('must be a list', str(ctx.exception))

    def test_validators_enabled_logging(self):
        # Manager logs enabled sets at INFO.
        with validators_snapshot():
            with self.assertLogs('Manager', level='INFO') as logs:
                Manager(get_config_filename('validators-enabled-sets.yaml'))
            self.assertTrue(any('enabling sets' in msg for msg in logs.output))

    def test_validators_add_types(self):
        # types in validators: config scopes registration without manager.validators.
        with validators_snapshot():
            Manager(get_config_filename('validators-add.yaml'))
            mx_validators = Record.registered_validators()['record'].get(
                'MX', []
            )
            self.assertTrue(
                any(v.id == 'my-test-validator' for v in mx_validators)
            )
            global_validators = Record.registered_validators()['record'].get(
                '*', []
            )
            self.assertFalse(
                any(v.id == 'my-test-validator' for v in global_validators)
            )

    def test_validators_add_types_string(self):
        # types: MX as a bare string is normalized to a list.
        with validators_snapshot():
            Manager(get_config_filename('validators-add-types-string.yaml'))
            mx_validators = Record.registered_validators()['record'].get(
                'MX', []
            )
            self.assertTrue(
                any(v.id == 'my-test-validator' for v in mx_validators)
            )

    def test_validators_add_logging(self):
        # Manager logs each explicitly enabled validator at INFO.
        with validators_snapshot():
            with self.assertLogs('Manager', level='INFO') as logs:
                Manager(get_config_filename('validators-add-global.yaml'))
            self.assertTrue(
                any(
                    'enabled validator' in msg and 'my-test-validator' in msg
                    for msg in logs.output
                )
            )

    def test_validators_disable_logging(self):
        # Manager logs each successfully disabled validator at INFO.
        with validators_snapshot():
            with self.assertLogs('Manager', level='INFO') as logs:
                Manager(get_config_filename('validators-disable.yaml'))
            self.assertTrue(
                any(
                    'disabled validator' in msg and 'healthcheck' in msg
                    for msg in logs.output
                )
            )

    # ── Zone validator manager wiring tests ──────────────────────────────────

    def test_zone_validators_missing_class(self):
        with zone_validators_snapshot():
            with self.assertRaises(ManagerException) as ctx:
                Manager(
                    get_config_filename('zone-validators-missing-class.yaml')
                )
            self.assertIn('missing class', str(ctx.exception))

    def test_zone_validators_wrong_base(self):
        with zone_validators_snapshot():
            with self.assertRaises(ManagerException) as ctx:
                Manager(get_config_filename('zone-validators-wrong-base.yaml'))
            self.assertIn(
                'must extend RecordValidator, ValueValidator, or ZoneValidator',
                str(ctx.exception),
            )

    def test_zone_validators_bad_config(self):
        with zone_validators_snapshot():
            with self.assertRaises(ManagerException) as ctx:
                Manager(get_config_filename('zone-validators-bad-config.yaml'))
            self.assertIn('Incorrect validator config', str(ctx.exception))

    def test_zone_validators_override_builtin(self):
        # A config validator whose id matches a built-in (here "mail")
        # replaces the built-in rather than raising a collision error.
        with zone_validators_snapshot():
            Manager(
                get_config_filename('zone-validators-override-builtin.yaml')
            )
            active = Zone.registered_zone_validators()
            replaced = next(v for v in active if v.id == 'mail')
            self.assertIsInstance(replaced, _TestZoneValidator)

    def test_zone_validators_add(self):
        with zone_validators_snapshot():
            Manager(get_config_filename('zone-validators-add.yaml'))
            ids = [v.id for v in Zone.available_zone_validators()]
            self.assertIn('my-test-zone-validator', ids)

    def test_zone_validators_add_with_kwargs(self):
        with zone_validators_snapshot():
            Manager(get_config_filename('zone-validators-add-with-kwargs.yaml'))
            active = Zone.registered_zone_validators()
            v = next(
                (v for v in active if v.id == 'my-test-zone-validator'), None
            )
            self.assertIsNotNone(v)
            self.assertTrue(v.require_mx)

    def test_zone_validators_enable(self):
        with zone_validators_snapshot():
            Manager(get_config_filename('zone-validators-enable.yaml'))
            active_ids = [v.id for v in Zone.registered_zone_validators()]
            self.assertIn('my-test-zone-validator', active_ids)

    def test_zone_validators_unknown_name(self):
        with zone_validators_snapshot():
            with self.assertRaises(ManagerException) as ctx:
                Manager(
                    get_config_filename('zone-validators-unknown-name.yaml')
                )
            self.assertIn('Unknown zone validator', str(ctx.exception))

    def test_zone_validators_disable(self):
        with zone_validators_snapshot():
            Manager(get_config_filename('zone-validators-enabled-sets.yaml'))
            active_ids = [v.id for v in Zone.registered_zone_validators()]
            self.assertIn('mail', active_ids)

        with zone_validators_snapshot():
            Manager(get_config_filename('zone-validators-disable.yaml'))
            active_ids = [v.id for v in Zone.registered_zone_validators()]
            self.assertNotIn('mail', active_ids)

    def test_zone_validators_disable_unknown(self):
        with zone_validators_snapshot():
            with self.assertLogs('Manager', level='WARNING') as logs:
                Manager(
                    get_config_filename('zone-validators-disable-unknown.yaml')
                )
            self.assertTrue(
                any(
                    'this-id-does-not-exist' in msg
                    and 'no zone validator' in msg
                    for msg in logs.output
                )
            )

    def test_zone_validators_enabled_sets(self):
        with zone_validators_snapshot():
            Manager(get_config_filename('zone-validators-enabled-sets.yaml'))
            active_ids = [v.id for v in Zone.registered_zone_validators()]
            self.assertIn('mail', active_ids)

    def test_record_validators_renamed_key(self):
        with validators_snapshot():
            Manager(
                get_config_filename(
                    'zone-validators-record-validators-renamed.yaml'
                )
            )
            global_validators = Record.registered_validators()['record'].get(
                '*', []
            )
            self.assertTrue(
                any(v.id == 'my-test-validator' for v in global_validators)
            )

    def test_record_validators_legacy_key_deprecated(self):
        with validators_snapshot():
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter('always')
                Manager(
                    get_config_filename(
                        'zone-validators-record-validators-legacy-key.yaml'
                    )
                )
            self.assertTrue(
                any(
                    'record.validators' in str(warning.message)
                    for warning in w
                    if issubclass(warning.category, DeprecationWarning)
                )
            )

    def test_record_validators_both_keys_raises(self):
        with validators_snapshot():
            with self.assertRaises(ManagerException) as ctx:
                Manager(
                    get_config_filename(
                        'zone-validators-record-validators-both-keys.yaml'
                    )
                )
            self.assertIn(
                'record.validators and manager.validators.validators cannot both be set',
                str(ctx.exception),
            )

    def test_disable_record_validators_renamed_key(self):
        with validators_snapshot():
            Manager(
                get_config_filename(
                    'zone-validators-disable-record-validators-renamed.yaml'
                )
            )
            global_validators = Record.registered_validators()['record'].get(
                '*', []
            )
            self.assertFalse(
                any(v.id == 'healthcheck' for v in global_validators)
            )

    def test_disable_record_validators_legacy_key_deprecated(self):
        with validators_snapshot():
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter('always')
                Manager(
                    get_config_filename(
                        'zone-validators-disable-record-validators-legacy-key.yaml'
                    )
                )
            self.assertTrue(
                any(
                    'record.disable_validators' in str(warning.message)
                    for warning in w
                    if issubclass(warning.category, DeprecationWarning)
                )
            )

    def test_disable_record_validators_both_keys_raises(self):
        with validators_snapshot():
            with self.assertRaises(ManagerException) as ctx:
                Manager(
                    get_config_filename(
                        'zone-validators-disable-record-validators-both-keys.yaml'
                    )
                )
            self.assertIn(
                'record.disable_validators and manager.validators.disable_validators cannot both be set',
                str(ctx.exception),
            )

    def test_zone_validators_disable_bridge(self):
        with zone_validators_snapshot():
            with self.assertRaises(ManagerException) as ctx:
                Manager(
                    get_config_filename('zone-validators-disable-bridge.yaml')
                )
            self.assertIn('Cannot disable bridge', str(ctx.exception))

    def test_zone_validators_disable_active_logs_info(self):
        with zone_validators_snapshot():
            with self.assertLogs('Manager', level='INFO') as logs:
                Manager(
                    get_config_filename('zone-validators-disable-active.yaml')
                )
            self.assertTrue(
                any(
                    'disabled zone validator' in msg and 'mail' in msg
                    for msg in logs.output
                )
            )

    def test_zone_validators_lifecycle_in_populate_and_plan(self):
        # Test that zone validators run in _populate_and_plan and raise when
        # not lenient, and log a warning when lenient.
        with zone_validators_snapshot():
            with TemporaryDirectory() as tmpdir:
                environ['YAML_TMP_DIR'] = tmpdir.dirname
                environ['YAML_TMP_DIR2'] = tmpdir.dirname
                manager = Manager(get_config_filename('simple.yaml'))
                from octodns.zone.validator import ValidationReason

                with patch.object(
                    Zone.validators,
                    'process_zone',
                    return_value=[
                        ValidationReason(
                            'zone is broken', [], validator_id='test-mock'
                        )
                    ],
                ):
                    with self.assertRaises(ValidationError) as ctx:
                        manager.sync(
                            dry_run=True, eligible_zones=['unit.tests.']
                        )
                    self.assertIn('zone is broken', str(ctx.exception))

    def test_zone_validators_lifecycle_lenient_in_populate_and_plan(self):
        with zone_validators_snapshot():
            with TemporaryDirectory() as tmpdir:
                environ['YAML_TMP_DIR'] = tmpdir.dirname
                environ['YAML_TMP_DIR2'] = tmpdir.dirname
                manager = Manager(
                    get_config_filename('simple-lenient-zone.yaml')
                )
                from octodns.zone.validator import ValidationReason

                with patch.object(
                    Zone.validators,
                    'process_zone',
                    return_value=[
                        ValidationReason(
                            'zone is broken', [], validator_id='test-mock'
                        )
                    ],
                ):
                    with self.assertLogs('Zone', level='WARNING') as logs:
                        manager.sync(dry_run=True)
                    self.assertTrue(
                        any('zone is broken' in msg for msg in logs.output)
                    )

    def test_zone_validators_lifecycle_in_dump(self):
        with zone_validators_snapshot():
            with TemporaryDirectory() as tmpdir:
                manager = Manager(get_config_filename('simple.yaml'))
                from octodns.zone.validator import ValidationReason

                with patch.object(
                    Zone.validators,
                    'process_zone',
                    return_value=[
                        ValidationReason(
                            'zone is broken', [], validator_id='test-mock'
                        )
                    ],
                ):
                    with self.assertRaises(ValidationError) as ctx:
                        manager.dump(
                            zone='unit.tests.',
                            output_dir=tmpdir.dirname,
                            sources=['in'],
                        )
                    self.assertIn('zone is broken', str(ctx.exception))

    def test_zone_validators_lifecycle_lenient_in_dump(self):
        with zone_validators_snapshot():
            with TemporaryDirectory() as tmpdir:
                manager = Manager(get_config_filename('simple.yaml'))
                from octodns.zone.validator import ValidationReason

                with patch.object(
                    Zone.validators,
                    'process_zone',
                    return_value=[
                        ValidationReason(
                            'zone is broken', [], validator_id='test-mock'
                        )
                    ],
                ):
                    with self.assertLogs('Zone', level='WARNING') as logs:
                        manager.dump(
                            zone='unit.tests.',
                            output_dir=tmpdir.dirname,
                            sources=['in'],
                            lenient=True,
                        )
                    self.assertTrue(
                        any('zone is broken' in msg for msg in logs.output)
                    )

    def test_zone_validators_lifecycle_in_validate_configs(self):
        with zone_validators_snapshot():
            from octodns.zone.validator import ValidationReason

            with patch.object(
                Zone.validators,
                'process_zone',
                return_value=[
                    ValidationReason(
                        'zone is broken', [], validator_id='test-mock'
                    )
                ],
            ):
                with self.assertRaises(ValidationError) as ctx:
                    Manager(
                        get_config_filename('simple-validate.yaml')
                    ).validate_configs()
                self.assertIn('zone is broken', str(ctx.exception))

    def test_validate_configs_partial_zone(self):
        # simple-validate.yaml has a non-YAML source (helpers.SimpleProvider)
        # so the zone is only partially populated during validate_configs
        from octodns.zone.validator import ValidationReason, ZoneValidator

        class Absent(ZoneValidator):
            def validate(self, zone):
                return [ValidationReason('absent', [], validator_id=self.id)]

        class AbsentComplete(Absent):
            requires_complete_zone = True

        with zone_validators_snapshot():
            Zone.register_zone_validator(AbsentComplete('absent-complete'))
            Zone.enable_zone_validators({'strict'})
            Zone.validators.enable('absent-complete')
            # skipped, doesn't raise
            Manager(
                get_config_filename('simple-validate.yaml')
            ).validate_configs()

            # control: one that doesn't require a complete zone still runs
            Zone.validators.disable('absent-complete')
            Zone.register_zone_validator(Absent('absent'))
            Zone.validators.enable('absent')
            with self.assertRaises(ValidationError):
                Manager(
                    get_config_filename('simple-validate.yaml')
                ).validate_configs()

    def test_validate_configs_sub_zone_delegation_partial(self):
        # the parent comes from a non-YAML source so its NS record for the
        # sub-zone may not have been loaded when validate_configs runs
        with zone_validators_snapshot():
            manager = Manager(
                get_config_filename('sub-zone-delegation-partial.yaml')
            )
            self.assertIn('sub-zone-delegation', Zone.validators.active)
            manager.validate_configs()

    def test_validate_configs_complete_zone_validators(self):
        # the NS record is in YAML but its in-zone glue would come from the
        # non-YAML source, which isn't populated by validate_configs, so
        # glue-for-in-zone-ns must be skipped rather than report it missing
        with zone_validators_snapshot():
            manager = Manager(get_config_filename('complete-zone-partial.yaml'))
            self.assertIn('glue-for-in-zone-ns', Zone.validators.active)
            manager.validate_configs()

    def test_zone_validators_lifecycle_lenient_in_validate_configs(self):
        with zone_validators_snapshot():
            from octodns.zone.validator import ValidationReason

            with patch.object(
                Zone.validators,
                'process_zone',
                return_value=[
                    ValidationReason(
                        'zone is broken', [], validator_id='test-mock'
                    )
                ],
            ):
                with self.assertLogs('Zone', level='WARNING') as logs:
                    Manager(
                        get_config_filename('simple-validate.yaml')
                    ).validate_configs(lenient=True)
                self.assertTrue(
                    any('zone is broken' in msg for msg in logs.output)
                )

    def test_source_only_as_a_target(self):
        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('provider-problems.yaml')).sync(
                ['not.targetable.']
            )
        self.assertIn('does not support targeting', str(ctx.exception))

    def test_always_dry_run(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            tc = Manager(get_config_filename('always-dry-run.yaml')).sync(
                dry_run=False
            )
            # only the stuff from subzone, unit.tests. is always-dry-run
            self.assertEqual(3, tc)

    def test_simple(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname

            tc = Manager(get_config_filename('simple.yaml')).sync(dry_run=False)
            self.assertEqual(28, tc)

            # try with just one of the zones
            reset(tmpdir.dirname)
            tc = Manager(get_config_filename('simple.yaml')).sync(
                dry_run=False, eligible_zones=['unit.tests.']
            )
            self.assertEqual(22, tc)

            # the subzone, with 2 targets
            reset(tmpdir.dirname)
            tc = Manager(get_config_filename('simple.yaml')).sync(
                dry_run=False, eligible_zones=['subzone.unit.tests.']
            )
            self.assertEqual(6, tc)

            # and finally the empty zone
            reset(tmpdir.dirname)
            tc = Manager(get_config_filename('simple.yaml')).sync(
                dry_run=False, eligible_zones=['empty.']
            )
            self.assertEqual(0, tc)

            # Again with force
            reset(tmpdir.dirname)
            tc = Manager(get_config_filename('simple.yaml')).sync(
                dry_run=False, force=True
            )
            self.assertEqual(28, tc)

            # Again with max_workers = 1
            reset(tmpdir.dirname)
            tc = Manager(
                get_config_filename('simple.yaml'), max_workers=1
            ).sync(dry_run=False, force=True)
            self.assertEqual(28, tc)

            # Include meta
            reset(tmpdir.dirname)
            tc = Manager(
                get_config_filename('simple.yaml'),
                max_workers=1,
                include_meta=True,
            ).sync(dry_run=False, force=True)
            self.assertEqual(33, tc)

    def test_enable_checksum(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(
                get_config_filename('simple.yaml'), enable_checksum=True
            )

            # initial/dry run is fine w/o checksum
            tc = manager.sync(dry_run=True)
            self.assertEqual(0, tc)

            # trying to apply it fails w/o required checksum
            with self.assertRaises(ManagerException) as ctx:
                manager.sync(dry_run=False)
            msg, checksum = str(ctx.exception).rsplit('=', 1)
            self.assertEqual('checksum=None does not match computed', msg)
            self.assertTrue(checksum)

            # wrong checksum fails
            with self.assertRaises(ManagerException) as ctx:
                manager.sync(checksum='xyz')
            msg, checksum = str(ctx.exception).rsplit('=', 1)
            self.assertEqual('checksum=xyz does not match computed', msg)
            self.assertTrue(checksum)

            # correct checksum applies (w/o dry_run=False)
            tc = manager.sync(checksum=checksum)
            self.assertEqual(28, tc)

    def test_checksum_not_enabled(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple.yaml'))

            # a checksum can't be verified when it's not enabled, nothing is
            # applied with or without dry_run
            for dry_run in (True, False):
                with self.assertRaises(ManagerException) as ctx:
                    manager.sync(dry_run=dry_run, checksum='xyz')
                self.assertEqual(
                    'checksum provided, but manager.enable_checksum is not enabled',
                    str(ctx.exception),
                )
            self.assertFalse(isfile(join(tmpdir.dirname, 'unit.tests.yaml')))

    def test_checksum_covers_zone_and_target(self):
        with TemporaryDirectory() as tmpdir:
            # two zones with identical content, each with two targets
            for zone_name in ('a.tests.', 'b.tests.'):
                with open(join(tmpdir.dirname, f'{zone_name}yaml'), 'w') as fh:
                    fh.write('www:\n  type: A\n  value: 1.2.3.4\n')
            config_filename = join(tmpdir.dirname, 'config.yaml')
            with open(config_filename, 'w') as fh:
                fh.write(f'''providers:
  in:
    class: octodns.provider.yaml.YamlProvider
    directory: {tmpdir.dirname}
  one:
    class: octodns.provider.yaml.YamlProvider
    directory: {tmpdir.dirname}/one
  two:
    class: octodns.provider.yaml.YamlProvider
    directory: {tmpdir.dirname}/two
zones:
  a.tests.:
    sources: [in]
    targets: [one, two]
  b.tests.:
    sources: [in]
    targets: [one, two]
''')
            manager = Manager(config_filename, enable_checksum=True)

            def computed(zone, target):
                with self.assertRaises(ManagerException) as ctx:
                    manager.sync(
                        eligible_zones=[zone],
                        eligible_targets=[target],
                        checksum='xyz',
                    )
                return str(ctx.exception).rsplit('=', 1)[1]

            a_one = computed('a.tests.', 'one')
            # same change, different zone
            self.assertNotEqual(a_one, computed('b.tests.', 'one'))
            # same change, different target
            self.assertNotEqual(a_one, computed('a.tests.', 'two'))
            # stable for the same zone & target
            self.assertEqual(a_one, computed('a.tests.', 'one'))

    def test_idna_eligible_zones(self):
        # loading w/simple, but we'll be blowing it away and doing some manual
        # stuff
        manager = Manager(get_config_filename('simple.yaml'))

        # these configs won't be valid, but that's fine we can test what we're
        # after based on exceptions raised
        manager.config['zones'] = manager._config_zones(
            {'déjà.vu.': {}, 'deja.vu.': {}, idna_encode('こんにちは.jp.'): {}}
        )

        # refer to them with utf-8
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(eligible_zones=('déjà.vu.',))
        self.assertEqual('Zone déjà.vu. is missing sources', str(ctx.exception))

        with self.assertRaises(ManagerException) as ctx:
            manager.sync(eligible_zones=('deja.vu.',))
        self.assertEqual('Zone deja.vu. is missing sources', str(ctx.exception))

        with self.assertRaises(ManagerException) as ctx:
            manager.sync(eligible_zones=('こんにちは.jp.',))
        self.assertEqual(
            'Zone こんにちは.jp. is missing sources', str(ctx.exception)
        )

        # refer to them with idna (exceptions are still utf-8
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(eligible_zones=(idna_encode('déjà.vu.'),))
        self.assertEqual('Zone déjà.vu. is missing sources', str(ctx.exception))

        with self.assertRaises(ManagerException) as ctx:
            manager.sync(eligible_zones=(idna_encode('deja.vu.'),))
        self.assertEqual('Zone deja.vu. is missing sources', str(ctx.exception))

        with self.assertRaises(ManagerException) as ctx:
            manager.sync(eligible_zones=(idna_encode('こんにちは.jp.'),))
        self.assertEqual(
            'Zone こんにちは.jp. is missing sources', str(ctx.exception)
        )

    def test_eligible_sources(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            # Only allow a target that doesn't exist
            tc = Manager(get_config_filename('simple.yaml')).sync(
                eligible_sources=['foo']
            )
            self.assertEqual(0, tc)

    def test_eligible_targets(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            # Only allow a target that doesn't exist
            tc = Manager(get_config_filename('simple.yaml')).sync(
                eligible_targets=['foo']
            )
            self.assertEqual(0, tc)

    def test_aliases(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            # Alias zones with a valid target.
            tc = Manager(get_config_filename('simple-alias-zone.yaml')).sync()
            self.assertEqual(0, tc)

            # Alias zone with an invalid target.
            with self.assertRaises(ManagerException) as ctx:
                tc = Manager(
                    get_config_filename('unknown-source-zone.yaml')
                ).sync()
            self.assertEqual(
                'Invalid alias zone alias.tests.: source zone '
                'does-not-exists.tests. does not exist',
                str(ctx.exception),
            )

            # Alias zone that points to another alias zone.
            with self.assertRaises(ManagerException) as ctx:
                tc = Manager(get_config_filename('alias-zone-loop.yaml')).sync()
            self.assertEqual(
                'Invalid alias zone alias-loop.tests.: source '
                'zone alias.tests. is an alias zone',
                str(ctx.exception),
            )

            # Sync an alias without the zone it refers to
            with self.assertRaises(ManagerException) as ctx:
                tc = Manager(
                    get_config_filename('simple-alias-zone.yaml')
                ).sync(eligible_zones=["alias.tests."])
            self.assertEqual(
                'Zone alias.tests. cannot be synced without zone '
                'unit.tests. sinced it is aliased',
                str(ctx.exception),
            )

    def _sync_and_load(self, config, zone_names, **kwargs):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            Manager(get_config_filename(config)).sync(
                dry_run=False, force=True, **kwargs
            )
            ret = {}
            for zone_name in zone_names:
                with open(join(tmpdir.dirname, f'{zone_name}yaml')) as fh:
                    ret[zone_name] = safe_load(fh, enforce_order=False)
            return ret

    def test_alias_ownership_processor(self):
        written = self._sync_and_load(
            'alias-ownership.yaml', ('alias.tests.', 'src.tests.')
        )

        owner = {
            'octodns': {'lenient': True},
            'ttl': 60,
            'type': 'TXT',
            'value': '*octodns*',
        }
        for data in written.values():
            self.assertEqual(
                {
                    '_acme-challenge',
                    '_owner.a.www',
                    '_owner.txt._acme-challenge',
                    'www',
                },
                set(data),
            )
            self.assertEqual(owner, data['_owner.a.www'])
            self.assertEqual(owner, data['_owner.txt._acme-challenge'])

    def test_alias_acme_managing_processor(self):
        written = self._sync_and_load(
            'alias-acme.yaml', ('alias.tests.', 'src.tests.')
        )

        for data in written.values():
            self.assertEqual(
                ['*octoDNS*', 'token'], data['_acme-challenge']['values']
            )

    def test_alias_auto_arpa(self):
        written = self._sync_and_load(
            'alias-arpa.yaml', ('0.0.10.in-addr.arpa.',)
        )

        self.assertEqual(
            ['www.alias.tests.', 'www.src.tests.'],
            written['0.0.10.in-addr.arpa.']['4']['values'],
        )

    def test_alias_snapshot_only_for_aliased_zones(self):
        populate_and_plan = Manager._populate_and_plan
        snapshots = {}

        def spy(manager, zone_name, *args, **kwargs):
            snapshots[zone_name] = kwargs.get('snapshot', False)
            return populate_and_plan(manager, zone_name, *args, **kwargs)

        zone_names = ('other.tests.', 'src.tests.')
        with patch.object(Manager, '_populate_and_plan', spy):
            aliased = self._sync_and_load('alias-ownership.yaml', zone_names)
            self.assertEqual(
                {
                    'alias.tests.': False,
                    'other.tests.': False,
                    'src.tests.': True,
                },
                snapshots,
            )

            # the alias isn't part of this run, nothing needs a snapshot
            snapshots.clear()
            alone = self._sync_and_load(
                'alias-ownership.yaml',
                zone_names,
                eligible_zones=list(zone_names),
            )
            self.assertEqual(
                {'other.tests.': False, 'src.tests.': False}, snapshots
            )

        # aliasing a zone doesn't change what's written for it
        self.assertEqual(alone, aliased)

    def test_aliases_eligible(self):
        with TemporaryDirectory() as tmpdir:
            dump = join(tmpdir.dirname, 'dump')
            dump2 = join(tmpdir.dirname, 'dump2')
            environ['YAML_TMP_DIR'] = dump
            environ['YAML_TMP_DIR2'] = dump2

            # alias zones are only planned against their source zone's
            # eligible targets
            tc = Manager(get_config_filename('alias-zone-eligible.yaml')).sync(
                dry_run=False, eligible_targets=['dump']
            )
            # unit.tests. and its alias, both to dump only
            self.assertEqual(2 * 22, tc)
            self.assertTrue(isfile(join(dump, 'unit.tests.yaml')))
            self.assertTrue(isfile(join(dump, 'alias.tests.yaml')))
            self.assertFalse(isfile(join(dump2, 'unit.tests.yaml')))
            self.assertFalse(isfile(join(dump2, 'alias.tests.yaml')))

            # when the source zone is skipped for having no eligible targets
            # its aliases are skipped as well
            tc = Manager(get_config_filename('alias-zone-eligible.yaml')).sync(
                eligible_targets=['nope']
            )
            self.assertEqual(0, tc)

            # same when it's skipped for having no eligible sources
            tc = Manager(get_config_filename('alias-zone-eligible.yaml')).sync(
                eligible_sources=['other']
            )
            self.assertEqual(0, tc)

    def test_aliases_processors_and_lenient(self):
        with TemporaryDirectory() as tmpdir:
            for zone_name in ('source.tests.', 'last.tests.'):
                with open(join(tmpdir.dirname, f'{zone_name}yaml'), 'w') as fh:
                    fh.write('''a:
  type: A
  value: 1.2.3.4
txt:
  type: TXT
  value: hello world
''')
            config_filename = join(tmpdir.dirname, 'config.yaml')
            dump = join(tmpdir.dirname, 'dump')
            with open(config_filename, 'w') as fh:
                fh.write(f'''providers:
  in:
    class: octodns.provider.yaml.YamlProvider
    directory: {tmpdir.dirname}
  dump:
    class: octodns.provider.yaml.YamlProvider
    directory: {dump}
processors:
  no-a:
    class: octodns.processor.filter.TypeRejectlistFilter
    rejectlist: [A]
  no-txt:
    class: octodns.processor.filter.TypeRejectlistFilter
    rejectlist: [TXT]
zones:
  alias.tests.:
    alias: source.tests.
  source.tests.:
    lenient: true
    processors: [no-txt]
    sources: [in]
    targets: [dump]
  last.tests.:
    processors: [no-a]
    sources: [in]
    targets: [dump]
''')
            manager = Manager(config_filename)
            with patch.object(
                manager, '_populate_and_plan', wraps=manager._populate_and_plan
            ) as mock:
                # one record in each of the three zones
                self.assertEqual(3, manager.sync(dry_run=False))

            # the alias is planned like its source zone, not like the last one
            with open(join(dump, 'alias.tests.yaml')) as fh:
                self.assertEqual(['a'], list(safe_load(fh)))
            alias_call = mock.call_args_list[-1]
            self.assertEqual('alias.tests.', alias_call.args[0])
            self.assertTrue(alias_call.kwargs['lenient'])

    def test_aliases_source_zone_spelling(self):
        for zone_key, alias_value in (
            ('src.tests.', 'src.tests.'),
            ('src.tests.', 'SRC.tests.'),
            ('zajęzyk.tests.', 'zajęzyk.tests.'),
            ('zajęzyk.tests.', 'xn--zajzyk-y4a.tests.'),
            ('xn--zajzyk-y4a.tests.', 'zajęzyk.tests.'),
        ):
            with self.subTest(zone_key=zone_key, alias_value=alias_value):
                with TemporaryDirectory() as tmpdir:
                    filename = join(tmpdir.dirname, f'{zone_key}yaml')
                    with open(filename, 'w') as fh:
                        fh.write('a:\n  type: A\n  value: 1.2.3.4\n')
                    config_filename = join(tmpdir.dirname, 'config.yaml')
                    dump = join(tmpdir.dirname, 'dump')
                    with open(config_filename, 'w', encoding='utf-8') as fh:
                        fh.write(f'''providers:
  in:
    class: octodns.provider.yaml.YamlProvider
    directory: {tmpdir.dirname}
  dump:
    class: octodns.provider.yaml.YamlProvider
    directory: {dump}
zones:
  alias.tests.:
    alias: {alias_value}
  {zone_key}:
    sources: [in]
    targets: [dump]
''')
                    manager = Manager(config_filename)
                    manager.validate_configs()
                    with patch.object(
                        manager,
                        '_populate_and_plan',
                        wraps=manager._populate_and_plan,
                    ) as mock:
                        self.assertEqual(2, manager.sync(dry_run=False))
                    self.assertTrue(isfile(join(dump, 'alias.tests.yaml')))
                    self.assertTrue(mock.call_args_list[0].kwargs['snapshot'])

                    self.assertEqual(
                        0, manager.sync(eligible_targets=['other'])
                    )

    def test_compare(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple.yaml'))

            # make sure this was pulled in from the config
            self.assertEqual(2, manager._executor._max_workers)

            changes = manager.compare(['in'], ['in'], 'unit.tests.')
            self.assertEqual([], changes)

            # Create an empty unit.test zone config
            with open(join(tmpdir.dirname, 'unit.tests.yaml'), 'w') as fh:
                fh.write('---\n{}')

            # compare doesn't use _process_desired_zone and thus doesn't filter
            # out root NS records, that seems fine/desirable
            changes = manager.compare(['in'], ['dump'], 'unit.tests.')
            self.assertEqual(23, len(changes))

            # Compound sources with varying support
            changes = manager.compare(
                ['in', 'nosshfp'], ['dump'], 'unit.tests.'
            )
            self.assertEqual(22, len(changes))

            with self.assertRaises(ManagerException) as ctx:
                manager.compare(['nope'], ['dump'], 'unit.tests.')
            self.assertEqual('Unknown source: nope', str(ctx.exception))

    def test_aggregate_target(self):
        simple = SimpleProvider()
        geo = GeoProvider()
        dynamic = DynamicProvider()
        nosshfp = NoSshFpProvider()

        targets = [simple, geo]
        at = _AggregateTarget(targets)
        # expected targets
        self.assertEqual(targets, at.targets)
        # union of their SUPPORTS
        self.assertEqual(set(('A')), at.SUPPORTS)

        # unknown property will go up into super and throw the normal
        # exception
        with self.assertRaises(AttributeError) as ctx:
            at.FOO
        self.assertEqual(
            '_AggregateTarget object has no attribute FOO', str(ctx.exception)
        )

        self.assertFalse(_AggregateTarget([simple, simple]).SUPPORTS_GEO)
        self.assertFalse(_AggregateTarget([simple, geo]).SUPPORTS_GEO)
        self.assertFalse(_AggregateTarget([geo, simple]).SUPPORTS_GEO)
        self.assertTrue(_AggregateTarget([geo, geo]).SUPPORTS_GEO)

        self.assertFalse(_AggregateTarget([simple, simple]).SUPPORTS_DYNAMIC)
        self.assertFalse(_AggregateTarget([simple, dynamic]).SUPPORTS_DYNAMIC)
        self.assertFalse(_AggregateTarget([dynamic, simple]).SUPPORTS_DYNAMIC)
        self.assertTrue(_AggregateTarget([dynamic, dynamic]).SUPPORTS_DYNAMIC)

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            'sshfp',
            {
                'ttl': 60,
                'type': 'SSHFP',
                'value': {
                    'algorithm': 1,
                    'fingerprint_type': 1,
                    'fingerprint': 'bf6b6825d2977c511a475bbefb88aad54a92ac73',
                },
            },
        )
        self.assertTrue(simple.supports(record))
        self.assertFalse(nosshfp.supports(record))
        self.assertTrue(_AggregateTarget([simple, simple]).supports(record))
        self.assertFalse(_AggregateTarget([simple, nosshfp]).supports(record))

    def test_dump(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple.yaml'))

            with self.assertRaises(ManagerException) as ctx:
                manager.dump(
                    zone='unit.tests.',
                    output_dir=tmpdir.dirname,
                    split=True,
                    sources=['nope'],
                )
            self.assertEqual('Unknown source: nope', str(ctx.exception))

            # specific zone
            manager.dump(
                zone='unit.tests.',
                output_dir=tmpdir.dirname,
                split=True,
                sources=['in'],
            )
            self.assertEqual(['unit.tests.'], listdir(tmpdir.dirname))

            # all configured zones
            manager.dump(
                zone='*', output_dir=tmpdir.dirname, split=True, sources=['in']
            )
            self.assertEqual(
                [
                    'empty.',
                    'sub.txt.unit.tests.',
                    'subzone.unit.tests.',
                    'unit.tests.',
                ],
                sorted(listdir(tmpdir.dirname)),
            )

            # make sure this fails with an ManagerException and not a KeyError
            # when trying to find sub zones
            with self.assertRaises(ManagerException):
                manager.dump(
                    zone='unknown.zone.',
                    output_dir=tmpdir.dirname,
                    split=True,
                    sources=['in'],
                )

    def test_dump_dnssec(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            manager = Manager(get_config_filename('zone-dnssec.yaml'))

            # dump is a record export, a zone with signing enabled must not
            # trip the (strict) default output provider's DNSSEC support check
            manager.dump(
                zone='unit.tests.', output_dir=tmpdir.dirname, sources=['in']
            )
            self.assertTrue(isfile(join(tmpdir.dirname, 'unit.tests.yaml')))

            # same for a configured output provider, without the clear this
            # would only warn since dump is configured with strict_supports
            # False, so check that DNSSEC never reaches the provider
            target = manager.providers['dump']
            with patch.object(target, 'plan', wraps=target.plan) as plan_mock:
                manager.dump(
                    zone='unit.tests.',
                    output_dir=tmpdir.dirname,
                    output_provider='dump',
                    sources=['in'],
                )
            self.assertEqual({}, plan_mock.call_args[0][0].dnssec)

    def test_dump_empty(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple.yaml'))

            manager.dump(
                zone='empty.', output_dir=tmpdir.dirname, sources=['in']
            )

            with open(join(tmpdir.dirname, 'empty.yaml')) as fh:
                data = safe_load(fh, False)
                self.assertFalse(data)

    def test_dump_output_provider(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            # this time we'll use seperate tmp dirs
            with TemporaryDirectory() as tmpdir2:
                environ['YAML_TMP_DIR2'] = tmpdir2.dirname
                manager = Manager(get_config_filename('simple.yaml'))

                # we're going to tell it to use dump2 to do the dumping, but a
                # copy should be made and directory set to tmpdir.dirname
                # rather than 2's tmpdir2.dirname
                manager.dump(
                    zone='unit.tests.',
                    output_dir=tmpdir.dirname,
                    output_provider='dump2',
                    sources=['in'],
                )

                self.assertTrue(isfile(join(tmpdir.dirname, 'unit.tests.yaml')))
                self.assertFalse(
                    isfile(join(tmpdir2.dirname, 'unit.tests.yaml'))
                )

                # let's run that again, this time telling it to use tmpdir2 and
                # dump2 which should allow it to skip the copying
                manager.dump(
                    zone='unit.tests.',
                    output_dir=tmpdir2.dirname,
                    output_provider='dump2',
                    sources=['in'],
                )
                self.assertTrue(
                    isfile(join(tmpdir2.dirname, 'unit.tests.yaml'))
                )

                # tell it to use an output_provider that doesn't exist
                with self.assertRaises(ManagerException) as ctx:
                    manager.dump(
                        zone='unit.tests.',
                        output_dir=tmpdir.dirname,
                        output_provider='nope',
                        sources=['in'],
                    )
                self.assertEqual(
                    'Unknown output_provider: nope', str(ctx.exception)
                )

                # tell it to use an output_provider that doesn't support
                # directory
                with self.assertRaises(ManagerException) as ctx:
                    manager.dump(
                        zone='unit.tests.',
                        output_dir=tmpdir.dirname,
                        output_provider='simple',
                        sources=['in'],
                    )
                self.assertEqual(
                    'output_provider=simple, does not support '
                    'directory property',
                    str(ctx.exception),
                )

                # hack a directory property onto the simple provider so that
                # it'll pass that check and fail the copy one instead
                manager.providers['simple'].directory = 42
                with self.assertRaises(ManagerException) as ctx:
                    manager.dump(
                        zone='unit.tests.',
                        output_dir=tmpdir.dirname,
                        output_provider='simple',
                        sources=['in'],
                    )
                self.assertEqual(
                    'output_provider=simple, does not support copy method',
                    str(ctx.exception),
                )

    def test_dump_split(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple-split.yaml'))

            with self.assertRaises(ManagerException) as ctx:
                manager.dump(
                    zone='unit.tests.',
                    output_dir=tmpdir.dirname,
                    split=True,
                    sources=['nope'],
                )
            self.assertEqual('Unknown source: nope', str(ctx.exception))

            manager.dump(
                zone='unit.tests.',
                output_dir=tmpdir.dirname,
                split=True,
                sources=['in'],
            )

            # make sure this fails with an ManagerException and not a KeyError
            # when trying to find sub zones
            with self.assertRaises(ManagerException):
                manager.dump(
                    zone='unknown.zone.',
                    output_dir=tmpdir.dirname,
                    split=True,
                    sources=['in'],
                )

    def test_dump_processors(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            manager = Manager(get_config_filename('dump-processors.yaml'))

            # Dump with processor that filters to only A records
            manager.dump(
                zone='unit.tests.',
                output_dir=tmpdir.dirname,
                sources=['config'],
            )

            # Read the dumped file and verify only A records are present
            dumped = YamlProvider('dumped', tmpdir.dirname)
            zone = Zone('unit.tests.', [])
            dumped.populate(zone)

            # Should only have A records, not AAAA, CNAME, etc.
            record_types = {r._type for r in zone.records}
            self.assertIn('A', record_types)
            self.assertNotIn('AAAA', record_types)
            self.assertNotIn('CNAME', record_types)

            # Test unknown processor error
            with self.assertRaises(ManagerException) as ctx:
                manager.dump(
                    zone='bad.unit.tests.',
                    output_dir=tmpdir.dirname,
                    sources=['config'],
                )
            self.assertIn('unknown processor', str(ctx.exception))

    def test_dump_processor_lenient_fallback(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            manager = Manager(get_config_filename('dump-processors.yaml'))

            class NoLenientProcessor(BaseProcessor):
                def process_source_zone(self, desired, sources):
                    return desired

            # Patch _get_processors to return a processor without lenient
            with patch.object(
                manager,
                '_get_processors',
                return_value=[NoLenientProcessor('test')],
            ):
                # Should fall back to calling without lenient
                manager.dump(
                    zone='unit.tests.',
                    output_dir=tmpdir.dirname,
                    sources=['config'],
                    lenient=True,
                )

            class OtherTypeProcessor(BaseProcessor):
                def process_source_zone(self, desired, sources, lenient=False):
                    raise TypeError('something else')

            # Non-lenient TypeErrors should propagate
            with patch.object(
                manager,
                '_get_processors',
                return_value=[OtherTypeProcessor('test')],
            ):
                with self.assertRaises(TypeError) as ctx:
                    manager.dump(
                        zone='unit.tests.',
                        output_dir=tmpdir.dirname,
                        sources=['config'],
                        lenient=True,
                    )
                self.assertEqual('something else', str(ctx.exception))

    def test_validate_configs(self):
        Manager(get_config_filename('simple-validate.yaml')).validate_configs()

        with self.assertRaises(ManagerException) as ctx:
            Manager(
                get_config_filename('missing-sources.yaml')
            ).validate_configs()
        self.assertIn('missing sources', str(ctx.exception))

        with self.assertRaises(ManagerException) as ctx:
            Manager(
                get_config_filename('unknown-provider.yaml')
            ).validate_configs()
        self.assertIn('unknown source', str(ctx.exception))

        # Alias zone using an invalid source zone.
        with self.assertRaises(ManagerException) as ctx:
            Manager(
                get_config_filename('unknown-source-zone.yaml')
            ).validate_configs()
        self.assertIn('does not exist', str(ctx.exception))

        # Alias zone that points to another alias zone.
        with self.assertRaises(ManagerException) as ctx:
            Manager(
                get_config_filename('alias-zone-loop.yaml')
            ).validate_configs()
        self.assertIn('is an alias zone', str(ctx.exception))

        # Valid config file using an alias zone.
        Manager(
            get_config_filename('simple-alias-zone.yaml')
        ).validate_configs()

        with self.assertRaises(ManagerException) as ctx:
            Manager(
                get_config_filename('unknown-processor.yaml')
            ).validate_configs()
        self.assertIn('unknown processor', str(ctx.exception))

    def test_get_zone(self):
        Manager(get_config_filename('simple.yaml')).get_zone('unit.tests.')

        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('simple.yaml')).get_zone('unit.tests')
        self.assertIn('missing ending dot', str(ctx.exception))

        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('simple.yaml')).get_zone(
                'unknown-zone.tests.'
            )
        self.assertIn('Unknown zone name', str(ctx.exception))

    def test_populate_lenient_fallback(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            # Only allow a target that doesn't exist
            manager = Manager(get_config_filename('simple.yaml'))

            class NoLenient(SimpleProvider):
                def populate(self, zone):
                    pass

            # This should be ok, we'll fall back to not passing it
            manager._populate_and_plan('unit.tests.', [], [NoLenient()], [])

            class OtherType(SimpleProvider):
                def populate(self, zone, lenient=False):
                    raise TypeError('something else')

            # This will blow up, we don't fallback for source
            with self.assertRaises(TypeError) as ctx:
                manager._populate_and_plan('unit.tests.', [], [OtherType()], [])
            self.assertEqual('something else', str(ctx.exception))

    def test_plan_processors_fallback(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            # Only allow a target that doesn't exist
            manager = Manager(get_config_filename('simple.yaml'))

            class NoProcessors(SimpleProvider):
                def plan(self, zone):
                    pass

            # This should be ok, we'll fall back to not passing it
            manager._populate_and_plan('unit.tests.', [], [], [NoProcessors()])

            class OtherType(SimpleProvider):
                def plan(self, zone, processors):
                    raise TypeError('something else')

            # This will blow up, we don't fallback for source
            with self.assertRaises(TypeError) as ctx:
                manager._populate_and_plan('unit.tests.', [], [], [OtherType()])
            self.assertEqual('something else', str(ctx.exception))

    def test_processor_lenient_fallback(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple.yaml'))

            class NoLenientProcessor(BaseProcessor):
                def process_source_zone(self, desired, sources):
                    return desired

            # This should be ok, we'll fall back to not passing lenient
            manager._populate_and_plan(
                'unit.tests.', [NoLenientProcessor('test')], [], []
            )

            class OtherTypeProcessor(BaseProcessor):
                def process_source_zone(self, desired, sources, lenient=False):
                    raise TypeError('something else')

            # This will blow up, we don't fallback for non-lenient TypeErrors
            with self.assertRaises(TypeError) as ctx:
                manager._populate_and_plan(
                    'unit.tests.', [OtherTypeProcessor('test')], [], []
                )
            self.assertEqual('something else', str(ctx.exception))

    def test_processor_plan_lenient_fallback(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple.yaml'))

            class NoLenientPlanProcessor(BaseProcessor):
                def process_plan(self, plan, sources, target):
                    return plan

            class NoLenientTarget(SimpleProvider):
                def plan(self, zone, processors=[], lenient=False):
                    return None

            # This should be ok, we'll fall back to not passing lenient
            manager._populate_and_plan(
                'unit.tests.',
                [NoLenientPlanProcessor('test')],
                [],
                [NoLenientTarget()],
            )

            class OtherTypePlanProcessor(BaseProcessor):
                def process_plan(self, plan, sources, target, lenient=False):
                    raise TypeError('something else')

            # This will blow up, we don't fallback for non-lenient TypeErrors
            with self.assertRaises(TypeError) as ctx:
                manager._populate_and_plan(
                    'unit.tests.',
                    [OtherTypePlanProcessor('test')],
                    [],
                    [NoLenientTarget()],
                )
            self.assertEqual('something else', str(ctx.exception))

    def test_plan_lenient_fallback(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple.yaml'))

            class NoLenientPlan(SimpleProvider):
                def plan(self, zone, processors=[]):
                    pass

            # This should be ok, we'll fall back to not passing lenient
            manager._populate_and_plan('unit.tests.', [], [], [NoLenientPlan()])

            class OtherTypePlan(SimpleProvider):
                def plan(self, zone, processors=[], lenient=False):
                    raise TypeError('something else')

            # This will blow up, we don't fallback for non-lenient TypeErrors
            with self.assertRaises(TypeError) as ctx:
                manager._populate_and_plan(
                    'unit.tests.', [], [], [OtherTypePlan()]
                )
            self.assertEqual('something else', str(ctx.exception))

    def test_plan_lenient_and_processors_fallback(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple.yaml'))

            # Provider that raises about lenient first, then processors.
            # This hits the nested fallback path where the plan method
            # doesn't support either param but the lenient TypeError
            # comes first.
            class NoLenientNoProcessors(SimpleProvider):
                def plan(self, zone, **kwargs):
                    if 'lenient' in kwargs:
                        raise TypeError(
                            "got an unexpected keyword argument 'lenient'"
                        )
                    if 'processors' in kwargs:
                        raise TypeError(
                            "got an unexpected keyword argument 'processors'"
                        )

            # This should be ok, we'll fall back through both
            manager._populate_and_plan(
                'unit.tests.', [], [], [NoLenientNoProcessors()]
            )

            # Provider that accepts neither lenient nor processors via
            # signature (Python raises about processors first since it's the
            # first kwarg in the call, hitting the elif branch)
            class NeitherViaSignature(SimpleProvider):
                def plan(self, zone):
                    pass

            manager._populate_and_plan(
                'unit.tests.', [], [], [NeitherViaSignature()]
            )

    @patch('octodns.manager.Manager._get_named_class')
    def test_sync_passes_file_handle(self, mock):
        plan_output_mock = MagicMock()
        plan_output_class_mock = MagicMock()
        plan_output_class_mock.return_value = plan_output_mock
        mock.return_value = (plan_output_class_mock, 'ignored', 'ignored')
        fh_mock = MagicMock()

        Manager(get_config_filename('plan-output-filehandle.yaml')).sync(
            plan_output_fh=fh_mock
        )

        # Since we only care about the fh kwarg, and different _PlanOutputs are
        # are free to require arbitrary kwargs anyway, we concern ourselves
        # with checking the value of fh only.
        plan_output_mock.run.assert_called()
        _, kwargs = plan_output_mock.run.call_args
        self.assertEqual(fh_mock, kwargs.get('fh'))

    def test_processor_config(self):
        # Smoke test loading a valid config
        manager = Manager(get_config_filename('processors.yaml'))
        self.assertEqual(
            ['noop', 'test', 'global-counter'], list(manager.processors.keys())
        )
        # make sure we got the global processor and that it's count is 0 now
        self.assertEqual(['global-counter'], manager.global_processors)
        self.assertEqual(0, manager.processors['global-counter'].count)
        # This zone specifies a valid processor
        manager.sync(['unit.tests.'])
        # make sure the global processor ran and counted some records
        self.assertTrue(manager.processors['global-counter'].count >= 25)

        with self.assertRaises(ManagerException) as ctx:
            # This zone specifies a non-existent processor
            manager.sync(['bad.unit.tests.'])
        self.assertTrue(
            'Zone bad.unit.tests., unknown processor: '
            'doesnt-exist' in str(ctx.exception)
        )

        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('processors-missing-class.yaml'))
        self.assertTrue(
            'Processor no-class is missing class' in str(ctx.exception)
        )

        with self.assertRaises(ManagerException) as ctx:
            Manager(get_config_filename('processors-wants-config.yaml'))
        self.assertTrue(
            'Incorrect processor config for wants-config' in str(ctx.exception)
        )

    def test_processors(self):
        manager = Manager(get_config_filename('simple.yaml'))

        targets = [PlannableProvider('prov')]

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )

        # muck with sources
        class MockProcessor(BaseProcessor):
            def process_source_zone(self, zone, sources):
                zone = zone.copy()
                zone.add_record(record)
                return zone

        mock = MockProcessor('mock')
        plans, zone = manager._populate_and_plan(
            'unit.tests.', [mock], [], targets
        )
        # Our mock was called and added the record
        self.assertEqual(record, list(zone.records)[0])
        # We got a create for the thing added to the expected state (source)
        self.assertIsInstance(plans[0][1].changes[0], Create)

        # muck with targets
        class MockProcessor(BaseProcessor):
            def process_target_zone(self, zone, target):
                zone = zone.copy()
                zone.add_record(record)
                return zone

        mock = MockProcessor('mock')
        plans, zone = manager._populate_and_plan(
            'unit.tests.', [mock], [], targets
        )
        # No record added since it's target this time
        self.assertFalse(zone.records)
        # We got a delete for the thing added to the existing state (target)
        self.assertIsInstance(plans[0][1].changes[0], Delete)

        # source & target
        record2 = Record.new(
            zone, 'a2', {'ttl': 31, 'type': 'A', 'value': '1.2.3.4'}
        )
        record3 = Record.new(
            zone, 'a3', {'ttl': 32, 'type': 'A', 'value': '1.2.3.4'}
        )

        class MockProcessor(BaseProcessor):
            def process_source_and_target_zones(
                self, desired, existing, target
            ):
                # add something to desired
                desired.add_record(record2)
                # add something to existing
                existing.add_record(record3)
                # add something to both, but with a modification
                desired.add_record(record)
                mod = record.copy()
                mod.ttl += 1
                existing.add_record(mod)
                return desired, existing

        mock = MockProcessor('mock')
        plans, zone = manager._populate_and_plan(
            'unit.tests.', [mock], [], targets
        )
        # we should see a plan
        self.assertTrue(plans)
        plan = plans[0][1]
        # it shoudl have a create, an update, and a delete
        self.assertEqual(
            'a',
            next(c.record.name for c in plan.changes if isinstance(c, Update)),
        )
        self.assertEqual(
            'a2',
            next(c.record.name for c in plan.changes if isinstance(c, Create)),
        )
        self.assertEqual(
            'a3',
            next(c.record.name for c in plan.changes if isinstance(c, Delete)),
        )

        # muck with plans
        class MockProcessor(BaseProcessor):
            def process_target_zone(self, zone, target):
                zone = zone.copy()
                zone.add_record(record)
                return zone

            def process_plan(self, plans, sources, target):
                # get rid of the change
                plans.changes.pop(0)

        mock = MockProcessor('mock')
        plans, zone = manager._populate_and_plan(
            'unit.tests.', [mock], [], targets
        )
        # We planned a delete again, but this time removed it from the plan, so
        # no plans
        self.assertFalse(plans)

    def test_config_mergers(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('simple.yaml'))

            # nothing configured -> empty
            self.assertEqual({}, manager._config_mergers({}))
            self.assertEqual({}, manager.mergers)

            # a configured merger instance is created from class + kwargs
            result = manager._config_mergers(
                {
                    'my-caa': ContextDict(
                        {'class': 'octodns.merge.CaaMerger'}, context='test'
                    )
                }
            )
            self.assertIn('my-caa', result)
            self.assertIsInstance(result['my-caa'], CaaMerger)

            # missing class -> ManagerException
            with self.assertRaises(ManagerException) as ctx:
                manager._config_mergers(
                    {'no-class': ContextDict({}, context='test')}
                )
            self.assertIn('missing class', str(ctx.exception))

            # class that fails to instantiate -> TypeError -> ManagerException
            with self.assertRaises(ManagerException) as ctx:
                manager._config_mergers(
                    {
                        'bad': ContextDict(
                            {'class': 'octodns.zone.Zone'}, context='test'
                        )
                    }
                )
            self.assertIn('Incorrect merger config', str(ctx.exception))

            # instantiable class that isn't a BaseMerger -> ManagerException
            with self.assertRaises(ManagerException) as ctx:
                manager._config_mergers(
                    {
                        'bad': ContextDict(
                            {'class': 'octodns.context.ContextDict'},
                            context='test',
                        )
                    }
                )
            self.assertIn('must subclass BaseMerger', str(ctx.exception))

    def test_mergers(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            manager = Manager(get_config_filename('mergers.yaml'))

            # global list holds the default merger ids (built-in caa)
            self.assertIn('caa', manager.global_mergers)
            self.assertNotIn('txt', manager.global_mergers)

            # zone-level list overrides the global list, built-in txt
            zone = manager.get_zone('unit.tests.')
            self.assertEqual([TxtMerger().id], [m.id for m in zone.mergers])

            # configured (non-built-in) merger resolves by name
            zone = manager.get_zone('configured.tests.')
            self.assertEqual([CaaMerger().id], [m.id for m in zone.mergers])
            self.assertIsInstance(zone.mergers[0], CaaMerger)

            # zone with no per-zone mergers -> falls back to global default
            zone = manager.get_zone('default.tests.')
            self.assertEqual(['caa'], [m.id for m in zone.mergers])

            # unknown merger id -> ManagerException
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('bad.tests.')
            self.assertIn('Unknown merger', str(ctx.exception))

    def test_mergers_missing_class(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            environ['YAML_TMP_DIR2'] = tmpdir.dirname
            with self.assertRaises(ManagerException) as ctx:
                Manager(get_config_filename('mergers-missing-class.yaml'))
            self.assertIn('missing class', str(ctx.exception))

    def test_try_version(self):
        manager = Manager(get_config_filename('simple.yaml'))

        class DummyModule(object):
            __version__ = '2.3.4'

        dummy_module = DummyModule()

        # use importlib.metadata.version
        self.assertTrue(
            __version__,
            manager._try_version(
                'octodns', module=dummy_module, version='1.2.3'
            ),
        )

        # use module
        self.assertTrue(
            manager._try_version('doesnt-exist', module=dummy_module)
        )

        # fall back to version, preferred over module
        self.assertEqual(
            '1.2.3',
            manager._try_version(
                'doesnt-exist', module=dummy_module, version='1.2.3'
            ),
        )

    def test_subzone_handling(self):
        manager = Manager(get_config_filename('simple.yaml'))

        # tree with multiple branches, one that skips
        manager.config['zones'] = {
            'unit.tests.': {},
            'sub.unit.tests.': {},
            'another.sub.unit.tests.': {},
            'skipped.alevel.unit.tests.': {},
        }

        self.assertEqual(
            {'another.sub', 'sub', 'skipped.alevel'},
            manager.configured_sub_zones('unit.tests.'),
        )
        self.assertEqual(
            {'another'}, manager.configured_sub_zones('sub.unit.tests.')
        )
        self.assertEqual(
            set(), manager.configured_sub_zones('another.sub.unit.tests.')
        )
        self.assertEqual(
            set(), manager.configured_sub_zones('skipped.alevel.unit.tests.')
        )

        # unknown zone names return empty set
        self.assertEqual(set(), manager.configured_sub_zones('unknown.tests.'))

        # two parallel trees, make sure they don't interfere
        manager.config['zones'] = {
            'unit.tests.': {},
            'unit2.tests.': {},
            'sub.unit.tests.': {},
            'sub.unit2.tests.': {},
            'another.sub.unit.tests.': {},
            'another.sub.unit2.tests.': {},
            'skipped.alevel.unit.tests.': {},
            'skipped.alevel.unit2.tests.': {},
        }
        manager._configured_sub_zones = None
        self.assertEqual(
            {'another.sub', 'sub', 'skipped.alevel'},
            manager.configured_sub_zones('unit.tests.'),
        )
        self.assertEqual(
            {'another'}, manager.configured_sub_zones('sub.unit.tests.')
        )
        self.assertEqual(
            set(), manager.configured_sub_zones('another.sub.unit.tests.')
        )
        self.assertEqual(
            set(), manager.configured_sub_zones('skipped.alevel.unit.tests.')
        )
        self.assertEqual(
            {'another.sub', 'sub', 'skipped.alevel'},
            manager.configured_sub_zones('unit2.tests.'),
        )
        self.assertEqual(
            {'another'}, manager.configured_sub_zones('sub.unit2.tests.')
        )
        self.assertEqual(
            set(), manager.configured_sub_zones('another.sub.unit2.tests.')
        )
        self.assertEqual(
            set(), manager.configured_sub_zones('skipped.alevel.unit2.tests.')
        )

        # zones that end with names of others
        manager.config['zones'] = {
            'unit.tests.': {},
            'uunit.tests.': {},
            'uuunit.tests.': {},
        }
        manager._configured_sub_zones = None
        self.assertEqual(set(), manager.configured_sub_zones('unit.tests.'))
        self.assertEqual(set(), manager.configured_sub_zones('uunit.tests.'))
        self.assertEqual(set(), manager.configured_sub_zones('uuunit.tests.'))

        # skipping multiple levels
        manager.config['zones'] = {
            'unit.tests.': {},
            'foo.bar.baz.unit.tests.': {},
        }
        manager._configured_sub_zones = None
        self.assertEqual(
            {'foo.bar.baz'}, manager.configured_sub_zones('unit.tests.')
        )
        self.assertEqual(
            set(), manager.configured_sub_zones('foo.bar.baz.unit.tests.')
        )

        # different TLDs
        manager.config['zones'] = {
            'unit.tests.': {},
            'foo.unit.tests.': {},
            'unit.org.': {},
            'bar.unit.org.': {},
        }
        manager._configured_sub_zones = None
        self.assertEqual({'foo'}, manager.configured_sub_zones('unit.tests.'))
        self.assertEqual(set(), manager.configured_sub_zones('foo.unit.tests.'))
        self.assertEqual({'bar'}, manager.configured_sub_zones('unit.org.'))
        self.assertEqual(set(), manager.configured_sub_zones('bar.unit.org.'))

        # starting a beyond 2 levels
        manager.config['zones'] = {
            'foo.unit.tests.': {},
            'bar.foo.unit.tests.': {},
            'bleep.bloop.foo.unit.tests.': {},
        }
        manager._configured_sub_zones = None
        self.assertEqual(
            {'bar', 'bleep.bloop'},
            manager.configured_sub_zones('foo.unit.tests.'),
        )
        self.assertEqual(
            set(), manager.configured_sub_zones('bar.foo.unit.tests.')
        )

    def test_config_zones(self):
        manager = Manager(get_config_filename('simple.yaml'))

        # empty == empty
        self.assertEqual({}, manager._config_zones({}))

        # single ascii comes back as-is, but in a IdnaDict
        zones = manager._config_zones({'unit.tests.': 42})
        self.assertEqual({'unit.tests.': 42}, zones)
        self.assertIsInstance(zones, IdnaDict)

        # single utf-8 comes back idna encoded
        self.assertEqual(
            {idna_encode('Déjà.vu.'): 42},
            dict(manager._config_zones({'Déjà.vu.': 42})),
        )

        # ascii and non-matching idna as ok
        self.assertEqual(
            {idna_encode('déjà.vu.'): 42, 'deja.vu.': 43},
            dict(
                manager._config_zones(
                    {idna_encode('déjà.vu.'): 42, 'deja.vu.': 43}
                )
            ),
        )

        with self.assertRaises(ManagerException) as ctx:
            # zone configured with both utf-8 and idna is an error
            manager._config_zones({'Déjà.vu.': 42, idna_encode('Déjà.vu.'): 43})
        self.assertEqual(
            '"déjà.vu." configured both in utf-8 and idna "xn--dj-kia8a.vu."',
            str(ctx.exception),
        )

        # same when each name is only partly idna
        with self.assertRaises(ManagerException) as ctx:
            manager._config_zones(
                {'déjà.xn--dj-kia8a.vu.': 42, 'xn--dj-kia8a.déjà.vu.': 43}
            )
        self.assertEqual(
            '"déjà.déjà.vu." configured both in utf-8 and idna "xn--dj-kia8a.xn--dj-kia8a.vu."',
            str(ctx.exception),
        )

        # names that only differ by case are an error
        with self.assertRaises(ManagerException) as ctx:
            manager._config_zones({'unit.tests.': 42, 'Unit.Tests.': 43})
        self.assertEqual(
            '"unit.tests." configured more than once, as "unit.tests." and "Unit.Tests."',
            str(ctx.exception),
        )
        with self.assertRaises(ManagerException) as ctx:
            manager._config_zones({'DÉJÀ.vu.': 42, 'déjà.vu.': 43})
        self.assertEqual(
            '"déjà.vu." configured more than once, as "DÉJÀ.vu." and "déjà.vu."',
            str(ctx.exception),
        )
        # Σ at the end of a label is an uppercase σ
        with self.assertRaises(ManagerException) as ctx:
            manager._config_zones({'ΑΣ.': 42, 'ασ.': 43})
        self.assertEqual(
            '"ασ." configured more than once, as "ΑΣ." and "ασ."',
            str(ctx.exception),
        )
        # ς is a different name
        self.assertEqual(
            {'xn--mxa0b.': 42, 'xn--mxa8a.': 43},
            dict(manager._config_zones({'ΑΣ.': 42, 'ας.': 43})),
        )

    def test_auto_arpa(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(get_config_filename('simple-arpa.yaml'))

            # provider config
            self.assertEqual(
                True, manager.providers.get("auto-arpa").populate_should_replace
            )
            self.assertEqual(1800, manager.providers.get("auto-arpa").ttl)

            # processor config
            self.assertEqual(
                True,
                manager.processors.get("auto-arpa").populate_should_replace,
            )
            self.assertEqual(1800, manager.processors.get("auto-arpa").ttl)

            # we can sync eligible_zones so long as they're not arpa
            tc = manager.sync(dry_run=False, eligible_zones=['unit.tests.'])
            self.assertEqual(22, tc)
            # can't do partial syncs that include arpa zones
            with self.assertRaises(ManagerException) as ctx:
                manager.sync(
                    dry_run=False,
                    eligible_zones=['unit.tests.', '3.2.2.in-addr.arpa.'],
                )
            self.assertEqual(
                'ARPA zones cannot be synced during partial runs when auto_arpa is enabled',
                str(ctx.exception),
            )

            # case doesn't matter
            with self.assertRaises(ManagerException) as ctx:
                manager.sync(
                    dry_run=False, eligible_zones=['3.2.2.in-addr.ARPA.']
                )
            self.assertEqual(
                'ARPA zones cannot be synced during partial runs when auto_arpa is enabled',
                str(ctx.exception),
            )

            # same for eligible_sources
            reset(tmpdir.dirname)
            tc = manager.sync(
                dry_run=False,
                eligible_zones=['unit.tests.'],
                eligible_sources=['in'],
            )
            self.assertEqual(22, tc)
            # can't do partial syncs that include arpa zones
            with self.assertRaises(ManagerException) as ctx:
                manager.sync(dry_run=False, eligible_sources=['in'])
            self.assertEqual(
                'eligible_sources is incompatible with auto_arpa',
                str(ctx.exception),
            )

            # same for eligible_targets
            reset(tmpdir.dirname)
            tc = manager.sync(
                dry_run=False,
                eligible_zones=['unit.tests.'],
                eligible_targets=['dump'],
            )
            self.assertEqual(22, tc)
            # can't do partial syncs that include arpa zones
            with self.assertRaises(ManagerException) as ctx:
                manager.sync(dry_run=False, eligible_targets=['dump'])
            self.assertEqual(
                'eligible_targets is incompatible with auto_arpa',
                str(ctx.exception),
            )

            # full sync with arpa is fine, 2 extra records from it
            reset(tmpdir.dirname)
            tc = manager.sync(dry_run=False)
            self.assertEqual(26, tc)

    def test_dynamic_config_targeted(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(get_config_filename('dynamic-config.yaml'))

            # two zones which should have been dynamically configured via
            # list_zones
            self.assertEqual(
                29,
                manager.sync(
                    eligible_zones=['unit.tests.', 'dynamic.tests.'],
                    dry_run=False,
                ),
            )

            # just subzone.unit.tests. which was explicitly configured
            self.assertEqual(
                3,
                manager.sync(
                    eligible_zones=['subzone.unit.tests.'], dry_run=False
                ),
            )

    def test_dynamic_config_all(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(get_config_filename('dynamic-config.yaml'))

            # should sync everything across all zones, total of 32 records
            self.assertEqual(32, manager.sync(dry_run=False))

    def test_dynamic_config_with_arpa(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            manager = Manager(get_config_filename('dynamic-arpa.yaml'))

            # should sync everything across all zones, total of 7 records
            # 4 normal records and 3 arpa records generated
            self.assertEqual(4 + 3, manager.sync(dry_run=False))

    def test_dynamic_config_with_arpa_no_normal_source(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname
            manager = Manager(
                get_config_filename('dynamic-arpa-no-normal-source.yaml')
            )

            # should sync everything across all zones, total of 4 records
            # 4 normal records and 0 arpa records generated since no zones to populate was found
            self.assertEqual(4, manager.sync(dry_run=False))

    def test_dynamic_config_unsupported_zone(self):
        manager = Manager(
            get_config_filename('dynamic-config-no-list-zones.yaml')
        )

        with self.assertRaises(ManagerException) as ctx:
            manager.sync()
        self.assertIn('does not support `list_zones`', str(ctx.exception))

    def test_build_kwargs(self):
        manager = Manager(get_config_filename('simple.yaml'))

        environ['OCTODNS_TEST_1'] = '42'
        environ['OCTODNS_TEST_2'] = 'string'
        environ['OCTODNS_TEST_3'] = '43.44'

        # empty
        self.assertEqual({}, manager._build_kwargs({}))

        # simple, no expansion
        self.assertEqual(
            {'key': 'val', 'a': 42, 'x': None},
            manager._build_kwargs({'key': 'val', 'a': 42, 'x': None}),
        )

        # top-level expansion
        self.assertEqual(
            {'secret': 42, 'another': 'string'},
            manager._build_kwargs(
                {
                    'secret': 'env/OCTODNS_TEST_1',
                    'another': 'env/OCTODNS_TEST_2',
                }
            ),
        )

        # 2nd-level expansion
        self.assertEqual(
            {
                'parent': {
                    'secret': 42,
                    'another': 'string',
                    'key': 'value',
                    'f': 43,
                }
            },
            manager._build_kwargs(
                {
                    'parent': {
                        'secret': 'env/OCTODNS_TEST_1',
                        'another': 'env/OCTODNS_TEST_2',
                        'key': 'value',
                        'f': 43,
                    }
                }
            ),
        )

        # 3rd-level expansion
        self.assertEqual(
            {
                'parent': {
                    'child': {
                        'secret': 42,
                        'another': 'string',
                        'key': 'value',
                        'f': 43,
                    }
                }
            },
            manager._build_kwargs(
                {
                    'parent': {
                        'child': {
                            'secret': 'env/OCTODNS_TEST_1',
                            'another': 'env/OCTODNS_TEST_2',
                            'key': 'value',
                            'f': 43,
                        }
                    }
                }
            ),
        )

        # types/conversion
        self.assertEqual(
            {'int': 42, 'string': 'string', 'float': 43.44},
            manager._build_kwargs(
                {
                    'int': 'env/OCTODNS_TEST_1',
                    'string': 'env/OCTODNS_TEST_2',
                    'float': 'env/OCTODNS_TEST_3',
                }
            ),
        )

        # default values when env var is missing
        self.assertEqual(
            {'secret': 'fallback', 'num': 99, 'flt': 1.5},
            manager._build_kwargs(
                {
                    'secret': 'env/OCTODNS_MISSING/fallback',
                    'num': 'env/OCTODNS_MISSING/99',
                    'flt': 'env/OCTODNS_MISSING/1.5',
                }
            ),
        )

        # default value ignored when env var exists
        self.assertEqual(
            {'secret': 42},
            manager._build_kwargs({'secret': 'env/OCTODNS_TEST_1/ignored'}),
        )

    def test_config_secret_handlers(self):
        # config doesn't matter here
        manager = Manager(get_config_filename('simple.yaml'))

        # no config
        self.assertEqual({}, manager._config_secret_handlers({}))

        # missing class
        with self.assertRaises(ManagerException) as ctx:
            cfg = {'secr3t': ContextDict({}, context='xyz')}
            manager._config_secret_handlers(cfg)
        self.assertEqual(
            'Secret Handler secr3t is missing class, xyz', str(ctx.exception)
        )

        # bad param
        with self.assertRaises(ManagerException) as ctx:
            cfg = {
                'secr3t': ContextDict(
                    {
                        'class': 'octodns.secret.environ.EnvironSecrets',
                        'bad': 'param',
                    },
                    context='xyz',
                )
            }
            manager._config_secret_handlers(cfg)
        self.assertEqual(
            'Incorrect secret handler config for secr3t, xyz',
            str(ctx.exception),
        )

        # valid with a param that gets used/tested
        cfg = {
            'secr3t': ContextDict(
                {'class': 'helpers.DummySecrets', 'prefix': 'pre-'},
                context='xyz',
            )
        }
        shs = manager._config_secret_handlers(cfg)
        sh = shs.get('secr3t')
        self.assertTrue(sh)
        self.assertEqual('pre-thing', sh.fetch('thing', None))

        # test configuring secret handlers
        environ['FROM_ENV_WILL_WORK'] = 'fetched_from_env/'
        manager = Manager(get_config_filename('secrets.yaml'))

        # dummy was configured
        self.assertIn('dummy', manager.secret_handlers)
        dummy = manager.secret_handlers['dummy']
        self.assertIsInstance(dummy, DummySecrets)
        # and has the prefix value explicitly stated in the yaml
        self.assertEqual('in_config/hello', dummy.fetch('hello', None))

        # requires-env was configured
        self.assertIn('requires-env', manager.secret_handlers)
        requires_env = manager.secret_handlers['requires-env']
        self.assertIsInstance(requires_env, DummySecrets)
        # and successfully pulled a value from env as its prefix
        self.assertEqual(
            'fetched_from_env/hello', requires_env.fetch('hello', None)
        )

        # requires-dummy was created
        self.assertIn('requires-dummy', manager.secret_handlers)
        requires_dummy = manager.secret_handlers['requires-dummy']
        self.assertIsInstance(requires_dummy, DummySecrets)
        # but failed to fetch a secret from dummy so we just get the configured
        # value as it was in the yaml for prefix
        self.assertEqual(
            'dummy/FROM_DUMMY_WONT_WORK:hello',
            requires_dummy.fetch(':hello', None),
        )

    def test_zone_threshold(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(get_config_filename('zone-threshold.yaml'))

            zone = manager.get_zone('unit.tests.')

            self.assertEqual(0.2, zone.update_pcent_threshold)
            self.assertEqual(0.1, zone.delete_pcent_threshold)

            # subzone has different threshold
            subzone = manager.get_zone('subzone.unit.tests.')

            self.assertEqual(0.02, subzone.update_pcent_threshold)
            self.assertEqual(0.01, subzone.delete_pcent_threshold)

            # test default of None to ensure Provider precedence
            zone_with_defaults = manager.get_zone('defaultthresholds.tests.')

            self.assertIsNone(zone_with_defaults.update_pcent_threshold)
            self.assertIsNone(zone_with_defaults.delete_pcent_threshold)

    def test_zone_threshold_sync(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(get_config_filename('zone-threshold.yaml'))
            zones = ['unit.tests.']
            manager.sync(dry_run=False, eligible_zones=zones)

            # add records to the target that the source doesn't have, more
            # than the zone's 10% and less than the provider's 30%
            filename = join(tmpdir.dirname, 'unit.tests.yaml')
            with open(filename, 'a') as fh:
                for i in range(4):
                    fh.write(f'zz{i}:\n  type: A\n  value: 1.2.3.4\n')

            with self.assertRaises(UnsafePlan) as ctx:
                manager.sync(dry_run=False, eligible_zones=zones)
            self.assertIn('[unit.tests.] Too many deletes', str(ctx.exception))
            self.assertIn('is over 10.00%', str(ctx.exception))

            # force still gets it done
            self.assertEqual(
                4, manager.sync(dry_run=False, eligible_zones=zones, force=True)
            )

    def test_zone_dnssec(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(get_config_filename('zone-dnssec.yaml'))

            self.assertEqual(
                {'enabled': True}, manager.get_zone('unit.tests.').dnssec
            )
            self.assertEqual(
                {'enabled': False},
                manager.get_zone('subzone.unit.tests.').dnssec,
            )
            # empty mapping and absent both mean "leave it alone"
            self.assertEqual({}, manager.get_zone('empty.tests.').dnssec)
            self.assertEqual({}, manager.get_zone('unset.tests.').dnssec)
            self.assertIsNone(
                manager.get_zone('unset.tests.').dnssec.get('enabled')
            )

            # alias zones follow their source zone's config
            self.assertEqual(
                {'enabled': True}, manager.get_zone('alias.tests.').dnssec
            )
            self.assertEqual({}, manager.get_zone('unset-alias.tests.').dnssec)

            # alias with a missing source doesn't blow up here, sync and
            # validate_configs report bad aliases
            manager.config['zones']['unset-alias.tests.'][
                'alias'
            ] = 'missing.tests.'
            self.assertEqual({}, manager.get_zone('unset-alias.tests.').dnssec)

    def _dnssec_targets_manager(self):
        # backup writes to a temporary directory
        tmpdir = TemporaryDirectory()
        tmpdir.__enter__()
        self.addCleanup(tmpdir.__exit__)
        environ['YAML_TMP_DIR'] = tmpdir.dirname
        return Manager(get_config_filename('dnssec-targets.yaml'))

    def _dnssec_warnings(self, output):
        # DnssecProvider doesn't report whether zones exist, drop the noise
        return [o for o in output if 'did not return exists' not in o]

    def test_zone_dnssec_targets(self):
        manager = self._dnssec_targets_manager()

        # the list is carried onto the zone
        self.assertEqual(
            {'enabled': True, 'targets': ['signer']},
            manager.get_zone('scoped.tests.').dnssec,
        )
        # alias zones follow their source zone's list
        self.assertEqual(
            {'enabled': True, 'targets': ['signer']},
            manager.get_zone('scoped-alias.tests.').dnssec,
        )
        self.assertEqual(
            {'enabled': False, 'targets': ['signer']},
            manager.get_zone('scoped-disable.tests.').dnssec,
        )

    def test_zone_dnssec_invalid(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(get_config_filename('zone-dnssec.yaml'))
            zone_config = manager.config['zones']['unset.tests.']

            # not a mapping
            zone_config['dnssec'] = True
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('unset.tests.')
            self.assertEqual(
                'Invalid dnssec config for zone unset.tests., must be a mapping',
                str(ctx.exception),
            )

            # unknown keys
            zone_config['dnssec'] = {'enabled': True, 'nope': 1, 'algo': 13}
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('unset.tests.')
            self.assertEqual(
                'Invalid dnssec config for zone unset.tests., unknown keys: algo, nope',
                str(ctx.exception),
            )

            # enabled not a bool
            zone_config['dnssec'] = {'enabled': 'yes'}
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('unset.tests.')
            self.assertEqual(
                'Invalid dnssec config for zone unset.tests., enabled must be a boolean',
                str(ctx.exception),
            )

            # alias zones get their source's validation, the error names the
            # source zone the config came from
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('unset-alias.tests.')
            self.assertEqual(
                'Invalid dnssec config for zone unset.tests., enabled must be a boolean',
                str(ctx.exception),
            )

            # targets not a non-empty list of strings
            for targets in (None, 'dump', [], ['dump', 42], {'dump': True}):
                zone_config['dnssec'] = {'enabled': True, 'targets': targets}
                with self.assertRaises(ManagerException) as ctx:
                    manager.get_zone('unset.tests.')
                self.assertEqual(
                    'Invalid dnssec config for zone unset.tests., targets must be a non-empty list of strings',
                    str(ctx.exception),
                )

            # duplicate targets
            zone_config['dnssec'] = {
                'enabled': True,
                'targets': ['dump', 'other', 'dump', 'other', 'in'],
            }
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('unset.tests.')
            self.assertEqual(
                'Invalid dnssec config for zone unset.tests., duplicate targets: dump, other',
                str(ctx.exception),
            )

            # targets without enabled
            zone_config['dnssec'] = {'targets': ['dump']}
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('unset.tests.')
            self.assertEqual(
                'Invalid dnssec config for zone unset.tests., targets requires enabled',
                str(ctx.exception),
            )

            # targets that aren't targets of the zone, even if they're known
            # providers
            zone_config['dnssec'] = {
                'enabled': True,
                'targets': ['in', 'dump', 'missing'],
            }
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('unset.tests.')
            self.assertEqual(
                'Invalid dnssec config for zone unset.tests., targets that aren\'t targets of the zone: in, missing',
                str(ctx.exception),
            )
            # alias zones are checked against their source zone's targets,
            # the error names the source zone the config came from
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('unset-alias.tests.')
            self.assertEqual(
                'Invalid dnssec config for zone unset.tests., targets that aren\'t targets of the zone: in, missing',
                str(ctx.exception),
            )
            # a zone without targets has none to list
            del zone_config['targets']
            zone_config['dnssec'] = {'enabled': True, 'targets': ['dump']}
            with self.assertRaises(ManagerException) as ctx:
                manager.get_zone('unset.tests.')
            self.assertIn(
                'targets that aren\'t targets of the zone: dump',
                str(ctx.exception),
            )

    def test_zone_dnssec_alias_set(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(get_config_filename('zone-dnssec.yaml'))
            # validate_configs populates every zone, keep the ones that have
            # zone files
            zones = manager.config['zones']
            for name in ('empty.tests.', 'unset.tests.', 'unset-alias.tests.'):
                del zones[name]
            alias_config = zones['alias.tests.']
            # dump can't sign unit.tests., only warn about it so that
            # validate_configs gets to the alias
            manager.dnssec_strict = False
            msg = 'Invalid dnssec config for zone alias.tests., alias zones follow their source zone and cannot set dnssec'

            # any value, valid or not, even one matching the source's
            for value in ({'enabled': True}, {}, None, 'nope'):
                alias_config['dnssec'] = value
                with self.assertRaises(ManagerException) as ctx:
                    manager.get_zone('alias.tests.')
                self.assertEqual(msg, str(ctx.exception))

                with self.assertRaises(ManagerException) as ctx:
                    manager.validate_configs()
                self.assertEqual(msg, str(ctx.exception))

    def test_sync_dnssec(self):
        manager = Manager(get_config_filename('zone-dnssec-sync.yaml'))
        signer = manager.providers['signer']
        self.assertEqual({}, signer.dnssec_state)

        # dry-run plans the signing change as meta, without record changes
        with self.assertLogs('Plan', level='INFO') as logs:
            self.assertEqual(0, manager.sync())
        self.assertEqual({}, signer.dnssec_state)
        output = '\n'.join(logs.output)
        self.assertIn('* dnssec.tests.', output)
        self.assertIn("'operations': ['enable']", output)
        self.assertIn(
            'Creates=0, Updates=0, Deletes=0, Existing=0, Meta=True', output
        )

        plans, _ = manager._populate_and_plan(
            'dnssec.tests.', [], [manager.providers['in']], [signer]
        )
        self.assertEqual(1, len(plans))
        self.assertEqual([], plans[0][1].changes)
        dnssec = plans[0][1].meta['dnssec']
        self.assertTrue(dnssec['enabled'])
        self.assertFalse(dnssec['state']['signing'])
        self.assertEqual(['enable'], dnssec['operations'])

        # applying signs the zone, no record changes to count
        self.assertEqual(0, manager.sync(dry_run=False))
        self.assertEqual(
            {'dnssec.tests.': {'signing': True}}, signer.dnssec_state
        )

        # and now there's nothing left to do
        with self.assertLogs('Plan', level='INFO') as logs:
            manager.sync()
        self.assertIn('No changes were planned', '\n'.join(logs.output))

    def _dnssec_disable_manager(self):
        manager = Manager(get_config_filename('dnssec-disable.yaml'))
        signer = manager.providers['signer']
        signer2 = manager.providers['signer2']
        # both targets currently sign disable.tests., which is configured
        # with enabled: false
        signer.dnssec_state['disable.tests.'] = {'signing': True}
        signer2.dnssec_state['disable.tests.'] = {'signing': True}
        return manager, signer, signer2

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_disable_ds_present(self, resolve_mock):
        ds = Rdata_from_text(
            'IN', 'DS', '12345 13 2 ' + 'ab' * 32
        )  # rdata, as dnspython's Answer yields
        resolve_mock.return_value = [ds]

        for dry_run in (True, False):
            manager, signer, signer2 = self._dnssec_disable_manager()
            resolve_mock.reset_mock()
            with self.assertRaises(DnssecDisableUnsafe) as ctx:
                manager.sync(['disable.tests.'], dry_run=dry_run)
            msg = str(ctx.exception)
            self.assertTrue(msg.startswith('[disable.tests.] '))
            self.assertIn(
                'a DS lookup still finds DS records for it at its parent: '
                f'12345 13 2 {"ab" * 32}',
                msg,
            )
            self.assertIn(
                'validating resolvers will treat the zone as bogus', msg
            )
            self.assertIn(
                "An empty DS lookup doesn't prove removal, resolvers may still "
                'have the records cached: remove the DS records at the '
                'registrar/parent, '
                'confirm they are gone there, and wait for their TTL to expire '
                'before signing stops',
                msg,
            )
            self.assertIn('--dnssec-force-disable', msg)
            self.assertIn('force_dnssec_disable=True', msg)
            # it's an UnsafePlan like the other safety checks
            self.assertIsInstance(ctx.exception, UnsafePlan)

            # one lookup, shared by the two disabling targets
            resolve_mock.assert_called_once_with('disable.tests.', 'DS')
            # nothing was applied
            self.assertEqual(
                {'disable.tests.': {'signing': True}}, signer.dnssec_state
            )
            self.assertEqual(
                {'disable.tests.': {'signing': True}}, signer2.dnssec_state
            )

        # force doesn't bypass the check
        manager, signer, _ = self._dnssec_disable_manager()
        resolve_mock.reset_mock()
        with self.assertRaises(DnssecDisableUnsafe):
            manager.sync(['disable.tests.'], dry_run=False, force=True)
        resolve_mock.assert_called_once_with('disable.tests.', 'DS')
        self.assertEqual(
            {'disable.tests.': {'signing': True}}, signer.dnssec_state
        )

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_disable_no_ds(self, resolve_mock):
        for exc in (
            ds_no_answer('disable.tests.'),
            ds_no_answer('disable.tests.', nxdomain=True),
        ):
            manager, signer, signer2 = self._dnssec_disable_manager()
            resolve_mock.reset_mock()
            resolve_mock.side_effect = exc

            # dry-run checks, but changes nothing
            self.assertEqual(0, manager.sync(['disable.tests.']))
            resolve_mock.assert_called_once_with('disable.tests.', 'DS')
            self.assertEqual(
                {'disable.tests.': {'signing': True}}, signer.dnssec_state
            )

            resolve_mock.reset_mock()
            manager.sync(['disable.tests.'], dry_run=False)
            # one lookup for both targets
            resolve_mock.assert_called_once_with('disable.tests.', 'DS')
            self.assertEqual(
                {'disable.tests.': {'signing': False}}, signer.dnssec_state
            )
            self.assertEqual(
                {'disable.tests.': {'signing': False}}, signer2.dnssec_state
            )

            # now unsigned, nothing to disable so no lookup
            resolve_mock.reset_mock()
            manager.sync(['disable.tests.'], dry_run=False)
            resolve_mock.assert_not_called()

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_disable_lookup_fails(self, resolve_mock):
        for exc, text in (
            (
                dns.resolver.NoNameservers(),
                'lookup failed: All nameservers failed to answer the query. '
                'Signing must stay',
            ),
            (dns.exception.Timeout(timeout=5.0), 'timed out after 5.0'),
        ):
            manager, signer, signer2 = self._dnssec_disable_manager()
            resolve_mock.reset_mock()
            resolve_mock.side_effect = exc
            with self.assertRaises(DnssecDisableUnsafe) as ctx:
                manager.sync(['disable.tests.'], dry_run=False)
            msg = str(ctx.exception)
            self.assertTrue(msg.startswith('[disable.tests.] '))
            self.assertIn(
                "the safety check couldn't look for DS records at its parent, "
                'the DS lookup failed: ',
                msg,
            )
            self.assertIn(text, msg)
            self.assertIn('--dnssec-force-disable', msg)
            resolve_mock.assert_called_once_with('disable.tests.', 'DS')
            self.assertEqual(
                {'disable.tests.': {'signing': True}}, signer.dnssec_state
            )
            self.assertEqual(
                {'disable.tests.': {'signing': True}}, signer2.dnssec_state
            )

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_disable_child_side_answer(self, resolve_mock):
        # split DNS, a server authoritative for the zone answers the DS query
        # from the child side, no DS and the zone's own SOA
        resolve_mock.side_effect = ds_no_answer(
            'disable.tests.', soa_owner='disable.tests.'
        )
        manager, signer, signer2 = self._dnssec_disable_manager()
        with self.assertRaises(DnssecDisableUnsafe) as ctx:
            manager.sync(['disable.tests.'], dry_run=False)
        msg = str(ctx.exception)
        self.assertTrue(msg.startswith('[disable.tests.] '))
        self.assertIn(
            "the safety check couldn't look for DS records at its parent, "
            'the DS lookup failed: the answer with no DS records came from '
            'the child side of the delegation',
            msg,
        )
        resolve_mock.assert_called_once_with('disable.tests.', 'DS')
        self.assertEqual(
            {'disable.tests.': {'signing': True}}, signer.dnssec_state
        )
        self.assertEqual(
            {'disable.tests.': {'signing': True}}, signer2.dnssec_state
        )

        # once the DS is confirmed gone, force_dnssec_disable stops signing
        manager, signer, signer2 = self._dnssec_disable_manager()
        resolve_mock.reset_mock()
        with self.assertLogs('Manager', level='WARNING'):
            manager.sync(
                ['disable.tests.'], dry_run=False, force_dnssec_disable=True
            )
        resolve_mock.assert_not_called()
        self.assertEqual(
            {'disable.tests.': {'signing': False}}, signer.dnssec_state
        )
        self.assertEqual(
            {'disable.tests.': {'signing': False}}, signer2.dnssec_state
        )

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_disable_forced(self, resolve_mock):
        manager, signer, signer2 = self._dnssec_disable_manager()
        with self.assertLogs('Manager', level='WARNING') as logs:
            manager.sync(
                ['disable.tests.'], dry_run=False, force_dnssec_disable=True
            )
        resolve_mock.assert_not_called()
        self.assertEqual(
            [
                f'WARNING:Manager:_dnssec_check_disables: zone=disable.tests., target={t}, stopping DNSSEC signing without the DS safety checks, force_dnssec_disable is set'
                for t in ('signer', 'signer2')
            ],
            logs.output,
        )
        self.assertEqual(
            {'disable.tests.': {'signing': False}}, signer.dnssec_state
        )
        self.assertEqual(
            {'disable.tests.': {'signing': False}}, signer2.dnssec_state
        )

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_disable_force_dnssec_disable_not_force(
        self, resolve_mock
    ):
        # force_dnssec_disable doesn't bypass the other safety checks
        manager, _, _ = self._dnssec_disable_manager()
        with patch.object(
            Plan, 'raise_if_unsafe', side_effect=RootNsChange
        ) as unsafe_mock:
            with self.assertRaises(RootNsChange):
                manager.sync(['disable.tests.'], force_dnssec_disable=True)
        unsafe_mock.assert_called()
        resolve_mock.assert_not_called()

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_no_disable_no_lookup(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-disable.yaml'))
        signer = manager.providers['signer']

        # enabled: false on an already unsigned zone, enabling a zone, and a
        # zone without dnssec config, none of them look up DS records
        self.assertEqual(
            0,
            manager.sync(
                ['disable.tests.', 'enable.tests.', 'unconfigured.tests.'],
                dry_run=False,
            ),
        )
        self.assertEqual(
            {'enable.tests.': {'signing': True}}, signer.dnssec_state
        )
        resolve_mock.assert_not_called()

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_withdraw_ds_no_lookup(self, resolve_mock):
        resolve_mock.side_effect = resolve_no_ds
        manager, signer, signer2 = self._dnssec_disable_manager()
        for target in (signer, signer2):
            target.SUPPORTS_DNSSEC_DS_WITHDRAWAL = True

        # asking the parent to withdraw the DS isn't gated, no lookup
        self.assertEqual(0, manager.sync(['disable.tests.'], dry_run=False))
        resolve_mock.assert_not_called()
        for target in (signer, signer2):
            self.assertEqual(
                [('disable.tests.', 'withdraw_ds')], target.dnssec_applied
            )

        # the next step stops signing, that's checked
        self.assertEqual(0, manager.sync(['disable.tests.'], dry_run=False))
        resolve_mock.assert_called_once_with('disable.tests.', 'DS')
        for target in (signer, signer2):
            self.assertEqual(
                [
                    ('disable.tests.', 'withdraw_ds'),
                    ('disable.tests.', 'stop_signing'),
                ],
                target.dnssec_applied,
            )

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_disable_same_sync_ds_create(self, resolve_mock):
        # the live lookup finds nothing, the DS is only being created now
        resolve_mock.side_effect = resolve_no_ds
        for dry_run in (True, False):
            manager, signer, signer2 = self._dnssec_disable_manager()
            plain = manager.providers['plain']
            with patch.object(plain, '_apply') as apply_mock:
                with self.assertRaises(DnssecDisableUnsafe) as ctx:
                    manager.sync(['disable.tests.', 'tests.'], dry_run=dry_run)
            msg = str(ctx.exception)
            self.assertTrue(
                msg.startswith(
                    '[disable.tests.] Stopping DNSSEC signing is unsafe, the '
                    'plan for tests. on target plain in this sync creates or '
                    'updates DS records for it. '
                ),
                msg,
            )
            self.assertIn('--dnssec-force-disable', msg)
            # refused before the lookup and before anything was applied
            resolve_mock.assert_not_called()
            apply_mock.assert_not_called()
            self.assertEqual([], signer.dnssec_applied)
            self.assertEqual([], signer2.dnssec_applied)

        # force_dnssec_disable skips this check along with the lookup
        manager, signer, signer2 = self._dnssec_disable_manager()
        plain = manager.providers['plain']
        with patch.object(plain, '_apply') as apply_mock:
            with self.assertLogs('Manager', level='WARNING'):
                manager.sync(
                    ['disable.tests.', 'tests.'],
                    dry_run=False,
                    force_dnssec_disable=True,
                )
        resolve_mock.assert_not_called()
        apply_mock.assert_called_once()
        self.assertEqual(
            [('disable.tests.', 'stop_signing')], signer.dnssec_applied
        )

    @patch('dns.resolver.resolve')
    def test_dnssec_check_disables_same_sync_ds(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-disable.yaml'))
        signer = manager.providers['signer']
        plain = manager.providers['plain']

        child = Zone('disable.tests.', [], dnssec={'enabled': False})
        stop = (
            signer,
            Plan(
                child,
                child,
                [],
                True,
                meta={
                    'dnssec': {'enabled': False, 'operations': ['stop_signing']}
                },
            ),
        )

        parent = Zone('tests.', [])

        def ds(name, key_tag):
            return Record.new(
                parent,
                name,
                {
                    'type': 'DS',
                    'ttl': 3600,
                    'value': {
                        'key_tag': key_tag,
                        'algorithm': 13,
                        'digest_type': 2,
                        'digest': 'ab' * 32,
                    },
                },
            )

        def parent_plan(*changes):
            return (plain, Plan(parent, parent, list(changes), True))

        # an update of the child's DS is refused
        with self.assertRaises(DnssecDisableUnsafe) as ctx:
            manager._dnssec_check_disables(
                [stop, parent_plan(Update(ds('disable', 1), ds('disable', 2)))]
            )
        self.assertIn(
            'the plan for tests. on target plain in this sync creates or '
            'updates DS records for it',
            str(ctx.exception),
        )
        # so is a create, whatever the plan order
        with self.assertRaises(DnssecDisableUnsafe):
            manager._dnssec_check_disables(
                [parent_plan(Create(ds('disable', 1))), stop]
            )
        resolve_mock.assert_not_called()

        # a delete of the child's DS is refused too, signing has to wait
        # until the DS is gone and its TTL has expired
        with self.assertRaises(DnssecDisableUnsafe) as ctx:
            manager._dnssec_check_disables(
                [stop, parent_plan(Delete(ds('disable', 1)))]
            )
        msg = str(ctx.exception)
        self.assertTrue(
            msg.startswith(
                '[disable.tests.] Stopping DNSSEC signing is unsafe, the plan '
                'for tests. on target plain in this sync removes its DS '
                'records, signing must wait until the DS is gone from the '
                'parent and its TTL has expired: sync the DS removal first, '
                'then disable signing in a later sync. '
            ),
            msg,
        )
        self.assertTrue(
            msg.endswith(
                'Pass --dnssec-force-disable (force_dnssec_disable=True) to '
                'skip these checks'
            ),
            msg,
        )
        # a publish elsewhere in the batch is reported over a delete
        with self.assertRaises(DnssecDisableUnsafe) as ctx:
            manager._dnssec_check_disables(
                [
                    parent_plan(Delete(ds('disable', 1))),
                    stop,
                    parent_plan(Create(ds('disable', 2))),
                ]
            )
        self.assertIn(
            'creates or updates DS records for it', str(ctx.exception)
        )
        # the first delete is the one reported
        with self.assertRaises(DnssecDisableUnsafe) as ctx:
            manager._dnssec_check_disables(
                [
                    stop,
                    (
                        signer,
                        Plan(parent, parent, [Delete(ds('disable', 1))], True),
                    ),
                    parent_plan(Delete(ds('disable', 1))),
                ]
            )
        self.assertIn('on target signer in this sync', str(ctx.exception))
        resolve_mock.assert_not_called()

        # other names' DS records, created, updated or deleted, and other
        # record types at the child's name don't change its DS, the lookup
        # decides
        resolve_mock.side_effect = resolve_no_ds
        ns = Record.new(
            parent,
            'disable',
            {'type': 'NS', 'ttl': 3600, 'value': 'ns1.unit.tests.'},
        )
        manager._dnssec_check_disables(
            [
                stop,
                parent_plan(
                    Delete(ds('other', 3)),
                    Create(ds('other', 1)),
                    Update(ds('other', 1), ds('other', 2)),
                    Create(ns),
                    Delete(ns),
                ),
            ]
        )
        resolve_mock.assert_called_once_with('disable.tests.', 'DS')

        # force skips all of the checks
        resolve_mock.reset_mock()
        for change in (Create(ds('disable', 1)), Delete(ds('disable', 1))):
            with self.assertLogs('Manager', level='WARNING'):
                manager._dnssec_check_disables(
                    [stop, parent_plan(change)], force_dnssec_disable=True
                )
        resolve_mock.assert_not_called()

    @patch('dns.resolver.resolve')
    def test_dnssec_check_disables_parent_ds_seen(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-disable.yaml'))
        signer = manager.providers['signer']
        signer2 = manager.providers['signer2']
        zone = Zone('disable.tests.', [], dnssec={'enabled': False})

        def plan(target, state):
            meta = {
                'dnssec': {
                    'enabled': False,
                    'state': state,
                    'operations': ['stop_signing'],
                }
            }
            return (target, Plan(zone, zone, [], True, meta=meta))

        # a provider that reports a DS at the parent is refused without a
        # DNS query, whichever of the zone's targets reports it
        for plans in (
            [plan(signer, {'signing': True, 'parent_ds_seen': True})],
            [
                plan(signer, {'signing': True, 'parent_ds_seen': False}),
                plan(signer2, {'signing': True, 'parent_ds_seen': True}),
            ],
        ):
            with self.assertRaises(DnssecDisableUnsafe) as ctx:
                manager._dnssec_check_disables(plans)
            msg = str(ctx.exception)
            self.assertTrue(
                msg.startswith(
                    '[disable.tests.] Stopping DNSSEC signing is unsafe, the '
                    f'provider for target {plans[-1][0].id} reports a DS '
                    'record for it at its parent. '
                ),
                msg,
            )
            self.assertTrue(
                msg.endswith(
                    'Pass --dnssec-force-disable (force_dnssec_disable=True) '
                    'to skip these checks'
                ),
                msg,
            )
        resolve_mock.assert_not_called()

        # unknown, False, missing, or a state that isn't a mapping leave it
        # to the lookup, as does another zone's report
        resolve_mock.side_effect = resolve_no_ds
        other = Zone('other.tests.', [], dnssec={'enabled': False})
        manager._dnssec_check_disables(
            [
                plan(signer, {'signing': True, 'parent_ds_seen': None}),
                plan(signer, {'signing': True, 'parent_ds_seen': False}),
                plan(signer, {'signing': True}),
                plan(signer, 'nope'),
                plan(signer, None),
            ]
        )
        resolve_mock.assert_called_once_with('disable.tests.', 'DS')

        # force skips it
        resolve_mock.reset_mock()
        with self.assertLogs('Manager', level='WARNING'):
            manager._dnssec_check_disables(
                [plan(signer, {'signing': True, 'parent_ds_seen': True})],
                force_dnssec_disable=True,
            )
        resolve_mock.assert_not_called()

        # a report for a different zone doesn't refuse this one
        resolve_mock.reset_mock()
        meta = {
            'dnssec': {
                'enabled': False,
                'state': {'signing': True, 'parent_ds_seen': True},
                'operations': ['stop_signing'],
            }
        }
        with self.assertRaises(DnssecDisableUnsafe) as ctx:
            manager._dnssec_check_disables(
                [
                    plan(signer, {'signing': True}),
                    (signer, Plan(other, other, [], True, meta=meta)),
                ]
            )
        self.assertTrue(str(ctx.exception).startswith('[other.tests.] '))
        resolve_mock.assert_called_once_with('disable.tests.', 'DS')

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_disable_parent_ds_seen(self, resolve_mock):
        manager, signer, _ = self._dnssec_disable_manager()
        # the default operations hold stop_signing while the parent has a
        # DS, a provider that plans its own disable is still refused
        signer2 = DnssecStopSigningProvider(
            'signer2',
            dnssec_state={
                'disable.tests.': {'signing': True, 'parent_ds_seen': True}
            },
        )
        manager.providers['signer2'] = signer2
        with self.assertRaises(DnssecDisableUnsafe) as ctx:
            manager.sync(['disable.tests.'], dry_run=False)
        self.assertIn(
            'the provider for target signer2 reports a DS record for it at '
            'its parent',
            str(ctx.exception),
        )
        resolve_mock.assert_not_called()
        self.assertEqual([], signer.dnssec_applied)
        self.assertEqual([], signer2.dnssec_applied)

        # force_dnssec_disable skips it
        with self.assertLogs('Manager', level='WARNING'):
            manager.sync(
                ['disable.tests.'], dry_run=False, force_dnssec_disable=True
            )
        resolve_mock.assert_not_called()
        self.assertEqual(
            [('disable.tests.', 'stop_signing')], signer2.dnssec_applied
        )

    @patch('dns.resolver.resolve')
    def test_sync_dnssec_disable_held_parent_ds_seen(self, resolve_mock):
        manager, signer, signer2 = self._dnssec_disable_manager()
        # the DS withdrawal has been requested and the providers still see
        # the DS at the parent, the normal phase after a withdrawal
        for target in (signer, signer2):
            target.SUPPORTS_DNSSEC_DS_WITHDRAWAL = True
            target.dnssec_state['disable.tests.'].update(
                {'ds_withdrawal_requested': True, 'parent_ds_seen': True}
            )

        # the disable is held, with a warning, and doesn't stop the sync
        # applying the other zone's record changes, force doesn't change that
        for force_dnssec_disable in (False, True):
            with self.assertLogs('DnssecProvider', level='INFO') as logs:
                self.assertEqual(
                    1,
                    manager.sync(
                        ['disable.tests.', 'records.tests.'],
                        dry_run=False,
                        force_dnssec_disable=force_dnssec_disable,
                    ),
                )
            self.assertEqual(
                [
                    'WARNING:DnssecProvider:Not stopping DNSSEC signing for '
                    'disable.tests., the provider still sees a DS for the '
                    'zone at its parent; signing will stop in a later sync '
                    'once the DS is removed there and the provider no longer sees it, nothing in octoDNS overrides this'
                ]
                * 2,
                [o for o in logs.output if 'DNSSEC' in o],
            )
            self.assertEqual(
                [
                    'INFO:DnssecProvider:apply: making 1 changes to records.tests.'
                ],
                [o for o in logs.output if ':apply:' in o],
            )
            resolve_mock.assert_not_called()
            self.assertEqual([], signer.dnssec_applied)
            self.assertEqual([], signer2.dnssec_applied)

        # once the providers no longer see the DS signing stops
        resolve_mock.side_effect = resolve_no_ds
        for target in (signer, signer2):
            target.dnssec_state['disable.tests.']['parent_ds_seen'] = False
        manager.sync(['disable.tests.'], dry_run=False)
        resolve_mock.assert_called_once_with('disable.tests.', 'DS')
        for target in (signer, signer2):
            self.assertEqual(
                [('disable.tests.', 'stop_signing')], target.dnssec_applied
            )

    @patch('dns.resolver.resolve')
    def test_dnssec_check_disables_meta_shapes(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-disable.yaml'))
        target = manager.providers['signer']
        zone = Zone('disable.tests.', [], dnssec={'enabled': False})

        def plan(meta):
            return (target, Plan(zone, zone, [], True, meta=meta))

        # meta that isn't a dnssec disable is ignored
        manager._dnssec_check_disables(
            [
                plan(None),
                plan(42),
                plan({'other': True}),
                plan({'dnssec': 'nope'}),
                plan({'dnssec': {}}),
                plan({'dnssec': {'enabled': False}}),
                plan({'dnssec': {'operations': 'stop_signing'}}),
                plan({'dnssec': {'operations': []}}),
                plan({'dnssec': {'operations': ['enable']}}),
                plan({'dnssec': {'operations': ['withdraw_ds']}}),
            ]
        )
        # nor is a provider's own dnssec meta on a zone that doesn't
        # configure dnssec
        unconfigured = Zone('disable.tests.', [])
        manager._dnssec_check_disables(
            [
                (
                    target,
                    Plan(
                        unconfigured,
                        unconfigured,
                        [],
                        True,
                        meta={'dnssec': {'operations': ['stop_signing']}},
                    ),
                )
            ]
        )
        resolve_mock.assert_not_called()

        # one lookup per zone across plans, each zone looked up
        resolve_mock.side_effect = resolve_no_ds
        disable = {'dnssec': {'enabled': False, 'operations': ['stop_signing']}}
        other = Zone('other.tests.', [], dnssec={'enabled': False})
        manager._dnssec_check_disables(
            [
                plan(disable),
                plan(disable),
                (target, Plan(other, other, [], True, meta=disable)),
            ]
        )
        self.assertEqual(
            [call('disable.tests.', 'DS'), call('other.tests.', 'DS')],
            resolve_mock.call_args_list,
        )

    def test_dnssec_strict_config(self):
        # strict by default
        manager = Manager(get_config_filename('dnssec-guardrails.yaml'))
        self.assertTrue(manager.dnssec_strict)
        self.assertEqual('resolver', manager.dnssec_ds_lookup)

        manager = Manager(
            get_config_filename('dnssec-guardrails-not-strict.yaml')
        )
        self.assertFalse(manager.dnssec_strict)
        self.assertEqual('authoritative', manager.dnssec_ds_lookup)

        self.assertEqual((True, 'resolver'), manager._config_dnssec({}))
        self.assertEqual(
            (True, 'resolver'), manager._config_dnssec({'dnssec': None})
        )
        self.assertEqual(
            (True, 'resolver'), manager._config_dnssec({'dnssec': {}})
        )
        self.assertEqual(
            (True, 'resolver'),
            manager._config_dnssec({'dnssec': {'strict': True}}),
        )
        self.assertEqual(
            (False, 'resolver'),
            manager._config_dnssec({'dnssec': {'strict': False}}),
        )

        with self.assertRaises(ManagerException) as ctx:
            manager._config_dnssec({'dnssec': True})
        self.assertEqual(
            'Invalid manager dnssec config, must be a mapping',
            str(ctx.exception),
        )

        with self.assertRaises(ManagerException) as ctx:
            manager._config_dnssec(
                {'dnssec': {'strict': True, 'off': True, 'force': 1}}
            )
        self.assertEqual(
            'Invalid manager dnssec config, unknown keys: force, off',
            str(ctx.exception),
        )

        with self.assertRaises(ManagerException) as ctx:
            manager._config_dnssec({'dnssec': {'strict': 'no'}})
        self.assertEqual(
            'Invalid manager dnssec config, strict must be a boolean',
            str(ctx.exception),
        )

    def test_dnssec_ds_lookup_config(self):
        manager = Manager(get_config_filename('dnssec-guardrails.yaml'))
        for ds_lookup in ('resolver', 'authoritative'):
            self.assertEqual(
                (True, ds_lookup),
                manager._config_dnssec({'dnssec': {'ds_lookup': ds_lookup}}),
            )
        self.assertEqual(
            (False, 'authoritative'),
            manager._config_dnssec(
                {'dnssec': {'strict': False, 'ds_lookup': 'authoritative'}}
            ),
        )

        for invalid in ('Resolver', 'auth', '', None, True, ['resolver']):
            with self.assertRaises(ManagerException) as ctx:
                manager._config_dnssec({'dnssec': {'ds_lookup': invalid}})
            self.assertEqual(
                'Invalid manager dnssec config, ds_lookup must be one of: '
                'authoritative, resolver',
                str(ctx.exception),
            )

    @patch('octodns.manager.lookup_parent_ds')
    def test_dnssec_ds_lookup_call_sites(self, lookup_mock):
        lookup_mock.return_value = []
        for ds_lookup in ('resolver', 'authoritative'):
            lookup_mock.reset_mock()
            manager = Manager(get_config_filename('dnssec-disable.yaml'))
            manager.dnssec_ds_lookup = ds_lookup
            signer = manager.providers['signer']
            child = Zone('disable.tests.', [], dnssec={'enabled': False})
            stop = Plan(
                child,
                child,
                [],
                True,
                meta={
                    'dnssec': {'enabled': False, 'operations': ['stop_signing']}
                },
            )
            # the check before signing stops
            manager._dnssec_check_disables([(signer, stop)])
            lookup_mock.assert_called_once_with('disable.tests.', ds_lookup)

            # and octodns-dnssec --check-parent
            lookup_mock.reset_mock()
            manager = Manager(get_config_filename('dnssec-details.yaml'))
            manager.dnssec_ds_lookup = ds_lookup
            details = manager.dnssec_details(
                ['signed.tests.'], check_parent=True
            )
            lookup_mock.assert_called_once_with('signed.tests.', ds_lookup)
            self.assertEqual(
                ds_lookup, details['signed.tests.']['parent_ds_method']
            )

        # not looked up, no method
        lookup_mock.reset_mock()
        details = manager.dnssec_details(['signed.tests.'])
        lookup_mock.assert_not_called()
        self.assertIsNone(details['signed.tests.']['parent_ds_method'])

    def test_dnssec_guardrails(self):
        manager = Manager(get_config_filename('dnssec-guardrails.yaml'))
        signer = manager.providers['signer']

        # a single signing target is fine and sync proceeds to plan it
        with self.assertLogs('Plan', level='INFO') as logs:
            self.assertEqual(0, manager.sync(['good.tests.']))
        self.assertIn('* good.tests.', '\n'.join(logs.output))
        self.assertEqual(['good.tests.'], signer.dnssec_state_calls)

        # a target that can't sign
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['mixed.tests.'])
        self.assertEqual(
            'Zone mixed.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone',
            str(ctx.exception),
        )

        # more than one signing target
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['multi.tests.'])
        self.assertEqual(
            'Zone multi.tests. has dnssec enabled with multiple signing targets: signer, signer2; multi-signer DNSSEC is not yet supported',
            str(ctx.exception),
        )

        # both problems are reported together
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['both.tests.'])
        self.assertEqual(
            'Zone both.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone; '
            'Zone both.tests. has dnssec enabled with multiple signing targets: signer, signer2; multi-signer DNSSEC is not yet supported',
            str(ctx.exception),
        )

        # it also runs when not a dry-run, before anything is planned
        signer.dnssec_state_calls.clear()
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['mixed.tests.'], dry_run=False)
        self.assertIn('targets cannot sign it: plain', str(ctx.exception))
        self.assertEqual([], signer.dnssec_state_calls)

        # narrowing the run to the signing target still sees all of the zone's
        # configured targets
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['mixed.tests.'], eligible_targets=['signer'])
        self.assertIn('targets cannot sign it: plain', str(ctx.exception))
        self.assertEqual([], signer.dnssec_state_calls)

    def test_dnssec_guardrails_not_enabled(self):
        manager = Manager(get_config_filename('dnssec-guardrails.yaml'))
        signer = manager.providers['signer']
        zones = manager.config['zones']

        # enabled: false and unset with mixed targets aren't checked, and the
        # guardrail doesn't look up the current signing state
        for zone_name in ('disabled.tests.', 'unset.tests.'):
            with self.assertNoLogs('Manager', level='WARNING'):
                manager._dnssec_guardrails(zone_name, zones[zone_name])
        self.assertEqual([], signer.dnssec_state_calls)

        # it's the same with the non-strict config
        manager.dnssec_strict = False
        for zone_name in ('disabled.tests.', 'unset.tests.'):
            with self.assertNoLogs('Manager', level='WARNING'):
                manager._dnssec_guardrails(zone_name, zones[zone_name])
        self.assertEqual([], signer.dnssec_state_calls)

    def test_dnssec_guardrails_unknown_target(self):
        manager = Manager(get_config_filename('dnssec-guardrails.yaml'))
        signer = manager.providers['signer']
        zones = manager.config['zones']

        # a run narrowed to the signing target must not sign while another
        # configured target is unknown
        zones['good.tests.']['targets'].append('missing')
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['good.tests.'], eligible_targets=['signer'])
        self.assertEqual(
            'Zone good.tests., unknown target: missing', str(ctx.exception)
        )
        self.assertEqual([], signer.dnssec_state_calls)

        # the same message as sync's own unknown target check
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['good.tests.'])
        self.assertEqual(
            'Zone good.tests., unknown target: missing', str(ctx.exception)
        )

        # and validate_configs reports it as well
        with self.assertRaises(ManagerException) as ctx:
            manager.validate_configs()
        self.assertEqual(
            'Zone good.tests., unknown target: missing', str(ctx.exception)
        )

        # strict doesn't matter, it's a config error
        manager.dnssec_strict = False
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['good.tests.'], eligible_targets=['signer'])
        self.assertEqual(
            'Zone good.tests., unknown target: missing', str(ctx.exception)
        )
        manager.dnssec_strict = True

        # disabling is covered too
        zones['disabled.tests.']['targets'].append('missing')
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['disabled.tests.'], eligible_targets=['signer'])
        self.assertEqual(
            'Zone disabled.tests., unknown target: missing', str(ctx.exception)
        )

        # without dnssec config a narrowed run is unchanged
        zones['unset.tests.']['targets'].append('missing')
        self.assertEqual(
            0, manager.sync(['unset.tests.'], eligible_targets=['signer'])
        )
        # as is an empty dnssec config
        zones['unset.tests.']['dnssec'] = {}
        self.assertEqual(
            0, manager.sync(['unset.tests.'], eligible_targets=['signer'])
        )

    def test_dnssec_guardrails_participating_zones(self):
        manager = Manager(get_config_filename('dnssec-guardrails.yaml'))
        signer = manager.providers['signer']
        zones = manager.config['zones']

        # mixed.tests. now violates the guardrail without involving signer
        zones['mixed.tests.']['targets'] = ['plain']

        # a run narrowed to signer doesn't include mixed.tests., so it isn't
        # checked and doesn't block good.tests.
        self.assertEqual(
            0,
            manager.sync(
                ['good.tests.', 'mixed.tests.'], eligible_targets=['signer']
            ),
        )
        self.assertEqual(['good.tests.'], signer.dnssec_state_calls)

        # same for a zone without eligible sources
        zones['mixed.tests.']['sources'] = ['signer2']
        zones['mixed.tests.']['targets'] = ['signer', 'plain']
        self.assertEqual(
            0,
            manager.sync(
                ['good.tests.', 'mixed.tests.'], eligible_sources=['in']
            ),
        )

        # once it takes part it's checked
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['good.tests.', 'mixed.tests.'])
        self.assertIn('targets cannot sign it: plain', str(ctx.exception))

    def test_dnssec_guardrails_not_strict(self):
        manager = Manager(
            get_config_filename('dnssec-guardrails-not-strict.yaml')
        )
        signer = manager.providers['signer']

        # violations are logged as warnings and sync proceeds
        with self.assertLogs('Manager', level='WARNING') as logs:
            with self.assertLogs('Plan', level='INFO') as plan_logs:
                self.assertEqual(0, manager.sync(['mixed.tests.']))
        self.assertEqual(
            [
                'WARNING:Manager:Zone mixed.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone'
            ],
            logs.output,
        )
        self.assertIn('* mixed.tests.', '\n'.join(plan_logs.output))
        self.assertEqual(['mixed.tests.'], signer.dnssec_state_calls)

    def test_dnssec_guardrails_alias(self):
        manager = Manager(get_config_filename('dnssec-guardrails.yaml'))
        zones = manager.config['zones']

        # an alias of a good zone syncs
        self.assertEqual(0, manager.sync(['good.tests.', 'good-alias.tests.']))

        # an alias is covered by its source zone's check, the alias can't be
        # synced without its source
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['mixed.tests.', 'mixed-alias.tests.'])
        self.assertEqual(
            'Zone mixed.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone',
            str(ctx.exception),
        )
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['mixed-alias.tests.'])
        self.assertIn('cannot be synced without zone', str(ctx.exception))

        # called directly an alias is checked with its source's dnssec config
        # and targets
        manager._dnssec_guardrails(
            'good-alias.tests.', zones['good-alias.tests.']
        )
        with self.assertRaises(ManagerException) as ctx:
            manager._dnssec_guardrails(
                'mixed-alias.tests.', zones['mixed-alias.tests.']
            )
        self.assertEqual(
            'Zone mixed-alias.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone',
            str(ctx.exception),
        )

        # an alias's violation is only reported once, by its source zone
        manager = Manager(
            get_config_filename('dnssec-guardrails-not-strict.yaml')
        )
        with self.assertLogs('Manager', level='WARNING') as logs:
            manager.sync(['mixed.tests.', 'mixed-alias.tests.'])
        self.assertEqual(
            [
                'WARNING:Manager:Zone mixed.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone'
            ],
            logs.output,
        )

    def test_dnssec_guardrails_validate_configs(self):
        manager = Manager(get_config_filename('dnssec-guardrails.yaml'))
        with self.assertRaises(ManagerException) as ctx:
            manager.validate_configs()
        self.assertEqual(
            'Zone mixed.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone',
            str(ctx.exception),
        )

        # with the violating zones, and the alias pointing at one, removed
        # it's good
        zones = manager.config['zones']
        for zone_name in (
            'mixed.tests.',
            'mixed-alias.tests.',
            'multi.tests.',
            'both.tests.',
        ):
            del zones[zone_name]
        manager.validate_configs()

        # not strict validate_configs warns, once per violating zone
        manager = Manager(
            get_config_filename('dnssec-guardrails-not-strict.yaml')
        )
        with self.assertLogs('Manager', level='WARNING') as logs:
            manager.validate_configs()
        self.assertEqual(
            [
                'WARNING:Manager:Zone mixed.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone',
                'WARNING:Manager:Zone dynamic.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone',
            ],
            logs.output,
        )

    def test_dnssec_guardrails_dynamic_zone(self):
        manager = Manager(
            get_config_filename('dnssec-guardrails-not-strict.yaml')
        )
        manager.dnssec_strict = True
        # zones expanded from a dynamic config are checked
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['dynamic.tests.'])
        self.assertEqual(
            'Zone dynamic.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone',
            str(ctx.exception),
        )

        manager = Manager(
            get_config_filename('dnssec-guardrails-not-strict.yaml')
        )
        manager.dnssec_strict = True
        del manager.config['zones']['mixed.tests.']
        del manager.config['zones']['mixed-alias.tests.']
        with self.assertRaises(ManagerException) as ctx:
            manager.validate_configs()
        self.assertEqual(
            'Zone dynamic.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone',
            str(ctx.exception),
        )

    def test_dnssec_active_targets(self):
        manager = Manager(get_config_filename('dnssec-guardrails.yaml'))
        targets = [manager.providers['signer'], manager.providers['plain']]
        # without a targets list every configured target is active
        self.assertEqual(
            targets,
            manager._dnssec_active_targets(
                'mixed.tests.', targets, {'enabled': True}
            ),
        )
        # with one only the listed targets are
        self.assertEqual(
            [manager.providers['signer']],
            manager._dnssec_active_targets(
                'mixed.tests.',
                targets,
                {'enabled': True, 'targets': ['signer']},
            ),
        )

        # and the guardrail only considers the active targets
        with patch.object(
            manager,
            '_dnssec_active_targets',
            side_effect=lambda zone_name, targets, dnssec: [
                t for t in targets if t.id != 'plain'
            ],
        ) as mock:
            manager._dnssec_guardrails(
                'mixed.tests.', manager.config['zones']['mixed.tests.']
            )
        mock.assert_called_once_with('mixed.tests.', targets, {'enabled': True})

    def test_dnssec_targets_not_shared(self):
        manager = Manager(get_config_filename('dnssec-targets.yaml'))
        before = deepcopy(manager.config['zones']['scoped.tests.']['dnssec'])
        self.assertEqual({'enabled': True, 'targets': ['signer']}, before)

        zone = manager.get_zone('scoped.tests.')
        self.assertEqual(before, zone.dnssec)
        copy = zone.copy()
        # changing a copy's targets leaves the source zone and the config
        # alone
        copy.dnssec['targets'].append('signer2')
        self.assertEqual(before, zone.dnssec)
        # as does changing the zone get_zone returned
        zone.dnssec['targets'].append('plain')
        self.assertEqual(
            before, manager.config['zones']['scoped.tests.']['dnssec']
        )
        self.assertEqual(before, manager.get_zone('scoped.tests.').dnssec)

    def test_sync_dnssec_targets(self):
        manager = self._dnssec_targets_manager()
        signer = manager.providers['signer']
        backup = manager.providers['backup']
        self.assertTrue(backup.strict_supports)
        self.assertFalse(backup.SUPPORTS_DNSSEC)

        # only the listed signer gets dnssec meta, backup plans the records
        # without complaining about the dnssec setting
        plans, _ = manager._populate_and_plan(
            'scoped.tests.',
            [],
            [manager.providers['records']],
            [signer, backup],
        )
        self.assertEqual(2, len(plans))
        plans = {target.id: plan for target, plan in plans}
        self.assertEqual(
            ['enable'], plans['signer'].meta['dnssec']['operations']
        )
        self.assertEqual(
            {'enabled': True, 'targets': ['signer']},
            plans['signer'].desired.dnssec,
        )
        self.assertIsNone(plans['backup'].meta)
        self.assertEqual({}, plans['backup'].desired.dnssec)
        self.assertEqual(1, len(plans['backup'].changes))

        # end to end, the alias goes along with its source
        self.assertEqual(
            4,
            manager.sync(
                ['scoped.tests.', 'scoped-alias.tests.'], dry_run=False
            ),
        )
        self.assertEqual(
            {
                'scoped.tests.': {'signing': True},
                'scoped-alias.tests.': {'signing': True},
            },
            signer.dnssec_state,
        )
        for zone_name in ('scoped.tests.', 'scoped-alias.tests.'):
            self.assertTrue(isfile(join(backup.directory, f'{zone_name}yaml')))

    def test_sync_dnssec_targets_disable(self):
        manager = self._dnssec_targets_manager()
        signer = manager.providers['signer']
        signer2 = manager.providers['signer2']
        signer.dnssec_state['scoped-disable.tests.'] = {'signing': True}
        signer2.dnssec_state['scoped-disable.tests.'] = {'signing': True}

        # disabling scoped to signer leaves signer2 signing
        plans, _ = manager._populate_and_plan(
            'scoped-disable.tests.',
            [],
            [manager.providers['in']],
            [signer, signer2],
        )
        self.assertEqual(1, len(plans))
        target, plan = plans[0]
        self.assertEqual('signer', target.id)
        self.assertEqual(['stop_signing'], plan.meta['dnssec']['operations'])
        # signer2 isn't listed, its state isn't even looked at
        self.assertEqual([], signer2.dnssec_state_calls)

    def test_dnssec_guardrails_targets(self):
        manager = self._dnssec_targets_manager()
        zones = manager.config['zones']

        # one listed signer among several capable targets is fine
        for zone_name in (
            'scoped.tests.',
            'scoped-capable.tests.',
            'scoped-disable.tests.',
        ):
            with self.assertNoLogs('Manager', level='WARNING'):
                manager._dnssec_guardrails(zone_name, zones[zone_name])
        self.assertEqual(0, manager.sync(['scoped-capable.tests.']))

        # two listed signers is multi-signer
        zones['scoped-capable.tests.']['dnssec']['targets'] = [
            'signer2',
            'signer',
        ]
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['scoped-capable.tests.'])
        self.assertEqual(
            'Zone scoped-capable.tests. has dnssec enabled with multiple signing targets: signer, signer2; multi-signer DNSSEC is not yet supported',
            str(ctx.exception),
        )

        # a listed target that can't sign
        zones['scoped-capable.tests.']['dnssec']['targets'] = ['plain']
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['scoped-capable.tests.'])
        self.assertEqual(
            'Zone scoped-capable.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone',
            str(ctx.exception),
        )

        # unknown targets are still checked over all configured targets, not
        # just the listed ones
        zones['scoped-capable.tests.']['dnssec']['targets'] = ['signer']
        zones['scoped-capable.tests.']['targets'].append('missing')
        with self.assertRaises(ManagerException) as ctx:
            manager._dnssec_guardrails(
                'scoped-capable.tests.', zones['scoped-capable.tests.']
            )
        self.assertEqual(
            'Zone scoped-capable.tests., unknown target: missing',
            str(ctx.exception),
        )

        # a listed target that isn't a target of the zone is a config error
        zones['scoped-capable.tests.']['targets'] = ['signer2', 'plain']
        with self.assertRaises(ManagerException) as ctx:
            manager.sync(['scoped-capable.tests.'])
        self.assertEqual(
            'Invalid dnssec config for zone scoped-capable.tests., targets that aren\'t targets of the zone: signer',
            str(ctx.exception),
        )
        with self.assertRaises(ManagerException) as ctx:
            manager.validate_configs()
        self.assertEqual(
            'Invalid dnssec config for zone scoped-capable.tests., targets that aren\'t targets of the zone: signer',
            str(ctx.exception),
        )

    def test_dnssec_guardrails_targets_alias(self):
        manager = self._dnssec_targets_manager()
        zones = manager.config['zones']

        # an alias is checked with its source's list and targets
        manager._dnssec_guardrails(
            'scoped-alias.tests.', zones['scoped-alias.tests.']
        )
        zones['scoped.tests.']['targets'].append('signer2')
        zones['scoped.tests.']['dnssec']['targets'].append('signer2')
        with self.assertRaises(ManagerException) as ctx:
            manager._dnssec_guardrails(
                'scoped-alias.tests.', zones['scoped-alias.tests.']
            )
        self.assertIn(
            'multiple signing targets: signer, signer2', str(ctx.exception)
        )

    def test_dnssec_targets_validate_configs(self):
        manager = self._dnssec_targets_manager()
        # the fixture is valid
        with self.assertNoLogs('Manager', level='WARNING'):
            manager.validate_configs()

        # two listed signers
        zones = manager.config['zones']
        zones['scoped-capable.tests.']['dnssec']['targets'] = [
            'signer',
            'signer2',
        ]
        with self.assertRaises(ManagerException) as ctx:
            manager.validate_configs()
        self.assertIn(
            'Zone scoped-capable.tests. has dnssec enabled with multiple signing targets',
            str(ctx.exception),
        )

    DNSSEC_KEY = (
        'GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb'
        'krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=='
    )

    def _dnssec_state(self, **kwargs):
        state = {
            'signing': False,
            'ds_withdrawal_requested': False,
            'parent_ds_seen': None,
            'in_progress': False,
            'can_stop_signing': True,
            'provider_state': None,
        }
        state.update(kwargs)
        return state

    def _dnssec_ksk(self, zone_name, state=None, parent_ds=None):
        dnskey = DnskeyValue(
            DnskeyValue.from_rdata_text(f'257 3 13 {self.DNSSEC_KEY}')
        )
        return {
            'dnskey': dnskey,
            'key_tag': 55648,
            'algorithm': 13,
            'role': 'ksk',
            'state': state,
            'ds': [dnskey.ds(zone_name)],
            'parent_ds': parent_ds,
        }

    def _dnssec_details_entry(self, enabled, targets, **parent):
        entry = {
            'enabled': enabled,
            'targets': targets,
            'parent_ds': None,
            'parent_ds_error': None,
            'parent_ds_method': None,
            'parent_ds_unmatched': None,
            'parent_ds_unverified': None,
            'parent_zone': 'tests.',
            'parent_zone_configured': False,
        }
        entry.update(parent)
        return entry

    @patch('octodns.provider.yaml.YamlProvider.populate')
    @patch('dns.resolver.resolve')
    def test_dnssec_details(self, resolve_mock, populate_mock):
        manager = Manager(get_config_filename('dnssec-details.yaml'))
        signer = manager.providers['signer']
        signer2 = manager.providers['signer2']

        details = manager.dnssec_details()

        # every dnssec enabled zone, in name order, including the dynamic and
        # alias zones, but not disabled.tests. or unset.tests.
        self.assertEqual(
            [
                'dynamic.tests.',
                'nosigner.tests.',
                'scoped.tests.',
                'signed-alias.tests.',
                'signed.tests.',
            ],
            list(details.keys()),
        )

        zsk = DnskeyValue.from_rdata_text(f'256 3 13 {self.DNSSEC_KEY}')
        self.assertEqual(
            self._dnssec_details_entry(
                True,
                {
                    # plain can't sign and is skipped
                    'signer': {
                        'state': self._dnssec_state(
                            signing=True, provider_state='ACTIVE'
                        ),
                        'keys': [
                            self._dnssec_ksk('signed.tests.', 'active'),
                            {
                                'dnskey': DnskeyValue(zsk),
                                'key_tag': 55647,
                                'algorithm': 13,
                                'role': 'zsk',
                                'state': 'active',
                                'ds': [],
                                'parent_ds': None,
                            },
                        ],
                        'error': None,
                    }
                },
            ),
            details['signed.tests.'],
        )
        # the alias follows its source zone's config and targets, with its
        # own state and keys
        self.assertEqual(
            self._dnssec_details_entry(
                True,
                {
                    'signer': {
                        'state': self._dnssec_state(signing=True),
                        'keys': [self._dnssec_ksk('signed-alias.tests.')],
                        'error': None,
                    }
                },
            ),
            details['signed-alias.tests.'],
        )
        # only the dnssec.targets target
        self.assertEqual(
            self._dnssec_details_entry(
                True,
                {
                    'signer2': {
                        'state': self._dnssec_state(
                            signing=None, in_progress=True
                        ),
                        'keys': [],
                        'error': None,
                    }
                },
            ),
            details['scoped.tests.'],
        )
        # no target that can sign
        self.assertEqual(
            self._dnssec_details_entry(True, {}), details['nosigner.tests.']
        )
        # dynamic zone
        self.assertEqual(
            self._dnssec_details_entry(
                True,
                {
                    'signer': {
                        'state': self._dnssec_state(),
                        'keys': [],
                        'error': None,
                    }
                },
            ),
            details['dynamic.tests.'],
        )

        # it's read-only, nothing populated, planned, applied or looked up
        populate_mock.assert_not_called()
        resolve_mock.assert_not_called()
        self.assertEqual([], signer.dnssec_applied)
        self.assertEqual([], signer2.dnssec_applied)
        self.assertEqual(
            {'signing': None, 'in_progress': True},
            signer2.dnssec_state['scoped.tests.'],
        )

    def test_dnssec_details_parent_zone(self):
        manager = Manager(get_config_filename('dnssec-records.yaml'))
        details = manager.dnssec_details()
        self.assertEqual(
            {
                # configured parent
                'dnssec.example.com.': ('example.com.', True),
                # configured grandparent, b.example.com. isn't
                'a.b.example.com.': ('example.com.', True),
                'xn--dj-kia8a.example.com.': ('example.com.', True),
                'pending.example.com.': ('example.com.', True),
                'nosigner.example.com.': ('example.com.', True),
                # the immediate parent, it isn't configured
                'orphan.example.net.': ('example.net.', False),
                # a top-level domain
                'test.': ('.', False),
                # a dynamic zone
                'dynamic.tests.': ('tests.', True),
            },
            {
                name: (zone['parent_zone'], zone['parent_zone_configured'])
                for name, zone in details.items()
            },
        )

        # a zone under a dynamic zone, configured only once it's expanded
        manager.config['zones']['child.dynamic.tests.'] = {
            'sources': ['in'],
            'targets': ['signer'],
        }
        child = manager.dnssec_details(['child.dynamic.tests.'])[
            'child.dynamic.tests.'
        ]
        self.assertEqual('dynamic.tests.', child['parent_zone'])
        self.assertTrue(child['parent_zone_configured'])

    def test_dnssec_details_leaves_config(self):
        manager = Manager(get_config_filename('dnssec-details.yaml'))
        before = deepcopy(manager.config['zones'])
        self.assertIn('*dynamic', before)
        self.assertEqual('dynamic.tests.', before['*dynamic']['glob'])
        source = manager.providers['in']

        with patch.object(source, 'list_zones') as list_zones_mock:
            list_zones_mock.return_value = ['dynamic.tests.', 'other.tests.']
            self.assertIn('dynamic.tests.', manager.dnssec_details())
            self.assertEqual(before, manager.config['zones'])
            # the source no longer has the zone, the next report reflects it
            list_zones_mock.return_value = ['other.tests.']
            self.assertNotIn('dynamic.tests.', manager.dnssec_details())
            self.assertEqual(before, manager.config['zones'])
            with self.assertRaises(ManagerException):
                manager.dnssec_details(['dynamic.tests.'])
            self.assertEqual(before, manager.config['zones'])
            # and when it's back so is the zone
            list_zones_mock.return_value = ['dynamic.tests.']
            self.assertIn(
                'dynamic.tests.', manager.dnssec_details(['dynamic.tests.'])
            )
            self.assertEqual(before, manager.config['zones'])

            # an error inside the report leaves it as well, along with the
            # sub-zone cache
            sub_zones = manager._configured_sub_zones
            with patch.object(
                manager, 'get_zone', side_effect=Exception('boom')
            ):
                with self.assertRaises(Exception) as ctx:
                    manager.dnssec_details()
            self.assertEqual('boom', str(ctx.exception))
            self.assertEqual(before, manager.config['zones'])
            self.assertIs(sub_zones, manager._configured_sub_zones)

    def test_dnssec_details_named(self):
        manager = Manager(get_config_filename('dnssec-details.yaml'))

        unsigned = {
            'signer': {'state': self._dnssec_state(), 'keys': [], 'error': None}
        }
        # named zones are reported in the order given whatever their dnssec
        # config, names are normalized
        details = manager.dnssec_details(
            ['UNSET.tests.', 'déjà.tests.', 'disabled.tests.', 'unset.tests.']
        )
        self.assertEqual(
            {
                'unset.tests.': self._dnssec_details_entry(None, unsigned),
                idna_encode('déjà.tests.'): self._dnssec_details_entry(
                    None, unsigned
                ),
                'disabled.tests.': self._dnssec_details_entry(False, unsigned),
            },
            details,
        )
        self.assertEqual(
            ['unset.tests.', 'xn--dj-kia8a.tests.', 'disabled.tests.'],
            list(details.keys()),
        )

        # an empty list is all zones
        self.assertEqual(
            list(manager.dnssec_details().keys()),
            list(manager.dnssec_details([]).keys()),
        )

        # unknown zone
        with self.assertRaises(ManagerException) as ctx:
            manager.dnssec_details(['signed.tests.', 'missing.tests.'])
        self.assertEqual(
            'Requested zone "missing.tests." not found in config',
            str(ctx.exception),
        )

    def test_dnssec_details_errors(self):
        manager = Manager(get_config_filename('dnssec-details.yaml'))
        zones = manager.config['zones']

        # unknown target
        zones['unset.tests.']['targets'].append('nope')
        with self.assertRaises(ManagerException) as ctx:
            manager.dnssec_details(['unset.tests.'])
        self.assertEqual(
            'Zone unset.tests., unknown target: nope', str(ctx.exception)
        )

        # an alias of a missing zone
        zones['signed-alias.tests.']['alias'] = 'missing.tests.'
        with self.assertRaises(ManagerException) as ctx:
            manager.dnssec_details(['signed-alias.tests.'])
        self.assertEqual(
            'Invalid alias zone signed-alias.tests.: source zone missing.tests. does not exist',
            str(ctx.exception),
        )

        # an alias of an alias
        zones['other-alias.tests.'] = {'alias': 'signed.tests.'}
        zones['signed-alias.tests.']['alias'] = 'other-alias.tests.'
        with self.assertRaises(ManagerException) as ctx:
            manager.dnssec_details(['signed-alias.tests.'])
        self.assertEqual(
            'Invalid alias zone signed-alias.tests.: source zone other-alias.tests. is an alias zone',
            str(ctx.exception),
        )

        # invalid dnssec config
        zones['disabled.tests.']['dnssec']['bogus'] = True
        with self.assertRaises(ManagerException) as ctx:
            manager.dnssec_details()
        self.assertEqual(
            'Invalid dnssec config for zone disabled.tests., unknown keys: bogus',
            str(ctx.exception),
        )

        # provider errors are reported in the target's entry, not raised
        manager = Manager(get_config_filename('dnssec-details.yaml'))
        signer = manager.providers['signer']

        def failed(error):
            return self._dnssec_details_entry(
                True, {'signer': {'state': None, 'keys': [], 'error': error}}
            )

        signer.dnssec_state['signed.tests.']['bogus'] = True
        error = (
            'signer: invalid DNSSEC state for signed.tests., unknown keys: '
            'bogus'
        )
        with self.assertLogs('Manager', level='WARNING') as logs:
            details = manager.dnssec_details(['signed.tests.'])
        self.assertEqual({'signed.tests.': failed(error)}, details)
        self.assertEqual(
            [
                'WARNING:Manager:dnssec_details: zone=signed.tests., '
                f'target=signer, unable to get DNSSEC details: {error}'
            ],
            logs.output,
        )
        del signer.dnssec_state['signed.tests.']['bogus']
        signer.dnssec_keys_data['signed.tests.'] = [{'dnskey': 'nope'}]
        with self.assertLogs('Manager', level='WARNING'):
            details = manager.dnssec_details(['signed.tests.'])
        self.assertTrue(
            details['signed.tests.']['targets']['signer']['error'].startswith(
                'signer: invalid DNSSEC key for signed.tests., invalid dnskey'
            )
        )
        # an exception without a message is reported by its type
        with patch.object(
            signer, '_dnssec_state', side_effect=NotImplementedError()
        ):
            with self.assertLogs('Manager', level='WARNING'):
                details = manager.dnssec_details(['signed.tests.'])
        self.assertEqual(
            {'signed.tests.': failed('NotImplementedError')}, details
        )

    @patch('dns.resolver.resolve')
    def test_dnssec_details_target_error(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-details.yaml'))
        signer2 = manager.providers['signer2']
        # signed.tests. is signed by both, signer2's keys can't be had, e.g.
        # a permissions error on an extra endpoint
        manager.config['zones']['signed.tests.']['targets'].append('signer2')
        signer2.dnssec_state['signed.tests.'] = {'signing': True}
        ksk = self._dnssec_ksk('signed.tests.')['dnskey']
        published = ksk.ds('signed.tests.')
        # one the parent has that's none of signer's, it may be signer2's
        other = f'2000 13 2 {"ab" * 32}'
        resolve_mock.side_effect = lambda zone_name, _: (
            [
                Rdata_from_text('IN', 'DS', published.to_rdata_text()),
                Rdata_from_text('IN', 'DS', other),
            ]
            if zone_name == 'signed.tests.'
            else []
        )

        dnssec_keys = signer2.dnssec_keys

        def keys(zone):
            if zone.name == 'signed.tests.':
                raise Exception('forbidden')
            return dnssec_keys(zone)

        with patch.object(signer2, 'dnssec_keys', side_effect=keys):
            with self.assertLogs('Manager', level='WARNING') as logs:
                details = manager.dnssec_details(
                    ['signed.tests.', 'scoped.tests.'], check_parent=True
                )
        self.assertEqual(
            [
                'WARNING:Manager:dnssec_details: zone=signed.tests., '
                'target=signer2, unable to get DNSSEC details: forbidden'
            ],
            logs.output,
        )
        signed = details['signed.tests.']
        self.assertEqual(
            {'state': None, 'keys': [], 'error': 'forbidden'},
            signed['targets']['signer2'],
        )
        # the other target is reported, and the parent's DS is still
        # compared against its keys
        target = signed['targets']['signer']
        self.assertIsNone(target['error'])
        self.assertTrue(target['state']['signing'])
        self.assertEqual(
            [[published], []], [k['parent_ds'] for k in target['keys']]
        )
        self.assertEqual(
            [published.to_rdata_text(), other],
            [ds.to_rdata_text() for ds in signed['parent_ds']],
        )
        # signer2's keys aren't known, so the other DS can't be said to
        # match none of the keys
        self.assertEqual([], signed['parent_ds_unmatched'])
        self.assertEqual(
            [other],
            [ds.to_rdata_text() for ds in signed['parent_ds_unverified']],
        )
        # as is the next zone, signer2 included
        self.assertIsNone(
            details['scoped.tests.']['targets']['signer2']['error']
        )

    @patch('dns.resolver.resolve')
    def test_dnssec_details_check_parent(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-details.yaml'))
        signer = manager.providers['signer']

        ksk = self._dnssec_ksk('signed.tests.')['dnskey']
        published = ksk.ds('signed.tests.')
        # other digest types for the same key match it, SHA-1 included, its
        # real digest, cross-checked with dnspython's make_ds
        sha384 = ksk.ds('signed.tests.', 4)
        sha1 = DsValue(
            DsValue.from_rdata_text(
                '55648 13 1 77d0cfbf10b3b7846430fbb05e452efe36249589'
            )
        )
        # a key that isn't reported, and a SHA-1 digest that isn't the key's
        other = DsValue(
            {
                'key_tag': 12345,
                'algorithm': 13,
                'digest_type': 2,
                'digest': 'cd' * 32,
            }
        )
        bad_sha1 = DsValue(
            {
                'key_tag': 55648,
                'algorithm': 13,
                'digest_type': 1,
                'digest': 'ab' * 20,
            }
        )
        # a digest type that can't be verified, GOST R 34.11-94
        unverified = DsValue(
            {
                'key_tag': 55648,
                'algorithm': 13,
                'digest_type': 3,
                'digest': 'ef' * 32,
            }
        )
        # a digest type that can't be verified, but no key's tag
        other_gost = DsValue(
            {
                'key_tag': 12345,
                'algorithm': 13,
                'digest_type': 3,
                'digest': 'ef' * 32,
            }
        )
        parent = [
            published,
            sha384,
            sha1,
            other,
            bad_sha1,
            unverified,
            other_gost,
        ]

        def resolve(zone_name, _type):
            self.assertEqual('DS', _type)
            if zone_name == 'signed.tests.':
                # rdata, as dnspython's Answer yields, with the SHA-384
                # digest chunked
                rdatas = [
                    Rdata_from_text('IN', 'DS', ds.to_rdata_text())
                    for ds in parent
                ]
                rdatas[1] = MagicMock()
                rdatas[1].to_text.return_value = (
                    f'55648 13 4 {sha384.digest[:48]} {sha384.digest[48:]}'
                )
                return rdatas
            elif zone_name == 'scoped.tests.':
                raise dns.resolver.NoNameservers()
            elif zone_name == 'nosigner.tests.':
                raise dns.exception.Timeout(timeout=5.0)
            raise ds_no_answer(zone_name)

        resolve_mock.side_effect = resolve

        provider_keys = signer.dnssec_keys
        returned = []

        def dnssec_keys(zone):
            keys = provider_keys(zone)
            returned.append(keys)
            return keys

        with patch.object(signer, 'dnssec_keys', side_effect=dnssec_keys):
            details = manager.dnssec_details(check_parent=True)
        # one lookup per zone
        self.assertEqual(
            [
                call('dynamic.tests.', 'DS'),
                call('nosigner.tests.', 'DS'),
                call('scoped.tests.', 'DS'),
                call('signed-alias.tests.', 'DS'),
                call('signed.tests.', 'DS'),
            ],
            resolve_mock.call_args_list,
        )
        # what dnssec_keys returned isn't modified
        for keys in returned:
            for key in keys:
                self.assertNotIn('parent_ds', key)

        signed = details['signed.tests.']
        self.assertEqual(parent, signed['parent_ds'])
        for ds in signed['parent_ds']:
            self.assertIsInstance(ds, DsValue)
        self.assertIsNone(signed['parent_ds_error'])
        self.assertEqual(
            [other, bad_sha1, other_gost], signed['parent_ds_unmatched']
        )
        self.assertEqual([unverified], signed['parent_ds_unverified'])
        ksk_entry, zsk_entry = signed['targets']['signer']['keys']
        # every verifiable digest type that refers to the KSK, in the
        # parent's order
        self.assertEqual([published, sha384, sha1], ksk_entry['parent_ds'])
        # nothing refers to the ZSK
        self.assertEqual('zsk', zsk_entry['role'])
        self.assertEqual([], zsk_entry['parent_ds'])

        # nothing found
        alias = details['signed-alias.tests.']
        self.assertEqual([], alias['parent_ds'])
        self.assertIsNone(alias['parent_ds_error'])
        self.assertEqual([], alias['parent_ds_unmatched'])
        self.assertEqual([], alias['parent_ds_unverified'])
        self.assertEqual(
            [self._dnssec_ksk('signed-alias.tests.', parent_ds=[])],
            alias['targets']['signer']['keys'],
        )

        # failed lookups are reported, not raised
        scoped = details['scoped.tests.']
        self.assertIsNone(scoped['parent_ds'])
        self.assertEqual(
            'All nameservers failed to answer the query.',
            scoped['parent_ds_error'],
        )
        self.assertIsNone(scoped['parent_ds_unmatched'])
        self.assertIsNone(scoped['parent_ds_unverified'])
        self.assertIn(
            'timed out', details['nosigner.tests.']['parent_ds_error']
        )

    @patch('dns.resolver.resolve')
    def test_dnssec_details_check_parent_child_side(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-details.yaml'))

        def resolve(zone_name, _type):
            if zone_name == 'signed.tests.':
                # split DNS, the zone's own SOA, from the child side
                raise ds_no_answer(zone_name, soa_owner=zone_name)
            raise ds_no_answer(zone_name)

        resolve_mock.side_effect = resolve
        details = manager.dnssec_details(check_parent=True)

        # reported as a failed lookup, not raised
        signed = details['signed.tests.']
        self.assertIsNone(signed['parent_ds'])
        self.assertTrue(
            signed['parent_ds_error'].startswith(
                'the answer with no DS records came from the child side of '
                'the delegation'
            ),
            signed['parent_ds_error'],
        )
        self.assertIsNone(signed['parent_ds_unmatched'])
        self.assertIsNone(signed['parent_ds_unverified'])
        for key in signed['targets']['signer']['keys']:
            self.assertIsNone(key['parent_ds'])

        # the parent side's answer for the others is no DS
        alias = details['signed-alias.tests.']
        self.assertEqual([], alias['parent_ds'])
        self.assertIsNone(alias['parent_ds_error'])

    @patch('dns.resolver.resolve')
    def test_dnssec_details_check_parent_ds_only(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-details.yaml'))
        signer = manager.providers['signer']

        def ds(key_tag, algorithm, digest_type, digest):
            return DsValue(
                {
                    'key_tag': key_tag,
                    'algorithm': algorithm,
                    'digest_type': digest_type,
                    'digest': digest,
                }
            )

        # keys the provider only reports DS records for, and one with a
        # DNSKEY
        sha256 = ds(1000, 13, 2, 'aa' * 32)
        gost = ds(1000, 13, 3, 'bb' * 32)
        other_sha256 = ds(2000, 8, 2, 'cc' * 32)
        ksk = self._dnssec_ksk('dynamic.tests.')['dnskey']
        signer.dnssec_keys_data['dynamic.tests.'] = [
            {'ds': [sha256, gost]},
            {'ds': [other_sha256]},
            {'dnskey': ksk},
        ]

        # equal to one of the key's DS, whatever the digest type
        matched = [sha256, gost]
        # the key's tag and algorithm with a digest type it has no DS for,
        # verifiable or not
        unverified = [ds(1000, 13, 1, 'dd' * 20), ds(1000, 13, 4, 'ee' * 48)]
        # the key's tag, algorithm and digest type with another digest,
        # another key's tag with a different algorithm, a digest type
        # nothing can verify for no key's tag, and the key's tag, algorithm
        # and unverifiable digest type with another digest than the DS the
        # provider reported, compared directly
        unmatched = [
            ds(1000, 13, 2, 'ab' * 32),
            ds(2000, 13, 4, 'cd' * 48),
            ds(3000, 13, 3, 'ff' * 32),
            ds(1000, 13, 3, 'fe' * 32),
        ]
        parent = [
            unmatched[0],
            sha256,
            unverified[0],
            ksk.ds('dynamic.tests.'),
            gost,
            unverified[1],
            unmatched[1],
            unmatched[2],
            unmatched[3],
        ]
        resolve_mock.return_value = [
            Rdata_from_text('IN', 'DS', ds.to_rdata_text()) for ds in parent
        ]

        details = manager.dnssec_details(['dynamic.tests.'], check_parent=True)
        dynamic = details['dynamic.tests.']
        self.assertEqual(parent, dynamic['parent_ds'])
        self.assertEqual(unmatched, dynamic['parent_ds_unmatched'])
        self.assertEqual(unverified, dynamic['parent_ds_unverified'])
        self.assertEqual(
            [
                {
                    'dnskey': None,
                    'key_tag': 1000,
                    'algorithm': 13,
                    'role': 'ksk',
                    'state': None,
                    'ds': [sha256, gost],
                    'parent_ds': matched,
                },
                {
                    'dnskey': None,
                    'key_tag': 2000,
                    'algorithm': 8,
                    'role': 'ksk',
                    'state': None,
                    'ds': [other_sha256],
                    'parent_ds': [],
                },
                self._dnssec_ksk(
                    'dynamic.tests.', parent_ds=[ksk.ds('dynamic.tests.')]
                ),
            ],
            dynamic['targets']['signer']['keys'],
        )

    @patch('dns.resolver.resolve')
    def test_dnssec_details_check_parent_unparseable(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-details.yaml'))
        # a digest that doesn't suit its digest type is taken as it is, newer
        # dnspython versions won't create it, older ones will
        truncated = DsValue(
            {
                'key_tag': 55648,
                'algorithm': 13,
                'digest_type': 2,
                'digest': 'b4c8',
            }
        )
        # an unassigned digest type with an empty digest, dnspython renders
        # it as "1 13 99 "
        empty = dns.rdtypes.ANY.DS.DS(
            dns.rdataclass.IN, dns.rdatatype.DS, 1, 13, 99, b''
        )
        self.assertEqual('1 13 99 ', empty.to_text())

        truncated_rdata = MagicMock()
        truncated_rdata.to_text.return_value = '55648 13 2 b4c8'

        def resolve(zone_name, _type):
            if zone_name == 'signed.tests.':
                return [truncated_rdata, empty]
            elif zone_name == 'dynamic.tests.':
                return [truncated_rdata]
            raise ds_no_answer(zone_name)

        resolve_mock.side_effect = resolve

        # one zone's unparseable DS doesn't lose the others' reports
        details = manager.dnssec_details(check_parent=True)
        signed = details['signed.tests.']
        self.assertEqual(
            'unparseable DS at the parent: invalid DS "1 13 99 ", expected '
            'key_tag algorithm digest_type digest',
            signed['parent_ds_error'],
        )
        # as for a failed lookup
        self.assertIsNone(signed['parent_ds'])
        self.assertIsNone(signed['parent_ds_unmatched'])
        self.assertIsNone(signed['parent_ds_unverified'])
        for key in signed['targets']['signer']['keys']:
            self.assertIsNone(key['parent_ds'])

        dynamic = details['dynamic.tests.']
        self.assertIsNone(dynamic['parent_ds_error'])
        self.assertEqual([truncated], dynamic['parent_ds'])
        self.assertEqual([truncated], dynamic['parent_ds_unmatched'])
        self.assertEqual([], details['signed-alias.tests.']['parent_ds'])

    @patch('dns.resolver.resolve')
    def test_dnssec_details_check_parent_no_keys(self, resolve_mock):
        manager = Manager(get_config_filename('dnssec-details.yaml'))
        other = DsValue(DsValue.from_rdata_text(f'12345 13 1 {"ab" * 20}'))
        unverified = DsValue(DsValue.from_rdata_text(f'12345 13 3 {"ab" * 32}'))
        resolve_mock.return_value = [
            Rdata_from_text('IN', 'DS', ds.to_rdata_text())
            for ds in (other, unverified)
        ]

        # without any keys to check against every DS is unmatched, whether
        # or not its digest type can be verified
        details = manager.dnssec_details(['dynamic.tests.'], check_parent=True)
        dynamic = details['dynamic.tests.']
        self.assertEqual([], dynamic['targets']['signer']['keys'])
        self.assertEqual([other, unverified], dynamic['parent_ds_unmatched'])
        self.assertEqual([], dynamic['parent_ds_unverified'])

    def _dnssec_sync_with_processor(self, processor, existing_records):
        manager = Manager(get_config_filename('zone-dnssec-sync.yaml'))
        manager.processors[processor.id] = processor
        manager.config['zones']['dnssec.tests.']['processors'] = [processor.id]
        signer = manager.providers['signer']

        # the target already has these records
        def populate(zone, source=False, target=False, lenient=False):
            for name, data in existing_records.items():
                zone.add_record(
                    Record.new(zone, name, data, lenient=True), lenient=True
                )
            return True

        signer.populate = populate

        manager.sync(dry_run=False)
        return signer

    def test_sync_dnssec_meta_processor(self):
        # zone-level MetaProcessor at its defaults, the meta record is
        # already there with the same keys so its update isn't meaningful,
        # the signing change must still be applied
        signer = self._dnssec_sync_with_processor(
            MetaProcessor('meta'),
            {'meta': {'type': 'TXT', 'ttl': 60, 'value': 'time=earlier'}},
        )
        self.assertEqual([('dnssec.tests.', 'enable')], signer.dnssec_applied)
        self.assertEqual(
            {'dnssec.tests.': {'signing': True}}, signer.dnssec_state
        )

    def test_sync_dnssec_ownership_processor(self):
        # nothing but the signing change
        signer = self._dnssec_sync_with_processor(
            OwnershipProcessor('ownership'), {}
        )
        self.assertEqual([('dnssec.tests.', 'enable')], signer.dnssec_applied)

        # an unowned record that'd be deleted is filtered out of the plan,
        # the signing change must survive the rebuilt plan
        signer = self._dnssec_sync_with_processor(
            OwnershipProcessor('ownership'),
            {'unowned': {'type': 'A', 'ttl': 30, 'value': '1.2.3.4'}},
        )
        self.assertEqual([('dnssec.tests.', 'enable')], signer.dnssec_applied)

    def test_plan_keyer(self):
        parent = Zone('unit.tests.', [])
        ds = Record.new(
            parent,
            'sub',
            {
                'type': 'DS',
                'ttl': 3600,
                'value': {
                    'key_tag': 60485,
                    'algorithm': 13,
                    'digest_type': 2,
                    'digest': '2bb183af5f22588179a53b0a98631fad1a292118',
                },
            },
        )
        parent.add_record(ds)
        parent_plan = Plan(parent, parent, [Create(ds)], True)

        # a child that only starts signing, no record changes
        child = Zone('sub.unit.tests.', [], dnssec={'enabled': True})
        child_plan = Plan(
            child, child, [], True, meta={'dnssec': {'operations': ['enable']}}
        )

        target = SimpleProvider()
        plans = [(target, parent_plan), (target, child_plan)]
        plans.sort(key=Manager._plan_keyer, reverse=True)
        # child first so it's signing before the parent publishes its DS
        self.assertEqual([child_plan, parent_plan], [p[1] for p in plans])
        self.assertEqual(
            len('sub.unit.tests.'), Manager._plan_keyer((target, child_plan))
        )

        # record plans key on their first change's zone, as before, whether
        # or not they have a desired zone or meta
        self.assertEqual(
            len('unit.tests.'), Manager._plan_keyer((target, parent_plan))
        )
        self.assertEqual(
            len('unit.tests.'),
            Manager._plan_keyer((target, Plan(None, None, [Create(ds)], True))),
        )
        self.assertEqual(
            len('unit.tests.'),
            Manager._plan_keyer(
                (
                    target,
                    Plan(
                        child,
                        child,
                        [Create(ds)],
                        True,
                        meta={'dnssec': {'operations': ['enable']}},
                    ),
                )
            ),
        )

        # plans without record changes or DNSSEC operations key 0, as
        # before, including ones with only provider meta
        self.assertEqual(
            0, Manager._plan_keyer((target, Plan(None, None, [], True)))
        )
        self.assertEqual(
            0,
            Manager._plan_keyer(
                (target, Plan(child, child, [], True, meta={'tier': 'gold'}))
            ),
        )
        # a provider's own dnssec meta on a zone without the setting
        unconfigured = Zone('sub.unit.tests.', [])
        self.assertEqual(
            0,
            Manager._plan_keyer(
                (
                    target,
                    Plan(
                        unconfigured,
                        unconfigured,
                        [],
                        True,
                        meta={'dnssec': {'operations': ['enable']}},
                    ),
                )
            ),
        )

    def test_zone_ignore_subzone_adds(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(
                get_config_filename('zone-ignore-subzone-adds.yaml')
            )

            # zone with the flag set picks it up
            zone = manager.get_zone('unit.tests.')
            self.assertTrue(zone.ignore_subzone_adds)

            # sibling zones without the flag default to False
            subzone = manager.get_zone('subzone.unit.tests.')
            self.assertFalse(subzone.ignore_subzone_adds)

            zone_with_defaults = manager.get_zone('defaultignore.tests.')
            self.assertFalse(zone_with_defaults.ignore_subzone_adds)

    def test_zone_disable_validators(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(
                get_config_filename('zone-disable-validators.yaml')
            )

            zone_a = manager.get_zone('zone-disable-validators-a.tests.')
            self.assertEqual(
                {'*': frozenset({'healthcheck'})},
                zone_a.disabled_record_validators,
            )
            zone_b = manager.get_zone('zone-disable-validators-b.tests.')
            self.assertEqual({}, zone_b.disabled_record_validators)

            # Zone A has the healthcheck validator disabled for this zone
            # only: it syncs cleanly despite the (deliberately) invalid
            # `octodns.healthcheck.protocol` value.
            manager.sync(eligible_zones=['zone-disable-validators-a.tests.'])

            # Zone B has no per-zone override: the same style of invalid
            # healthcheck protocol is still caught by the global validator.
            with self.assertRaises(RecordValidationError) as ctx:
                manager.sync(
                    eligible_zones=['zone-disable-validators-b.tests.']
                )
            self.assertIn('invalid healthcheck protocol', str(ctx.exception))
            self.assertIn(
                'zone-disable-validators-b.tests.', str(ctx.exception)
            )

            # Running both zones together (through the thread pool
            # executor) proves the per-zone disable doesn't leak across
            # zones in either direction: A still succeeds, B still raises.
            with self.assertRaises(RecordValidationError) as ctx:
                manager.sync()
            self.assertIn(
                'zone-disable-validators-b.tests.', str(ctx.exception)
            )

    def test_zone_disable_validators_bridge(self):
        with TemporaryDirectory() as tmpdir:
            environ['YAML_TMP_DIR'] = tmpdir.dirname

            manager = Manager(
                get_config_filename('zone-disable-validators-bridge.yaml')
            )
            with self.assertRaises(ZoneException) as ctx:
                manager.get_zone('zone-disable-validators-a.tests.')
            self.assertIn(
                'Cannot disable bridge validator "_values-type"',
                str(ctx.exception),
            )

    def test_preprocess_zones_original(self):
        # these will be unused
        environ['YAML_TMP_DIR'] = '/tmp'
        environ['YAML_TMP_DIR2'] = '/tmp'
        manager = Manager(get_config_filename('simple.yaml'))

        # nothing returns nothing
        mock_source = MagicMock()
        got = manager._preprocess_zones({}, sources=[mock_source])
        self.assertEqual({}, got)
        mock_source.list_zones.assert_not_called()

        # non-dynamic returns as-is, no calls to sources
        mock_source.reset_mock()
        zones = {'unit.tests.': {}}
        got = manager._preprocess_zones(zones, sources=[mock_source])
        self.assertEqual(zones, got)
        mock_source.list_zones.assert_not_called()

        # source that doesn't support list_zones
        class SimpleSource:
            id = 'simple-source'

        # dynamic with a source that doesn't support it
        mock_source.reset_mock()
        zones = {'*': {}}
        with self.assertRaises(ManagerException) as ctx:
            manager._preprocess_zones(zones, sources=[SimpleSource()])
        self.assertEqual(
            'dynamic zone=* includes a source, simple-source, that does not support `list_zones`',
            str(ctx.exception),
        )
        mock_source.list_zones.assert_not_called()

        # same, but w/a source supports it
        mock_source.reset_mock()
        config = {'foo': 42}
        zones = {'*': config}
        mock_source.list_zones.return_value = ['one', 'two', 'three']
        got = manager._preprocess_zones(zones, sources=[mock_source])
        self.assertEqual({'one': config, 'two': config, 'three': config}, got)
        mock_source.list_zones.assert_called_once()

        # same, but one of the zones is expliticly configured, so left alone
        mock_source.reset_mock()
        config = {'foo': 42}
        zones = {'*': config, 'two': {'bar': 43}}
        mock_source.list_zones.return_value = ['one', 'two', 'three']
        got = manager._preprocess_zones(zones, sources=[mock_source])
        self.assertEqual(
            {'one': config, 'two': {'bar': 43}, 'three': config}, got
        )
        mock_source.list_zones.assert_called_once()

        # doesn't matter what the actual name is, just that it starts with a *,
        mock_source.reset_mock()
        config = {'foo': 42}
        zones = {'*SDFLKJSDFL': config, 'two': {'bar': 43}}
        mock_source.list_zones.return_value = ['one', 'two', 'three']
        got = manager._preprocess_zones(zones, sources=[mock_source])
        self.assertEqual(
            {'one': config, 'two': {'bar': 43}, 'three': config}, got
        )
        mock_source.list_zones.assert_called_once()

    def test_preprocess_zones_configured_spelling(self):
        # these will be unused
        environ['YAML_TMP_DIR'] = '/tmp'
        environ['YAML_TMP_DIR2'] = '/tmp'
        manager = Manager(get_config_filename('simple.yaml'))

        utf8 = 'zajęzyk.tests.'
        idna = idna_encode(utf8)
        explicit = {'bar': 43}
        for matcher in ({}, {'glob': '*.tests.'}, {'regex': r'\.tests\.$'}):
            for configured, listed in (
                (utf8, utf8),
                (utf8, idna),
                (idna, utf8),
                ('Mixed.tests.', 'mixed.tests.'),
                ('mixed.tests.', 'Mixed.tests.'),
            ):
                with self.subTest(
                    matcher=matcher, configured=configured, listed=listed
                ):
                    mock_source = MagicMock()
                    mock_source.list_zones.return_value = [
                        listed,
                        'other.tests.',
                    ]
                    dynamic = {'foo': 42, **matcher}
                    zones = IdnaDict({'*': dynamic, configured: explicit})
                    got = manager._preprocess_zones(
                        zones, sources=[mock_source]
                    )
                    # the explicit config wins no matter how the source spells
                    # the zone's name
                    self.assertEqual(
                        {
                            idna_encode(configured): explicit,
                            'other.tests.': {'foo': 42},
                        },
                        dict(got),
                    )

        # matching is done against the name as listed by the source
        mock_source = MagicMock()
        mock_source.list_zones.return_value = [utf8, 'other.tests.']
        zones = IdnaDict({'*': {'foo': 42, 'glob': 'zaję*'}})
        got = manager._preprocess_zones(zones, sources=[mock_source])
        self.assertEqual({idna: {'foo': 42}}, dict(got))

    def test_preprocess_zones_multiple_single_source(self):
        # these will be unused
        environ['YAML_TMP_DIR'] = '/tmp'
        environ['YAML_TMP_DIR2'] = '/tmp'
        manager = Manager(get_config_filename('simple.yaml'))

        manager._get_sources = MagicMock()
        mock_source = MagicMock()
        mock_source.id = 'mm'
        manager._get_sources = MagicMock()
        manager._get_sources.return_value = [mock_source]

        config_a = {'foo': 42}
        config_b = {'bar': 43}
        zones = {'*.a.com.': config_a, '*.b.com.': config_b}
        mock_source.list_zones.side_effect = [
            ['one.a.com.', 'two.a.com.', 'one.b.com.', 'two.b.com.']
        ]
        got = manager._preprocess_zones(zones, sources=[])
        # each zone will have it's sources looked up
        self.assertEqual(2, manager._get_sources.call_count)
        # but there's only one source so it's zones will be cached
        self.assertEqual(1, mock_source.list_zones.call_count)
        # everything will have been matched by the first old style wildcard and
        # thus have its config, nothing will have b's
        self.assertEqual(
            {
                'one.a.com.': config_a,
                'two.a.com.': config_a,
                'one.b.com.': config_a,
                'two.b.com.': config_a,
            },
            got,
        )

    def test_preprocess_zones_multiple_seperate_sources(self):
        # these will be unused
        environ['YAML_TMP_DIR'] = '/tmp'
        environ['YAML_TMP_DIR2'] = '/tmp'
        manager = Manager(get_config_filename('simple.yaml'))

        manager._get_sources = MagicMock()
        mock_source_a = MagicMock()
        mock_source_a.id = 'mm_a'
        mock_source_b = MagicMock()
        mock_source_b.id = 'mm_b'
        manager._get_sources = MagicMock()
        manager._get_sources.side_effect = [[mock_source_a], [mock_source_b]]

        config_a = {'foo': 42}
        config_b = {'bar': 43}
        zones = {'*.a.com.': config_a, '*.b.com.': config_b}
        mock_source_a.list_zones.side_effect = [['one.a.com.', 'two.a.com.']]
        mock_source_b.list_zones.side_effect = [['one.b.com.', 'two.b.com.']]
        got = manager._preprocess_zones(zones, sources=[])
        # each zone will have it's sources looked up
        self.assertEqual(2, manager._get_sources.call_count)
        # so each mock will be called once
        self.assertEqual(1, mock_source_a.list_zones.call_count)
        self.assertEqual(1, mock_source_b.list_zones.call_count)
        # the souces from each source will be matched with the coresponding config
        self.assertEqual(
            {
                'one.a.com.': config_a,
                'two.a.com.': config_a,
                'one.b.com.': config_b,
                'two.b.com.': config_b,
            },
            got,
        )

    def test_preprocess_zones_glob(self):
        # these will be unused
        environ['YAML_TMP_DIR'] = '/tmp'
        environ['YAML_TMP_DIR2'] = '/tmp'
        manager = Manager(get_config_filename('simple.yaml'))

        manager._get_sources = MagicMock()
        mock_source = MagicMock()
        mock_source.id = 'mm'
        manager._get_sources = MagicMock()
        manager._get_sources.return_value = [mock_source]

        # won't match anything
        config_n = {'foo': 42, 'glob': r'*.nope.com.'}
        # match things with .a.
        config_a = {'foo': 42, 'glob': r'*.a.com.'}
        # match things with .b.
        config_b = {'bar': 43, 'glob': r'*.b.com.'}
        # will match anything
        config_c = {'bar': 43, 'glob': r'*'}
        zones = {
            '*.nope.com.': config_n,
            '*.a.com.': config_a,
            '*.b.com.': config_b,
            '*': config_c,
        }
        mock_source.list_zones.return_value = [
            # matched by a
            'one.a.com.',
            # matched by a
            'two.a.com.',
            # matched by b
            'one.b.com.',
            # matched by b
            'two.b.com.',
            # matched by c, catch all
            'ignored.com.',
        ]
        got = manager._preprocess_zones(zones, sources=[])
        # 4 configs
        self.assertEqual(4, manager._get_sources.call_count)
        # 1 shared source
        self.assertEqual(1, mock_source.list_zones.call_count)
        self.assertEqual(
            {
                'one.a.com.': config_a,
                'two.a.com.': config_a,
                'one.b.com.': config_b,
                'two.b.com.': config_b,
                'ignored.com.': config_c,
            },
            got,
        )

        # if we define the catch all first it'll take everything and leave
        # nothing for the others
        zones = {
            '*': config_c,
            '*.nope.com.': config_n,
            '*.a.com.': config_a,
            '*.b.com.': config_b,
        }
        got = manager._preprocess_zones(zones, sources=[])
        self.assertEqual(
            {
                'one.a.com.': config_c,
                'two.a.com.': config_c,
                'one.b.com.': config_c,
                'two.b.com.': config_c,
                'ignored.com.': config_c,
            },
            got,
        )

    def test_preprocess_zones_dynamic_sorted(self):
        # these will be unused
        environ['YAML_TMP_DIR'] = '/tmp'
        environ['YAML_TMP_DIR2'] = '/tmp'
        manager = Manager(get_config_filename('simple.yaml'))

        mock_source = MagicMock()
        mock_source.id = 'mm'
        manager._get_sources = MagicMock()
        manager._get_sources.return_value = [mock_source]

        static = {'foo': 42}
        config = {'bar': 43, 'glob': r'*'}
        zones = {'static.com.': static, '*': config}
        mock_source.list_zones.return_value = [
            'c.com.',
            'a.com.',
            'static.com.',
            'bb.com.',
            'b.com.',
            'aa.com.',
        ]
        got = manager._preprocess_zones(zones, sources=[])
        # static zones stay first, dynamic matches are inserted in sorted
        # order whatever order the source lists them in
        self.assertEqual(
            ['static.com.', 'a.com.', 'aa.com.', 'b.com.', 'bb.com.', 'c.com.'],
            list(got.keys()),
        )
        self.assertEqual(static, got['static.com.'])
        self.assertEqual(config, got['a.com.'])

    def test_preprocess_zones_regex(self):
        # these will be unused
        environ['YAML_TMP_DIR'] = '/tmp'
        environ['YAML_TMP_DIR2'] = '/tmp'
        manager = Manager(get_config_filename('simple.yaml'))

        manager._get_sources = MagicMock()
        mock_source = MagicMock()
        mock_source.id = 'mm'
        manager._get_sources = MagicMock()
        manager._get_sources.return_value = [mock_source]

        # match things with .a.
        config_a = {'foo': 42, 'regex': r'\.a\.'}
        # match things with .b.
        config_b = {'bar': 43, 'regex': r'\.b\.'}
        zones = {'*.a.com.': config_a, '*.b.com.': config_b}
        mock_source.list_zones.side_effect = [
            [
                'one.a.com.',
                'two.a.com.',
                'one.b.com.',
                'two.b.com.',
                'ignored.com.',
            ]
        ]
        got = manager._preprocess_zones(zones, sources=[])
        self.assertEqual(2, manager._get_sources.call_count)
        self.assertEqual(1, mock_source.list_zones.call_count)
        # a will regex match .a.com., b will .b.com., ignored.com. won't match
        # anything
        self.assertEqual(
            {
                'one.a.com.': config_a,
                'two.a.com.': config_a,
                'one.b.com.': config_b,
                'two.b.com.': config_b,
            },
            got,
        )

    def test_preprocess_zones_regex_claimed(self):
        # these will be unused
        environ['YAML_TMP_DIR'] = '/tmp'
        environ['YAML_TMP_DIR2'] = '/tmp'
        manager = Manager(get_config_filename('simple.yaml'))

        manager._get_sources = MagicMock()
        mock_source = MagicMock()
        mock_source.id = 'mm'
        manager._get_sources = MagicMock()
        manager._get_sources.return_value = [mock_source]

        # match things with .a.
        config_a = {'foo': 42, 'regex': r'\.a\.'}
        # match everything
        config_b = {'bar': 43, 'regex': r'.*'}
        zones = {'*.a.com.': config_a, '*.b.com.': config_b}
        mock_source.list_zones.side_effect = [
            [
                # won't match a b/c no . before the a, will match b
                'a.com.',
                # will match a, and be claimed
                'one.a.com.',
                # will match a, and be claimed
                'two.a.com.',
                # will match b
                'one.b.com.',
                # will match b
                'two.b.com.',
                # will match b
                'ignored.com.',
            ]
        ]
        got = manager._preprocess_zones(zones, sources=[])
        self.assertEqual(2, manager._get_sources.call_count)
        self.assertEqual(1, mock_source.list_zones.call_count)
        # a will regex match .a.com., b will .b.com., ignored.com. won't match
        # anything
        self.assertEqual(
            {
                'a.com.': config_b,
                'one.a.com.': config_a,
                'two.a.com.': config_a,
                'one.b.com.': config_b,
                'two.b.com.': config_b,
                'ignored.com.': config_b,
            },
            got,
        )


class TestMainThreadExecutor(TestCase):
    def test_success(self):
        mte = MainThreadExecutor()

        future = mte.submit(self.success, 42)
        self.assertEqual(42, future.result())

        future = mte.submit(self.success, ret=43)
        self.assertEqual(43, future.result())

    def test_exception(self):
        mte = MainThreadExecutor()

        e = Exception('boom')
        future = mte.submit(self.exception, e)
        with self.assertRaises(Exception) as ctx:
            future.result()
        self.assertEqual(e, ctx.exception)

        future = mte.submit(self.exception, e=e)
        with self.assertRaises(Exception) as ctx:
            future.result()
        self.assertEqual(e, ctx.exception)

    def success(self, ret):
        return ret

    def exception(self, e):
        raise e
