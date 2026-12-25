#
#
#

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from fnmatch import filter as fnmatch_filter
from hashlib import sha256
from importlib import import_module
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as module_version
from json import dumps
from logging import INFO, getLogger
from re import compile as re_compile
from sys import stdout

import dns.exception

from . import __version__
from .deprecation import deprecated
from .dnssec import METHODS as DS_LOOKUP_METHODS
from .dnssec import ds_matches_key
from .dnssec import parent_ds as lookup_parent_ds
from .dnssec_verify import verify_zone
from .idna import IdnaDict, idna_decode, idna_encode
from .merge import REGISTRY as merger_registry
from .merge.base import BaseMerger
from .processor.arpa import AutoArpa
from .processor.meta import MetaProcessor
from .provider.base import BaseProvider, DnssecOperation
from .provider.plan import DnssecDisableUnsafe, Plan
from .provider.yaml import SplitYamlProvider, YamlProvider
from .record import Create, Record, Update
from .record.dnskey import parse_ds
from .record.exception import RecordException
from .record.validator import RecordValidator, ValueValidator
from .secret.environ import EnvironSecrets
from .yaml import safe_load
from .zone import Zone
from .zone.exception import ZoneException
from .zone.validator import ZoneValidator


class _AggregateTarget(object):
    id = 'aggregate'

    def __init__(self, targets):
        self.targets = targets
        self.SUPPORTS = targets[0].SUPPORTS
        for target in targets[1:]:
            self.SUPPORTS = self.SUPPORTS & target.SUPPORTS

    def supports(self, record):
        for target in self.targets:
            if not target.supports(record):
                return False
        return True

    def __getattr__(self, name):
        if name.startswith('SUPPORTS_'):
            # special case to handle any current or future SUPPORTS_* by
            # returning whether all providers support the requested
            # functionality.
            for target in self.targets:
                if not getattr(target, name):
                    return False
            return True
        klass = self.__class__.__name__
        raise AttributeError(f'{klass} object has no attribute {name}')


class MakeThreadFuture(object):
    def __init__(self, func, args, kwargs):
        self.func = func
        self.args = args
        self.kwargs = kwargs

    def result(self):
        return self.func(*self.args, **self.kwargs)


class MainThreadExecutor(object):
    '''
    Dummy executor that runs things on the main thread during the invocation
    of submit, but still returns a future object with the result. This allows
    code to be written to handle async, even in the case where we don't want to
    use multiple threads/workers and would prefer that things flow as if
    traditionally written.
    '''

    def submit(self, func, *args, **kwargs):
        return MakeThreadFuture(func, args, kwargs)


class ManagerException(Exception):
    pass


class Manager(object):
    log = getLogger('Manager')
    plan_log = getLogger('Plan')

    @classmethod
    def _plan_keyer(cls, p):
        plan = p[1]
        # A plan with only DNSSEC operations, e.g. a child zone that only
        # starts signing, keys on its zone so it still sorts ahead of its
        # parent. Everything else keeps the original keying so existing
        # plan order doesn't change.
        if not plan.changes and plan.dnssec_meta:
            return len(plan.desired.name)
        return len(plan.changes[0].record.zone.name) if plan.changes else 0

    def __init__(
        self,
        config_file,
        max_workers=None,
        include_meta=False,
        auto_arpa=False,
        enable_checksum=False,
    ):
        version = self._try_version('octodns', version=__version__)
        self.log.info(
            '__init__: config_file=%s, (octoDNS %s)', config_file, version
        )

        self._configured_sub_zones = None

        # Read our config file
        with open(config_file, 'r') as fh:
            self.config = safe_load(fh, enforce_order=False)

        zones = self.config['zones']
        self.config['zones'] = self._config_zones(zones)

        manager_config = self.config.get('manager') or {}
        self._executor = self._config_executor(manager_config, max_workers)
        self.include_meta = self._config_include_meta(
            manager_config, include_meta
        )
        self.enable_checksum = self._config_enable_checksum(
            manager_config, enable_checksum
        )
        self.dnssec_strict, self.dnssec_ds_lookup = self._config_dnssec(
            manager_config
        )

        # add our hard-coded environ handler first so that other secret
        # providers can pull in env variables w/it
        self.secret_handlers = {'env': EnvironSecrets('env')}
        secret_handlers_config = self.config.get('secret_handlers') or {}
        self.secret_handlers.update(
            self._config_secret_handlers(secret_handlers_config)
        )

        self.auto_arpa = self._config_auto_arpa(manager_config, auto_arpa)

        self.global_processors = manager_config.get('processors') or []
        self.log.info('__init__: global_processors=%s', self.global_processors)

        self.global_post_processors = (
            manager_config.get('post_processors') or []
        )
        self.log.info(
            '__init__: global_post_processors=%s', self.global_post_processors
        )

        providers_config = self.config['providers']
        self.providers = self._config_providers(providers_config)

        processors_config = self.config.get('processors') or {}
        self.processors = self._config_processors(processors_config)

        validators_config = self.config.get('validators') or {}
        self._config_validators(validators_config)
        self._configure_validators(manager_config)

        # global mergers act as the default for zones that don't specify a
        # per-zone `mergers` list; per-zone config overrides the default
        self.global_mergers = manager_config.get('mergers') or []
        self.log.info('__init__: global_mergers=%s', self.global_mergers)

        mergers_config = self.config.get('mergers') or {}
        self.mergers = self._config_mergers(mergers_config)

        if self.auto_arpa:
            self.log.info(
                '__init__: adding auto-arpa to processors and providers, prepending it to global_post_processors list'
            )
            kwargs = self.auto_arpa if isinstance(self.auto_arpa, dict) else {}
            auto_arpa = AutoArpa('auto-arpa', **kwargs)
            self.providers[auto_arpa.name] = auto_arpa
            self.processors[auto_arpa.name] = auto_arpa
            self.global_post_processors = [
                auto_arpa.name
            ] + self.global_post_processors

        if self.include_meta:
            self.log.info(
                '__init__: adding meta to processors and providers, appending it to global_post_processors list'
            )
            meta = MetaProcessor(
                'meta',
                record_name='octodns-meta',
                include_time=False,
                include_provider=True,
            )
            self.processors[meta.id] = meta
            self.global_post_processors.append(meta.id)

        plan_outputs_config = manager_config.get('plan_outputs') or {
            '_logger': {
                'class': 'octodns.provider.plan.PlanLogger',
                'level': 'info',
            }
        }
        self.plan_outputs = self._config_plan_outputs(plan_outputs_config)

    def _config_zones(self, zones):
        # record the set of configured zones we have as they are
        configured_zones = set([z.lower() for z in zones.keys()])
        # walk the configured zones
        for name in configured_zones:
            if 'xn--' not in name:
                continue
            # this is an IDNA format zone name
            decoded = idna_decode(name)
            # do we also have a config for its utf-8
            if decoded in configured_zones:
                raise ManagerException(
                    f'"{decoded}" configured both in utf-8 and idna "{name}"'
                )

        # convert the zones portion of things into an IdnaDict
        return IdnaDict(zones)

    def _config_executor(self, manager_config, max_workers=None):
        max_workers = (
            manager_config.get('max_workers') or 1
            if max_workers is None
            else max_workers
        )
        self.log.info('_config_executor: max_workers=%d', max_workers)
        if max_workers > 1:
            return ThreadPoolExecutor(max_workers=max_workers)
        return MainThreadExecutor()

    def _config_include_meta(self, manager_config, include_meta=False):
        include_meta = include_meta or manager_config.get('include_meta', False)
        self.log.info('_config_include_meta: include_meta=%s', include_meta)
        return include_meta

    def _config_enable_checksum(self, manager_config, enable_checksum=False):
        enable_checksum = enable_checksum or manager_config.get(
            'enable_checksum', False
        )
        self.log.info(
            '_config_enable_checksum: enable_checksum=%s', enable_checksum
        )
        return enable_checksum

    def _config_dnssec(self, manager_config):
        # There's deliberately no way to turn the DNSSEC guardrails off
        # entirely, strict: false only downgrades violations to warnings.
        dnssec = manager_config.get('dnssec')
        if dnssec is None:
            dnssec = {}
        if not isinstance(dnssec, dict):
            raise ManagerException(
                'Invalid manager dnssec config, must be a mapping'
            )
        unknown = sorted(set(dnssec) - {'strict', 'ds_lookup'})
        if unknown:
            raise ManagerException(
                f'Invalid manager dnssec config, unknown keys: {", ".join(unknown)}'
            )
        strict = dnssec.get('strict', True)
        if not isinstance(strict, bool):
            raise ManagerException(
                'Invalid manager dnssec config, strict must be a boolean'
            )
        ds_lookup = dnssec.get('ds_lookup', 'resolver')
        if not isinstance(ds_lookup, str) or ds_lookup not in DS_LOOKUP_METHODS:
            raise ManagerException(
                'Invalid manager dnssec config, ds_lookup must be one of: '
                f'{", ".join(sorted(DS_LOOKUP_METHODS))}'
            )
        self.log.debug(
            '_config_dnssec: strict=%s, ds_lookup=%s', strict, ds_lookup
        )
        return strict, ds_lookup

    def _config_auto_arpa(self, manager_config, auto_arpa=False):
        auto_arpa = auto_arpa or manager_config.get('auto_arpa', False)
        self.log.info('_config_auto_arpa: auto_arpa=%s', auto_arpa)
        return auto_arpa

    def _config_secret_handlers(self, secret_handlers_config):
        self.log.debug('_config_secret_handlers: configuring secret_handlers')
        secret_handlers = {}
        for sh_name, sh_config in secret_handlers_config.items():
            # Get our class and remove it from the secret handler config
            try:
                _class = sh_config.pop('class')
            except KeyError:
                self.log.exception('Invalid secret handler class')
                raise ManagerException(
                    f'Secret Handler {sh_name} is missing class, {sh_config.context}'
                )
            _class, module, version = self._get_named_class(
                'secret handler', _class, sh_config.context
            )
            kwargs = self._build_kwargs(sh_config)
            try:
                secret_handlers[sh_name] = _class(sh_name, **kwargs)
                self.log.info(
                    '__init__: secret_handler=%s (%s %s)',
                    sh_name,
                    module,
                    version,
                )
            except TypeError:
                self.log.exception('Invalid secret handler config')
                raise ManagerException(
                    f'Incorrect secret handler config for {sh_name}, {sh_config.context}'
                )

        return secret_handlers

    def _config_providers(self, providers_config):
        self.log.debug('_config_providers: configuring providers')
        providers = {}
        for provider_name, provider_config in providers_config.items():
            # Get our class and remove it from the provider_config
            try:
                _class = provider_config.pop('class')
            except KeyError:
                self.log.exception('Invalid provider class')
                raise ManagerException(
                    f'Provider {provider_name} is missing class, {provider_config.context}'
                )
            _class, module, version = self._get_named_class(
                'provider', _class, provider_config.context
            )
            kwargs = self._build_kwargs(provider_config)
            try:
                providers[provider_name] = _class(provider_name, **kwargs)
                self.log.info(
                    '__init__: provider=%s (%s %s)',
                    provider_name,
                    module,
                    version,
                )
            except TypeError:
                self.log.exception('Invalid provider config')
                raise ManagerException(
                    f'Incorrect provider config for {provider_name}, {provider_config.context}'
                )

        return providers

    def _config_processors(self, processors_config):
        processors = {}
        for processor_name, processor_config in processors_config.items():
            try:
                _class = processor_config.pop('class')
            except KeyError:
                self.log.exception('Invalid processor class')
                raise ManagerException(
                    f'Processor {processor_name} is missing class, {processor_config.context}'
                )
            _class, module, version = self._get_named_class(
                'processor', _class, processor_config.context
            )
            kwargs = self._build_kwargs(processor_config)
            try:
                processors[processor_name] = _class(processor_name, **kwargs)
                self.log.info(
                    '__init__: processor=%s (%s %s)',
                    processor_name,
                    module,
                    version,
                )
            except TypeError:
                self.log.exception('Invalid processor config')
                raise ManagerException(
                    f'Incorrect processor config for {processor_name}, {processor_config.context}'
                )
        return processors

    def _config_mergers(self, mergers_config):
        mergers = {}
        for merger_name, merger_config in mergers_config.items():
            try:
                _class = merger_config.pop('class')
            except KeyError:
                self.log.exception('Invalid merger class')
                raise ManagerException(
                    f'Merger {merger_name} is missing class, {merger_config.context}'
                )
            _class, module, version = self._get_named_class(
                'merger', _class, merger_config.context
            )
            kwargs = self._build_kwargs(merger_config)
            try:
                instance = _class(**kwargs)
            except TypeError:
                self.log.exception('Invalid merger config')
                raise ManagerException(
                    f'Incorrect merger config for {merger_name}, {merger_config.context}'
                )
            if not isinstance(instance, BaseMerger):
                raise ManagerException(
                    f'Merger {merger_name} class {_class} must subclass BaseMerger'
                )
            mergers[merger_name] = instance
            self.log.info(
                '__init__: merger=%s (%s %s)', merger_name, module, version
            )
        return mergers

    def _config_validators(self, validators_config):
        # Parses the top-level `validators:` config section, instantiates each
        # validator, and registers it into the available registry via
        # Record.register_validator. _configure_validators then decides which
        # to activate based on manager.enabled and manager.validators.
        for validator_name, validator_config in validators_config.items():
            context = getattr(validator_config, 'context', '')
            try:
                _class = validator_config.pop('class')
            except KeyError:
                self.log.exception('Invalid validator class')
                raise ManagerException(
                    f'Validator {validator_name} is missing class, {context}'
                )
            _class, module, version = self._get_named_class(
                'validator', _class, context
            )
            types = validator_config.pop('types', None)
            if isinstance(types, str):
                types = [types]
            kwargs = self._build_kwargs(validator_config)
            try:
                instance = _class(validator_name, **kwargs)
            except TypeError:
                self.log.exception('Invalid validator config')
                raise ManagerException(
                    f'Incorrect validator config for {validator_name}, {context}'
                )
            if isinstance(instance, (RecordValidator, ValueValidator)):
                # replace=True: a config validator with the same id as a
                # built-in overrides it rather than colliding.
                Record.register_validator(instance, types=types, replace=True)
            elif isinstance(instance, ZoneValidator):
                Zone.register_zone_validator(instance, replace=True)
            else:
                raise ManagerException(
                    f'Validator {validator_name} ({_class.__name__}) must extend RecordValidator, ValueValidator, or ZoneValidator'
                )
            self.log.info(
                '__init__: validator=%s (%s %s)',
                validator_name,
                module,
                version,
            )

    def _configure_validators(self, manager_config):
        validators_config = manager_config.get('validators') or {}

        enabled = validators_config.get('enabled', ('legacy',))
        if isinstance(enabled, str):
            raise ManagerException(
                f'manager.validators.enabled must be a list of set names, not a string; use [{enabled!r}] to enable a single set'
            )
        self.log.info('_configure_validators: enabling sets %s', list(enabled))
        Record.enable_validators(enabled)
        Zone.enable_zone_validators(enabled)

        # manager.validators.record.validators is canonical;
        # manager.validators.validators is the deprecated fallback.
        record_config = validators_config.get('record') or {}
        has_new = 'validators' in record_config
        has_old = 'validators' in validators_config
        if has_new and has_old:
            raise ManagerException(
                'manager.validators.record.validators and manager.validators.validators cannot both be set; remove manager.validators.validators (deprecated)'
            )
        if has_old:
            deprecated(
                'manager.validators.validators is deprecated, use manager.validators.record.validators instead. Will be removed in 2.0',
                stacklevel=4,
            )
        add_config = record_config.get(
            'validators', validators_config.get('validators') or {}
        )
        add_key = (
            'validators.record.validators'
            if has_new
            else 'validators.validators'
        )
        for record_type, names in add_config.items():
            types = None if record_type == '*' else [record_type]
            for name in names:
                try:
                    Record.enable_validator(name, types=types)
                except RecordException:
                    raise ManagerException(
                        f'Unknown validator "{name}" in manager.{add_key}["{record_type}"]'
                    )
                self.log.info(
                    '_configure_validators: enabled validator "%s" for "%s"',
                    name,
                    record_type,
                )

        # manager.validators.record.disable_validators is canonical;
        # manager.validators.disable_validators is the deprecated fallback.
        has_new_dis = 'disable_validators' in record_config
        has_old_dis = 'disable_validators' in validators_config
        if has_new_dis and has_old_dis:
            raise ManagerException(
                'manager.validators.record.disable_validators and '
                'manager.validators.disable_validators cannot both be set; '
                'remove manager.validators.disable_validators (deprecated)'
            )
        if has_old_dis:
            deprecated(
                'manager.validators.disable_validators is deprecated, use manager.validators.record.disable_validators instead. Will be removed in 2.0',
                stacklevel=4,
            )
        disable_config = record_config.get(
            'disable_validators',
            validators_config.get('disable_validators') or {},
        )
        for record_type, ids in disable_config.items():
            types = None if record_type == '*' else [record_type]
            for validator_id in ids:
                try:
                    removed = Record.disable_validator(
                        validator_id, types=types
                    )
                except RecordException as e:
                    raise ManagerException(str(e)) from e
                if removed == 0:
                    self.log.warning(
                        '_configure_validators: no validator with id "%s" registered for "%s"',
                        validator_id,
                        record_type,
                    )
                else:
                    self.log.info(
                        '_configure_validators: disabled validator "%s" for "%s"',
                        validator_id,
                        record_type,
                    )

        zone_config = validators_config.get('zone') or {}
        for name in zone_config.get('validators') or []:
            try:
                Zone.enable_zone_validator(name)
            except ZoneException:
                raise ManagerException(
                    f'Unknown zone validator "{name}" in manager.validators.zone.validators'
                )
            self.log.info(
                '_configure_validators: enabled zone validator "%s"', name
            )

        for validator_id in zone_config.get('disable_validators') or []:
            try:
                removed = Zone.disable_zone_validator(validator_id)
            except ZoneException as e:
                raise ManagerException(str(e)) from e
            if not removed:
                self.log.warning(
                    '_configure_validators: no zone validator with id "%s" active',
                    validator_id,
                )
            else:
                self.log.info(
                    '_configure_validators: disabled zone validator "%s"',
                    validator_id,
                )

    def _config_plan_outputs(self, plan_outputs_config):
        plan_outputs = {}
        for plan_output_name, plan_output_config in plan_outputs_config.items():
            context = getattr(plan_output_config, 'context', '')
            try:
                _class = plan_output_config.pop('class')
            except KeyError:
                self.log.exception('Invalid plan_output class')
                raise ManagerException(
                    f'plan_output {plan_output_name} is missing class, {context}'
                )
            _class, module, version = self._get_named_class(
                'plan_output', _class, context
            )
            kwargs = self._build_kwargs(plan_output_config)
            try:
                plan_outputs[plan_output_name] = _class(
                    plan_output_name, **kwargs
                )
                # Don't print out version info for the default output
                if plan_output_name != '_logger':
                    self.log.info(
                        '__init__: plan_output=%s (%s %s)',
                        plan_output_name,
                        module,
                        version,
                    )
            except TypeError:
                self.log.exception('Invalid plan_output config')
                raise ManagerException(
                    f'Incorrect plan_output config for {plan_output_name}, {context}'
                )

        return plan_outputs

    def _try_version(self, module_name, module=None, version=None):
        try:
            # Always try and use the official lookup first
            return module_version(module_name)
        except PackageNotFoundError:
            pass
        # If we were passed a version that's next in line
        if version is not None:
            return version
        # finally try and import the module and see if it has a __VERSION__
        if module is None:
            module = import_module(module_name)
        # TODO: remove the __VERSION__ fallback eventually?
        return getattr(
            module, '__version__', getattr(module, '__VERSION__', None)
        )

    def _import_module(self, module_name):
        current = module_name
        _next = current.rsplit('.', 1)[0]
        module = import_module(current)
        version = self._try_version(current, module=module)
        # If we didn't find a version in the specific module we're importing,
        # we'll try walking up the hierarchy, as long as there is one (`.`),
        # looking for it.
        while version is None and current != _next:
            current = _next
            _next = current.rsplit('.', 1)[0]
            version = self._try_version(current)
        return module, version or 'n/a'

    def _get_named_class(self, _type, _class, context):
        try:
            module_name, class_name = _class.rsplit('.', 1)
            module, version = self._import_module(module_name)
        except (ImportError, ValueError):
            self.log.exception(
                '_get_{}_class: Unable to import module %s', _class
            )
            raise ManagerException(
                f'Unknown {_type} class: {_class}, {context}'
            )

        try:
            return getattr(module, class_name), module_name, version
        except AttributeError:
            self.log.exception(
                '_get_named_class: Unable to get class %s from module %s',
                class_name,
                module,
            )
            raise ManagerException(
                f'Unknown {_type} class: {_class}, {context}'
            )

    def _build_kwargs(self, source):
        # Build up the arguments we need to pass to the provider
        kwargs = {}
        for k, v in source.items():
            if isinstance(v, dict):
                v = self._build_kwargs(v)
            elif isinstance(v, str):
                if '/' in v:
                    handler, name = v.split('/', 1)
                    try:
                        handler = self.secret_handlers[handler]
                    except KeyError:
                        # we don't have a matching handler, but don't want to
                        # make that an error b/c config values will often
                        # contain /. We don't want to print the values in case
                        # they're sensitive so just provide the key, and even
                        # that only at debug level.
                        self.log.debug(
                            '_build_kwargs: failed to find handler for key "%s"',
                            k,
                        )
                    else:
                        v = handler.fetch(name, source)

            kwargs[k] = v

        return kwargs

    def configured_sub_zones(self, zone_name):
        '''
        Accepts either UTF-8 or IDNA encoded zone name and returns the list of
        any configured sub-zones in IDNA form. E.g. for the following

        Configured zones:
          - some.com.
          - other.some.com.
          - deep.thing.some.com.

        It would return
          - other
          - deep.thing

        '''
        if self._configured_sub_zones is None:
            # First time through we compute all the sub-zones

            configured_sub_zones = IdnaDict()

            # Get a list of all of our zone names. Sort them from shortest to
            # longest so that parents will always come before their subzones
            zones = sorted(
                self.config['zones'].keys(), key=lambda z: len(z), reverse=True
            )
            zones = deque(zones)
            # Until we're done processing zones
            while zones:
                # Grab the one we'lre going to work on now
                zone = zones.pop()
                dotted = f'.{zone}'
                trimmer = len(dotted)
                subs = set()
                # look at all the zone names that come after it
                for candidate in zones:
                    # If they end with this zone's dotted name, it's a sub
                    if candidate.endswith(dotted):
                        # We want subs to exclude the zone portion
                        subs.add(candidate[:-trimmer])

                configured_sub_zones[zone] = subs

            self._configured_sub_zones = configured_sub_zones

        return self._configured_sub_zones.get(zone_name, set())

    def _populate_and_plan(
        self,
        zone_name,
        processors,
        sources,
        targets,
        desired=None,
        lenient=False,
    ):
        zone = self.get_zone(zone_name)
        self.log.debug(
            'sync:   populating, zone=%s, lenient=%s',
            zone.decoded_name,
            lenient,
        )

        if desired:
            # This is an alias zone, rather than populate it we'll copy the
            # records over from `desired`.
            for _, records in desired._records.items():
                for record in records:
                    zone.add_record(record.copy(zone=zone), lenient=lenient)
        else:
            for source in sources:
                try:
                    source.populate(zone, lenient=lenient)
                except TypeError as e:
                    if "unexpected keyword argument 'lenient'" not in str(e):
                        raise
                    deprecated(
                        f'`populate` method does not support the `lenient` param, fallback is DEPRECATED. Will be removed in 2.0. Class {source.__class__.__name__}',
                        stacklevel=99,
                    )
                    self.log.warning(
                        'provider %s does not accept lenient param',
                        source.__class__.__name__,
                    )
                    source.populate(zone)

        for processor in processors:
            try:
                zone = processor.process_source_zone(
                    zone, sources=sources, lenient=lenient
                )
            except TypeError as e:
                if "unexpected keyword argument 'lenient'" not in str(e):
                    raise
                deprecated(
                    f'`process_source_zone` method does not support the `lenient` param, fallback is DEPRECATED. Will be removed in 2.0. Class {processor.__class__.__name__}',
                    stacklevel=99,
                )
                self.log.warning(
                    'processor %s does not accept lenient param',
                    processor.__class__.__name__,
                )
                zone = processor.process_source_zone(zone, sources=sources)

        zone.validate(lenient=lenient)

        self.log.debug('sync:   planning, zone=%s', zone.decoded_name)
        plans = []

        for target in targets:
            try:
                plan = target.plan(zone, processors=processors, lenient=lenient)
            except TypeError as e:
                e_str = str(e)
                if "keyword argument 'lenient'" in e_str:
                    deprecated(
                        f'`plan` method does not support the `lenient` param, fallback is DEPRECATED. Will be removed in 2.0. Class {target.__class__.__name__}',
                        stacklevel=99,
                    )
                    self.log.warning(
                        'provider.plan %s does not accept lenient param',
                        target.__class__.__name__,
                    )
                    try:
                        plan = target.plan(zone, processors=processors)
                    except TypeError as e2:
                        if "keyword argument 'processors'" not in str(e2):
                            raise
                        deprecated(
                            f'`plan` method does not support the `processors` param, fallback is DEPRECATED. Will be removed in 2.0. Class {target.__class__.__name__}',
                            stacklevel=99,
                        )
                        self.log.warning(
                            'provider.plan %s does not accept processors param',
                            target.__class__.__name__,
                        )
                        plan = target.plan(zone)
                elif "keyword argument 'processors'" in e_str:
                    deprecated(
                        f'`plan` method does not support the `processors` param, fallback is DEPRECATED. Will be removed in 2.0. Class {target.__class__.__name__}',
                        stacklevel=99,
                    )
                    self.log.warning(
                        'provider.plan %s does not accept processors param',
                        target.__class__.__name__,
                    )
                    plan = target.plan(zone)
                else:
                    raise

            for processor in processors:
                try:
                    plan = processor.process_plan(
                        plan, sources=sources, target=target, lenient=lenient
                    )
                except TypeError as e:
                    if "unexpected keyword argument 'lenient'" not in str(e):
                        raise
                    deprecated(
                        f'`process_plan` method does not support the `lenient` param, fallback is DEPRECATED. Will be removed in 2.0. Class {processor.__class__.__name__}',
                        stacklevel=99,
                    )
                    self.log.warning(
                        'processor %s does not accept lenient param',
                        processor.__class__.__name__,
                    )
                    plan = processor.process_plan(
                        plan, sources=sources, target=target
                    )
            if plan:
                plans.append((target, plan))

        # Return the zone as it's the desired state
        return plans, zone

    def _get_sources(self, decoded_zone_name, config, eligible_sources):
        try:
            sources = config['sources'] or []
        except KeyError:
            raise ManagerException(
                f'Zone {decoded_zone_name} is missing sources'
            )

        if eligible_sources and not [
            s for s in sources if s in eligible_sources
        ]:
            return None

        self.log.info('_get_sources:     sources=%s', sources)

        try:
            # rather than using a list comprehension, we break this loop
            # out so that the `except` block below can reference the
            # `source`
            collected = []
            for source in sources:
                collected.append(self.providers[source])
            sources = collected
        except KeyError:
            raise ManagerException(
                f'Zone {decoded_zone_name}, unknown source: {source}'
            )

        return sources

    def _get_processors(self, decoded_zone_name, config):
        # Build list of processor names
        processors = (
            self.global_processors
            + (config.get('processors') or [])
            + self.global_post_processors
        )

        # Translate processor names to processor objects
        try:
            collected = []
            for processor in processors:
                collected.append(self.processors[processor])
            processors = collected
        except KeyError:
            raise ManagerException(
                f'Zone {decoded_zone_name}, unknown processor: {processor}'
            )

        return processors

    def _preprocess_zones(self, zones, eligible_sources=None, sources=None):
        '''
        This may modify the passed in zone object, it should be ignored after
        the call and the zones returned from this function should be used
        instead.
        '''

        source_zones = {}

        # list since we'll be modifying zones in the loop
        for name, config in list(zones.items()):
            if name[0] != '*':
                # this isn't a dynamic zone config, move along
                continue

            # it's dynamic, get a list of zone names from the configured sources
            found_sources = sources or self._get_sources(
                name, config, eligible_sources
            )
            self.log.info(
                '_preprocess_zones: dynamic zone=%s, sources=%s',
                name,
                list(s.id for s in found_sources),
            )
            candidates = set()
            for source in found_sources:
                if source.id not in source_zones:
                    if not hasattr(source, 'list_zones'):
                        raise ManagerException(
                            f'dynamic zone={name} includes a source, {source.id}, that does not support `list_zones`'
                        )
                    # get this source's zones
                    listed_zones = set(source.list_zones())
                    # cache them
                    source_zones[source.id] = listed_zones
                    self.log.debug(
                        '_preprocess_zones: source=%s, list_zones=%s',
                        source.id,
                        listed_zones,
                    )
                # add this source's zones to the candidates
                candidates |= source_zones[source.id]

            self.log.debug(
                '_preprocess_zones: name=%s, candidates=%s', name, candidates
            )

            # remove any zones that are already configured, either explicitly or
            # from a previous dyanmic config
            candidates -= set(zones.keys())

            if glob := config.pop('glob', None):
                self.log.debug(
                    '_preprocess_zones: name=%s, glob=%s', name, glob
                )
                candidates = set(fnmatch_filter(candidates, glob))
            elif regex := config.pop('regex', None):
                self.log.debug(
                    '_preprocess_zones: name=%s, regex=%s', name, regex
                )
                regex = re_compile(regex)
                self.log.debug(
                    '_preprocess_zones: name=%s, compiled=%s', name, regex
                )
                candidates = set(z for z in candidates if regex.search(z))
            else:
                # old-style wildcard that uses everything
                self.log.debug(
                    '_preprocess_zones: name=%s, old semantics, catch all', name
                )

            self.log.debug(
                '_preprocess_zones: name=%s, matches=%s', name, candidates
            )

            # sorted so dynamic zones are inserted, and thus planned, in a
            # consistent order from run to run
            for match in sorted(candidates):
                zones[match] = config

            # remove the dynamic config element so we don't try and populate it
            del zones[name]

        return zones

    def sync(
        self,
        eligible_zones=[],
        eligible_sources=[],
        eligible_targets=[],
        dry_run=True,
        force=False,
        plan_output_fh=stdout,
        checksum=None,
        force_dnssec_disable=False,
    ):
        self.log.info(
            'sync: eligible_zones=%s, eligible_targets=%s, dry_run=%s, force=%s, plan_output_fh=%s, checksum=%s',
            eligible_zones,
            eligible_targets,
            dry_run,
            force,
            getattr(plan_output_fh, 'name', plan_output_fh.__class__.__name__),
            checksum,
        )
        self.log.debug('sync: force_dnssec_disable=%s', force_dnssec_disable)

        zones = self.config['zones']

        zones = self._preprocess_zones(zones, eligible_sources)

        if eligible_zones:
            zones = IdnaDict({n: zones.get(n) for n in eligible_zones})

        includes_arpa = any(e.endswith('arpa.') for e in zones.keys())
        if self.auto_arpa and includes_arpa:
            # it's not safe to mess with auto_arpa when we don't have a complete
            # picture of records, so if any filtering is happening while arpa
            # zones are in play we need to abort
            if any(e.endswith('arpa.') for e in eligible_zones):
                raise ManagerException(
                    'ARPA zones cannot be synced during partial runs when auto_arpa is enabled'
                )
            if eligible_sources:
                raise ManagerException(
                    'eligible_sources is incompatible with auto_arpa'
                )
            if eligible_targets:
                raise ManagerException(
                    'eligible_targets is incompatible with auto_arpa'
                )

        aliased_zones = {}
        # the eligible targets of each zone that is planned, or None when the
        # zone was skipped for having no eligible sources or targets
        zone_targets = {}
        delayed_arpa = []
        futures = []

        for zone_name, config in zones.items():
            if config is None:
                raise ManagerException(
                    f'Requested zone "{zone_name}" not found in config'
                )
            decoded_zone_name = idna_decode(zone_name)
            self.log.info('sync:   zone=%s', decoded_zone_name)
            if 'alias' in config:
                source_zone = config['alias']

                # Check that the source zone is defined.
                if source_zone not in self.config['zones']:
                    msg = f'Invalid alias zone {decoded_zone_name}: source zone {idna_decode(source_zone)} does not exist'
                    self.log.error(msg)
                    raise ManagerException(msg)

                # Check that the source zone is not an alias zone itself.
                if 'alias' in self.config['zones'][source_zone]:
                    msg = f'Invalid alias zone {decoded_zone_name}: source zone {idna_decode(source_zone)} is an alias zone'
                    self.log.error(msg)
                    raise ManagerException(msg)

                aliased_zones[zone_name] = source_zone
                continue

            lenient = config.get('lenient', False)

            sources = self._get_sources(
                decoded_zone_name, config, eligible_sources
            )

            try:
                targets = config['targets'] or []
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name} is missing targets'
                )

            processors = self._get_processors(decoded_zone_name, config)
            self.log.info('sync:     processors=%s', [p.id for p in processors])

            if not sources:
                self.log.info('sync:   no eligible sources, skipping')
                zone_targets[zone_name] = None
                continue

            if eligible_targets:
                targets = [t for t in targets if t in eligible_targets]

            if not targets:
                # Don't bother planning (and more importantly populating) zones
                # when we don't have any eligible targets, waste of
                # time/resources
                self.log.info('sync:   no eligible targets, skipping')
                zone_targets[zone_name] = None
                continue

            # Only zones that take part in this run are checked, but against
            # all of their configured targets, not just the eligible ones, so
            # that a partial run can't sign with one target while another
            # serves the zone unsigned. Alias zones (skipped above) are covered
            # by their source zone's check since they share its targets and
            # dnssec config and can't be synced without it.
            self._dnssec_guardrails(zone_name, config)

            self.log.info('sync:     targets=%s', targets)

            try:
                trgs = []
                for target in targets:
                    trg = self.providers[target]
                    if not isinstance(trg, BaseProvider):
                        raise ManagerException(
                            f'{trg} - "{target}" does not support targeting'
                        )
                    trgs.append(trg)
                targets = trgs
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name}, unknown ' f'target: {target}'
                )
            zone_targets[zone_name] = targets

            kwargs = {
                'zone_name': zone_name,
                'processors': processors,
                'sources': sources,
                'targets': targets,
                'lenient': lenient,
            }

            if self.auto_arpa and zone_name.endswith('arpa.'):
                delayed_arpa.append(kwargs)
            else:
                futures.append(
                    self._executor.submit(self._populate_and_plan, **kwargs)
                )

        # Wait on all results and unpack/flatten the plans and store the
        # desired states in case we need them below
        plans = []
        desired = {}
        for future in futures:
            ps, d = future.result()
            desired[d.name] = d
            for plan in ps:
                plans.append(plan)

        # Populate aliases zones.
        futures = []
        for zone_name, zone_source in aliased_zones.items():
            if (
                zone_source in zone_targets
                and zone_targets[zone_source] is None
            ):
                # the source zone was skipped, skip its aliases too
                self.log.info(
                    'sync:   alias zone=%s, source zone skipped, skipping',
                    idna_decode(zone_name),
                )
                continue
            try:
                desired_config = desired[zone_source]
            except KeyError:
                raise ManagerException(
                    f'Zone {idna_decode(zone_name)} cannot be synced without zone {zone_source} sinced it is aliased'
                )
            futures.append(
                self._executor.submit(
                    self._populate_and_plan,
                    zone_name,
                    processors,
                    [],
                    zone_targets[zone_source],
                    desired=desired_config,
                    lenient=lenient,
                )
            )

        # Wait on results and unpack/flatten the plans, ignore the desired here
        # as these are aliased zones
        plans += [p for f in futures for p in f.result()[0]]

        if delayed_arpa:
            # if delaying arpa all of the non-arpa zones have been processed now
            # so it's time to plan them
            self.log.info(
                'sync: processing %d delayed arpa zones', len(delayed_arpa)
            )
            # populate and plan them
            futures = [
                self._executor.submit(self._populate_and_plan, **kwargs)
                for kwargs in delayed_arpa
            ]
            # wait on the results and unpack/flatten the plans
            plans += [p for f in futures for p in f.result()[0]]

        # Best effort sort plans children first so that we create/update
        # children zones before parents which should allow us to more safely
        # extract things into sub-zones. Combining a child back into a parent
        # can't really be done all that safely in general so we'll optimize for
        # this direction.
        plans.sort(key=self._plan_keyer, reverse=True)

        for output in self.plan_outputs.values():
            output.run(plans=plans, log=self.plan_log, fh=plan_output_fh)

        computed_checksum = None
        if plans and self.enable_checksum:
            data = [
                {
                    'zone': plan.desired.name,
                    'target': target.id,
                    'plan': plan.data,
                }
                for target, plan in plans
            ]
            data = dumps(data)
            csum = sha256()
            csum.update(data.encode('utf-8'))
            computed_checksum = csum.hexdigest()
            checksum_log = getLogger('Checksum')
            checksum_log.setLevel(INFO)
            checksum_log.info('checksum=%s', computed_checksum)

        if not force:
            self.log.debug('sync:   checking safety')
            for target, plan in plans:
                plan.raise_if_unsafe()

        # Deliberately independent of force, stopping DNSSEC signing has its
        # own override
        self._dnssec_check_disables(plans, force_dnssec_disable)

        if dry_run and not checksum:
            return 0
        elif computed_checksum and computed_checksum != checksum:
            raise ManagerException(
                f'checksum={checksum} does not match computed={computed_checksum}'
            )

        total_changes = 0
        self.log.debug('sync:   applying')
        zones = self.config['zones']
        for target, plan in plans:
            zone_name = plan.existing.decoded_name
            if zones[zone_name].get('always-dry-run', False):
                self.log.info(
                    'sync: zone=%s skipping always-dry-run', zone_name
                )
                continue
            total_changes += target.apply(plan)

        self.log.info('sync:   %d total changes', total_changes)
        return total_changes

    def compare(self, a, b, zone):
        '''
        Compare zone data between 2 sources.

        Note: only things supported by both sources will be considered
        '''
        self.log.info('compare: a=%s, b=%s, zone=%s', a, b, zone)

        try:
            a = [self.providers[source] for source in a]
            b = [self.providers[source] for source in b]
        except KeyError as e:
            raise ManagerException(f'Unknown source: {e.args[0]}')

        za = self.get_zone(zone)
        for source in a:
            source.populate(za)
        za.validate()

        zb = self.get_zone(zone)
        for source in b:
            source.populate(zb)
        zb.validate()

        return zb.changes(za, _AggregateTarget(a + b))

    def dump(
        self,
        zone,
        output_dir,
        sources,
        lenient=False,
        split=False,
        output_provider=None,
    ):
        '''
        Dump zone data from the specified source
        '''
        self.log.info(
            'dump: zone=%s, output_dir=%s, output_provider=%s, lenient=%s, split=%s, sources=%s',
            zone,
            output_dir,
            output_provider,
            lenient,
            split,
            sources,
        )

        try:
            sources = [self.providers[s] for s in sources]
        except KeyError as e:
            raise ManagerException(f'Unknown source: {e.args[0]}')

        if output_provider:
            self.log.info(
                'dump: using specified output_provider=%s', output_provider
            )
            try:
                target = self.providers[output_provider]
            except KeyError as e:
                raise ManagerException(f'Unknown output_provider: {e.args[0]}')
            # The chosen output provider has to support a directory property so
            # that we can tell it where the user has requested the dumped files
            # to reside.
            if not hasattr(target, 'directory'):
                msg = f'output_provider={output_provider}, does not support directory property'
                raise ManagerException(msg)
            if target.directory != output_dir:
                # If the requested target doesn't match what's configured in
                # the chosen provider then we'll need to set it. Before doing
                # that we make a copy of the provider so that it can remain
                # unchanged and potentially be used as a source, e.g. copying
                # from one yaml to another
                if not hasattr(target, 'copy'):
                    msg = f'output_provider={output_provider}, does not support copy method'
                    raise ManagerException(msg)
                target = target.copy()
                self.log.info(
                    'dump: setting directory of output_provider copy to %s',
                    output_dir,
                )
                target.directory = output_dir
        else:
            self.log.info('dump: using custom YamlProvider')
            clz = YamlProvider
            if split:
                clz = SplitYamlProvider
            target = clz('dump', output_dir)

        zones = self.config['zones']
        zones = self._preprocess_zones(zones, sources=sources)

        if '*' in zone:
            # we want to do everything
            zones = zones.items()
        else:
            # we want to do a specific zone
            try:
                zones = [(zone, zones[zone])]
            except KeyError:
                raise ManagerException(
                    f'Requested zone "{zone}" not found in config'
                )

        for zone_name, config in zones:
            decoded_zone_name = idna_decode(zone_name)
            self.log.info('dump:   zone=%s', decoded_zone_name)

            processors = self._get_processors(decoded_zone_name, config)
            self.log.info('dump:     processors=%s', [p.id for p in processors])

            zone = self.get_zone(zone_name)
            for source in sources:
                source.populate(zone, lenient=lenient)

            # Apply processors
            for processor in processors:
                try:
                    zone = processor.process_source_zone(
                        zone, sources=sources, lenient=lenient
                    )
                except TypeError as e:
                    if "unexpected keyword argument 'lenient'" not in str(e):
                        raise
                    deprecated(
                        f'`process_source_zone` method does not support the `lenient` param, fallback is DEPRECATED. Will be removed in 2.0. Class {processor.__class__.__name__}',
                        stacklevel=99,
                    )
                    self.log.warning(
                        'processor %s does not accept lenient param',
                        processor.__class__.__name__,
                    )
                    zone = processor.process_source_zone(zone, sources=sources)

            zone.validate(lenient=lenient)

            # dump is a record export, DNSSEC signing intent isn't something
            # the output provider should act on (or reject), drop it
            zone.dnssec = {}

            plan = target.plan(zone)
            if plan is None:
                plan = Plan(zone, zone, [], False)
            target.apply(plan)

    def validate_configs(self, lenient=False):
        # TODO: this code can probably be shared with stuff in sync

        zones = self.config['zones']
        zones = self._preprocess_zones(zones)

        for zone_name, config in zones.items():
            decoded_zone_name = idna_decode(zone_name)
            zone = self.get_zone(zone_name)

            source_zone = config.get('alias')
            if source_zone:
                if source_zone not in self.config['zones']:
                    self.log.exception('Invalid alias zone')
                    raise ManagerException(
                        f'Invalid alias zone {decoded_zone_name}: source zone {source_zone} does not exist'
                    )

                if 'alias' in self.config['zones'][source_zone]:
                    self.log.exception('Invalid alias zone')
                    raise ManagerException(
                        f'Invalid alias zone {decoded_zone_name}: source zone {source_zone} is an alias zone'
                    )

                # this is just here to satisfy coverage, see
                # https://github.com/nedbat/coveragepy/issues/198
                source_zone = source_zone
                continue

            # Alias zones (skipped above) are covered by their source zone's
            # check since they share its targets and dnssec config.
            self._dnssec_guardrails(zone_name, config)

            try:
                sources = config['sources']
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name} is missing sources'
                )

            try:
                # rather than using a list comprehension, we break this
                # loop out so that the `except` block below can reference
                # the `source`
                collected = []
                for source in sources:
                    collected.append(self.providers[source])
                sources = collected
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name}, unknown source: ' + source
                )

            zone_lenient = lenient or config.get('lenient', False)
            for source in sources:
                if isinstance(source, YamlProvider):
                    source.populate(zone, lenient=zone_lenient)

            # only YamlProvider sources are populated above, with any other
            # source the zone is incomplete and validators that report absent
            # records can't be run
            partial = any(not isinstance(s, YamlProvider) for s in sources)
            zone.validate(lenient=zone_lenient, partial=partial)

            # check that processors are in order if any are specified
            processors = config.get('processors') or []
            try:
                # same as above, but for processors this time
                for processor in processors:
                    collected.append(self.processors[processor])
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name}, unknown processor: {processor}'
                )

    def _dnssec_ds_change(self, plans, zone_name):
        '''
        Find a plan in the batch that changes ``zone_name``'s DS records in
        its parent, either publishing them (a create or update) or removing
        them (a delete). The batch can hold plans for many zones, DS changes
        for any other zone are ignored.

        A plan that publishes ``zone_name``'s DS records is preferred over one
        that removes them.

        :param plans: The (target, plan) pairs being synced.
        :type plans: list[tuple]
        :param zone_name: The child zone's (IDNA encoded) name.
        :type zone_name: str

        :return: The (target, plan, publishes) of the first plan that
                 publishes DS records for ``zone_name``, ``publishes`` True, or
                 failing that of the first plan that removes them,
                 ``publishes`` False, None if there isn't one.
        :rtype: tuple or None
        '''
        remover = None
        for target, plan in plans:
            for change in plan.changes:
                record = change.record
                if record._type != 'DS' or record.fqdn != zone_name:
                    continue
                if isinstance(change, (Create, Update)):
                    return target, plan, True
                if remover is None:
                    remover = (target, plan, False)
        return remover

    def _dnssec_check_disables(self, plans, force_dnssec_disable=False):
        '''
        Refuse plans that stop DNSSEC signing while the zone's parent may
        still have DS records for it.

        Stopping signing while a DS record exists at the parent makes the
        zone bogus to validating resolvers. Only plans whose
        :attr:`Plan.dnssec_meta <octodns.provider.plan.Plan.dnssec_meta>`
        operations include :attr:`DnssecOperation.STOP_SIGNING <octodns.provider.base.DnssecOperation.STOP_SIGNING>` are
        checked, enabling and DS withdrawal requests never are. For each zone that stops signing,
        before any plan applies:

        - Any plan in the batch that creates or updates the zone's DS records
          is refused.
        - Any plan in the batch that deletes the zone's DS records is
          refused. Child zones' plans apply before their parents', so
          signing would stop before the DS is removed, and without waiting
          for its TTL to expire. The DS removal has to be synced first and
          signing disabled in a later sync.
        - A plan whose observed state reports ``parent_ds_seen`` True, the
          provider's own view that the parent publishes a DS for the zone,
          is refused, without a DNS query. The default
          :meth:`BaseProvider._dnssec_operations` doesn't plan
          :attr:`DnssecOperation.STOP_SIGNING <octodns.provider.base.DnssecOperation.STOP_SIGNING>` while it's True, it
          holds the disable with a warning instead, so this only refuses a
          provider whose own override plans it.
        - Otherwise one live DS lookup, :func:`octodns.dnssec.parent_ds`
          with the ``manager.dnssec.ds_lookup`` method, is made, shared
          across the zone's targets. A failed lookup, or one that finds DS
          records, is refused. A "no DS" answer from the child side
          of the delegation, e.g. a server authoritative for the zone with
          split DNS, counts as a failed lookup, as does an NXDOMAIN from the
          public parent with ``ds_lookup: authoritative``, e.g. a zone whose
          parent only exists in internal DNS.

        These are safety checks with a limited view. A negative lookup is one
        resolver's view of the parent, or with ``ds_lookup: authoritative``
        the parent's servers' current answer, it doesn't prove resolvers no
        longer have the DS records cached. The operator must still confirm
        removal at the parent and let the old DS TTL expire before signing
        stops.

        :param plans: The (target, plan) pairs being synced.
        :type plans: list[tuple]
        :param force_dnssec_disable: Skip all of these checks, logging a
                                     warning for each plan that stops
                                     signing.
        :type force_dnssec_disable: bool

        :raises DnssecDisableUnsafe: When a zone that stops signing has its
                                     DS records published or removed in the
                                     same sync, a provider reports DS
                                     records at its parent, or the lookup
                                     finds, or fails to rule out, DS records
                                     there.
        '''
        stopping = []
        for target, plan in plans:
            # only core's DNSSEC operations, a provider's own meta is never
            # checked
            dnssec_meta = plan.dnssec_meta
            if not dnssec_meta:
                continue
            dnssec = dnssec_meta['dnssec']
            operations = dnssec['operations']
            if (
                not isinstance(operations, list)
                or DnssecOperation.STOP_SIGNING not in operations
            ):
                continue

            if force_dnssec_disable:
                self.log.warning(
                    '_dnssec_check_disables: zone=%s, target=%s, stopping DNSSEC signing without the DS safety checks, force_dnssec_disable is set',
                    plan.desired.decoded_name,
                    target.id,
                )
                continue
            state = dnssec.get('state')
            parent_ds_seen = (
                isinstance(state, dict) and state.get('parent_ds_seen') is True
            )
            stopping.append((target, plan, parent_ds_seen))

        checked = set()
        for _, plan, _ in stopping:
            zone_name = plan.desired.name
            if zone_name in checked:
                # already checked and found safe, an unsafe result would
                # have raised
                continue
            checked.add(zone_name)
            decoded_zone_name = idna_decode(zone_name)

            ds_change = self._dnssec_ds_change(plans, zone_name)
            if ds_change:
                ds_target, ds_plan, publishes = ds_change
                changer = (ds_target.id, ds_plan.desired.decoded_name)
                if publishes:
                    raise DnssecDisableUnsafe(
                        decoded_zone_name, publisher=changer
                    )
                raise DnssecDisableUnsafe(decoded_zone_name, remover=changer)

            # the providers' own view, checked across all of the zone's
            # targets before making the live query
            for target, other, parent_ds_seen in stopping:
                if other.desired.name == zone_name and parent_ds_seen:
                    raise DnssecDisableUnsafe(
                        decoded_zone_name, reporter=target.id
                    )

            try:
                ds = lookup_parent_ds(zone_name, self.dnssec_ds_lookup)
            except dns.exception.DNSException as e:
                raise DnssecDisableUnsafe(decoded_zone_name, error=e)
            if ds:
                raise DnssecDisableUnsafe(decoded_zone_name, ds=ds)

    def _zone_dnssec_config(self, zone_name, zone_config):
        '''
        Resolve and validate a zone's `dnssec` config.

        Alias zones follow their source zone's setting and can't set their
        own; a missing source is treated as unset here since sync and
        validate_configs raise their own errors for bad aliases. Errors name
        the zone the config came from, the alias's source zone when it's an
        alias.

        `dnssec.targets` scopes `dnssec.enabled` to the listed targets, which
        must all be targets of the zone (the source zone's for an alias).

        :return: The validated `dnssec` mapping or None if it isn't set.
        '''
        dnssec_config = zone_config
        alias = zone_config.get('alias')
        if alias:
            if 'dnssec' in zone_config:
                raise ManagerException(
                    f'Invalid dnssec config for zone {zone_name}, alias zones follow their source zone and cannot set dnssec'
                )
            dnssec_config = self.config['zones'].get(alias) or {}
            zone_name = alias
        dnssec = dnssec_config.get('dnssec')
        if dnssec is not None:
            if not isinstance(dnssec, dict):
                raise ManagerException(
                    f'Invalid dnssec config for zone {zone_name}, must be a mapping'
                )
            unknown = sorted(set(dnssec) - {'enabled', 'targets'})
            if unknown:
                raise ManagerException(
                    f'Invalid dnssec config for zone {zone_name}, unknown keys: {", ".join(unknown)}'
                )
            if 'enabled' in dnssec and not isinstance(dnssec['enabled'], bool):
                raise ManagerException(
                    f'Invalid dnssec config for zone {zone_name}, enabled must be a boolean'
                )
            if 'targets' in dnssec:
                self._zone_dnssec_targets(zone_name, dnssec, dnssec_config)
        return dnssec

    def _zone_dnssec_targets(self, zone_name, dnssec, zone_config):
        '''
        Validate a zone's `dnssec.targets` list.

        :param zone_name: The zone's name.
        :param dnssec: The zone's `dnssec` mapping, which has `targets`.
        :param zone_config: The config the `dnssec` mapping came from, the
                            source zone's for an alias.
        '''
        targets = dnssec['targets']
        if (
            not isinstance(targets, list)
            or not targets
            or not all(isinstance(t, str) for t in targets)
        ):
            raise ManagerException(
                f'Invalid dnssec config for zone {zone_name}, targets must be a non-empty list of strings'
            )
        duplicates = sorted({t for t in targets if targets.count(t) > 1})
        if duplicates:
            raise ManagerException(
                f'Invalid dnssec config for zone {zone_name}, duplicate targets: {", ".join(duplicates)}'
            )
        if 'enabled' not in dnssec:
            raise ManagerException(
                f'Invalid dnssec config for zone {zone_name}, targets requires enabled'
            )
        configured = zone_config.get('targets') or []
        missing = [t for t in targets if t not in configured]
        if missing:
            raise ManagerException(
                f'Invalid dnssec config for zone {zone_name}, targets that aren\'t targets of the zone: {", ".join(missing)}'
            )

    def _dnssec_active_targets(self, zone_name, targets, dnssec):
        '''
        Filter a zone's configured targets down to those its `dnssec` setting
        applies to.

        With a `dnssec.targets` list only the listed targets are active, the
        others are left alone, records only. Without one every configured
        target is active. DNSSEC guardrail logic must go through this rather
        than assuming configured targets are active.

        A target left out of `dnssec.targets` is left out of the signing
        checks, that every active target must sign and that at most one may,
        and is never asked for its DNSSEC state, whether it signs or not.
        It's still covered by the unknown-target check. It must not serve the
        zone's delegation, i.e. be one of the nameservers the parent's NS
        records point at, while a DS is published for the zone, or
        validating resolvers that reach it will treat the zone as bogus.
        octoDNS can't verify this, it's up to the operator.

        :param zone_name: The zone's name.
        :param targets: The zone's configured target provider objects.
        :param dnssec: The zone's validated `dnssec` mapping.
        :return: The targets the zone's `dnssec` setting applies to.
        '''
        listed = dnssec.get('targets')
        if listed is None:
            return targets
        return [t for t in targets if t.id in listed]

    def _dnssec_guardrails(self, zone_name, zone_config):
        '''
        Check a zone's active targets for DNSSEC configurations that would
        break validation.

        A resolver that gets an unsigned answer from one nameserver while a DS
        exists at the parent treats the zone as bogus, so every active target
        must sign. Two targets signing with unrelated keys fail validation as
        well, and multi-signer configuration isn't supported yet, so at most
        one active target may sign. See :meth:`_dnssec_active_targets` for
        which targets are active. Targets left out of `dnssec.targets` are
        left out of the signing checks and never asked for their DNSSEC
        state. They must not serve the zone's delegation while a DS is
        published, which octoDNS can't verify.

        Whenever the zone's resolved `dnssec.enabled` is set, True or False,
        every configured target, active or not, must be a known provider. An
        unknown one always raises a ManagerException, whatever
        `manager.dnssec.strict` says.

        The signing checks only apply when `dnssec.enabled` is True.
        Violations raise a ManagerException when `manager.dnssec.strict` is
        True (the default) and are logged as warnings otherwise.

        :param zone_name: The zone's name.
        :param zone_config: The zone's config; alias zones are checked against
                            their source zone's targets.
        '''
        dnssec = self._zone_dnssec_config(zone_name, zone_config)

        if not dnssec or dnssec.get('enabled') is None:
            return

        decoded_zone_name = idna_decode(zone_name)
        targets_config = zone_config
        alias = zone_config.get('alias')
        if alias:
            targets_config = self.config['zones'].get(alias) or {}
        # This check applies whenever `enabled` is set, False included: every
        # configured target must resolve. Sync only reports unknown targets
        # that are eligible for the run, and a partial run must not change
        # signing, in either direction, while part of the zone's
        # configuration is unknown.
        targets = []
        for name in targets_config.get('targets') or []:
            try:
                targets.append(self.providers[name])
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name}, unknown target: {name}'
                )

        # The rest only applies to a zone that's being signed
        if dnssec['enabled'] is not True:
            return

        targets = self._dnssec_active_targets(zone_name, targets, dnssec)

        unsigned = []
        signing = []
        for target in targets:
            if getattr(target, 'SUPPORTS_DNSSEC', False):
                signing.append(target.id)
            else:
                unsigned.append(target.id)

        violations = []
        if unsigned:
            violations.append(
                f'Zone {decoded_zone_name} has dnssec enabled, but targets cannot sign it: {", ".join(unsigned)}; every active target must sign a DNSSEC-enabled zone'
            )
        if len(signing) > 1:
            violations.append(
                f'Zone {decoded_zone_name} has dnssec enabled with multiple signing targets: {", ".join(signing)}; multi-signer DNSSEC is not yet supported'
            )

        if not violations:
            return
        if self.dnssec_strict:
            raise ManagerException('; '.join(violations))
        for violation in violations:
            self.log.warning(violation)

    def dnssec_details(
        self, eligible_zones=None, check_parent=False, verify=False
    ):
        '''
        Report the DNSSEC state, keys and DS records of zones at their signing
        targets.

        This is a read-only reporting call: nothing is planned or applied and
        no source is populated.

        Zones are selected after dynamic zone expansion, done afresh for each
        call on a copy of the zones config, which is left unchanged. With
        ``eligible_zones`` each named zone is reported, whether or not it
        configures ``dnssec``. Without it every zone whose resolved
        ``dnssec.enabled`` is True is, in name order. Alias zones follow their
        source zone's ``dnssec`` config and targets.

        A zone's signing targets are those in its ``dnssec.targets`` when set,
        otherwise all of its targets, keeping only targets with
        ``SUPPORTS_DNSSEC``. Others are skipped.

        Each zone's entry is a dict with:

        - **enabled**: The zone's resolved ``dnssec.enabled``, None if it isn't
          set.
        - **targets**: A dict, in the zone's configured target order, of
          target id to a dict with:

          - **state**: The target's observed state, see
            :meth:`octodns.provider.base.BaseProvider._dnssec_state`, with
            defaults filled in. None when ``error`` is set.
          - **keys**: The target's keys, see
            :meth:`octodns.provider.base.BaseProvider.dnssec_keys`, each with
            an added **parent_ds**: the entries of the zone's ``parent_ds``
            that refer to the key, None when the zone's ``parent_ds`` is. For
            a key with a ``dnskey`` those of any digest type
            :meth:`octodns.record.dnskey.DnskeyValue.matches_ds` can verify,
            for a key without one, reported only by its DS records, those
            equal to one of its ``ds``. Empty when ``error`` is set.
          - **error**: Why getting the target's state or keys failed, a str,
            None when it didn't. The failure is logged as a warning and the
            report carries on with the other targets.

          Empty when the zone has no signing targets.
        - **parent_ds**: The DS records a live lookup found for the zone at
          its parent, a list of :class:`octodns.record.ds.DsValue`, empty if
          none were found. None when ``check_parent`` is False or the lookup
          failed. The records are parsed leniently, see
          :func:`octodns.record.dnskey.parse_ds`.
        - **parent_ds_error**: Why the lookup failed, a str, otherwise None.
          A DS record in the answer that can't be parsed at all fails the
          lookup, the message names the record.
        - **parent_ds_method**: How the lookup was made, the
          ``manager.dnssec.ds_lookup`` setting, ``resolver`` or
          ``authoritative``. None when ``check_parent`` is False.
        - **parent_ds_unmatched**: The entries of ``parent_ds`` that verifiably
          refer to none of the keys in ``targets``, None when ``parent_ds``
          is.
        - **parent_ds_unverified**: The entries of ``parent_ds`` that refer to
          none of the keys in ``targets`` but couldn't be fully checked: those
          with the key tag and algorithm of a key and a digest type that
          can't be verified, see
          :meth:`octodns.record.dnskey.DnskeyValue.matches_ds`, or, for a key
          without a ``dnskey``, a digest type it has no DS for, and all of
          them when a target has an ``error``, since its keys aren't known. None when ``parent_ds`` is.
        - **parent_zone**: The IDNA encoded name of the zone the DS records
          are published in: the closest enclosing zone in the config, after
          dynamic zone expansion, when there is one, otherwise the zone's
          immediate parent, ``.`` for a top-level domain.
        - **parent_zone_configured**: Whether ``parent_zone`` is a zone in
          the config, a bool.
        - **checks**: With ``verify``, the live checks of the zone's
          delegation, nameservers, keys and signatures, see
          :func:`octodns.dnssec_verify.verify_zone`, otherwise None.
        - **verdict**: With ``verify``, the checks' verdict, see
          :func:`octodns.dnssec_verify.verify_zone`, otherwise None.

        The lookup, :func:`octodns.dnssec.parent_ds`, is one resolver's view
        of the parent and may come from its cache, or with ``ds_lookup:
        authoritative`` the current answer of the parent's authoritative
        servers. A "no DS" answer from the child side of the delegation, e.g.
        a server authoritative for the zone with split DNS, is a failed
        lookup, reported in ``parent_ds_error``, and so is an NXDOMAIN from
        the public parent with ``ds_lookup: authoritative``.

        Errors from a target's state or keys, e.g. an invalid state or keys
        or a provider API error, don't raise, they're reported in the
        target's ``error``.

        :param eligible_zones: The names of the zones to report, all
                               DNSSEC-enabled zones when empty or None.
        :type eligible_zones: list[str] or None
        :param check_parent: Look up each zone's DS records at its parent.
        :type check_parent: bool
        :param verify: Check each zone with live DNS queries, see
                       :func:`octodns.dnssec_verify.verify_zone`. Implies
                       ``check_parent``.
        :type verify: bool

        :return: The IDNA encoded zone name to the zone's entry, see above.
        :rtype: dict

        :raises ManagerException: If a named zone isn't configured, an alias
                                  zone's source is missing or is an alias, a
                                  target is unknown, or a zone's ``dnssec``
                                  config is invalid.
        '''
        self.log.info(
            'dnssec_details: eligible_zones=%s, check_parent=%s, verify=%s',
            eligible_zones,
            check_parent,
            verify,
        )
        check_parent = check_parent or verify

        # Expand dynamic zones on a copy, _preprocess_zones rewrites what it's
        # given and the manager's config must keep its dynamic entries so
        # later calls see the sources' current zones
        zones_config = self.config['zones']
        zones = self._preprocess_zones(deepcopy(zones_config))

        # get_zone, its sub-zones, and alias and dnssec lookups read the
        # manager's config, they see the expanded zones for the duration of
        # the report, then the config and sub-zone cache are put back
        configured_sub_zones = self._configured_sub_zones
        self.config['zones'] = zones
        self._configured_sub_zones = None
        try:
            selected = {}
            if eligible_zones:
                for name in eligible_zones:
                    config = zones.get(name)
                    if config is None:
                        raise ManagerException(
                            f'Requested zone "{name}" not found in config'
                        )
                    selected[idna_encode(name)] = config
            else:
                for name in sorted(zones.keys()):
                    config = zones[name]
                    dnssec = self._zone_dnssec_config(name, config)
                    if dnssec and dnssec.get('enabled') is True:
                        selected[name] = config

            details = {}
            for zone_name, config in selected.items():
                details[zone_name] = self._dnssec_zone_details(
                    zone_name, config, check_parent
                )
                if verify:
                    self._dnssec_verify(zone_name, details[zone_name])
            return details
        finally:
            self.config['zones'] = zones_config
            self._configured_sub_zones = configured_sub_zones

    def _dnssec_zone_details(self, zone_name, config, check_parent):
        '''
        Build one zone's entry for :meth:`dnssec_details`.

        :param zone_name: The zone's (IDNA encoded) name.
        :param config: The zone's config.
        :param check_parent: Look up the zone's DS records at its parent.
        :return: The zone's entry, see :meth:`dnssec_details`.
        '''
        decoded_zone_name = idna_decode(zone_name)
        targets_config = config
        alias = config.get('alias')
        if alias:
            if alias not in self.config['zones']:
                raise ManagerException(
                    f'Invalid alias zone {decoded_zone_name}: source zone {idna_decode(alias)} does not exist'
                )
            targets_config = self.config['zones'][alias]
            if 'alias' in targets_config:
                raise ManagerException(
                    f'Invalid alias zone {decoded_zone_name}: source zone {idna_decode(alias)} is an alias zone'
                )

        dnssec = self._zone_dnssec_config(zone_name, config) or {}

        targets = []
        for name in targets_config.get('targets') or []:
            try:
                targets.append(self.providers[name])
            except KeyError:
                raise ManagerException(
                    f'Zone {decoded_zone_name}, unknown target: {name}'
                )
        targets = self._dnssec_active_targets(zone_name, targets, dnssec)

        zone = self.get_zone(zone_name)
        target_details = {}
        for target in targets:
            if not getattr(target, 'SUPPORTS_DNSSEC', False):
                self.log.info(
                    'dnssec_details: zone=%s, target=%s, skipping, no DNSSEC support',
                    decoded_zone_name,
                    target.id,
                )
                continue
            try:
                state = target._dnssec_normalize_state(
                    zone, target._dnssec_state(zone)
                )
                # copies, with the parent's DS records that refer to each key
                # added below
                keys = [
                    {**key, 'parent_ds': None}
                    for key in target.dnssec_keys(zone)
                ]
            except Exception as e:
                # one target's failure doesn't stop the report for the others
                error = str(e) or e.__class__.__name__
                self.log.warning(
                    'dnssec_details: zone=%s, target=%s, unable to get DNSSEC details: %s',
                    decoded_zone_name,
                    target.id,
                    error,
                )
                target_details[target.id] = {
                    'state': None,
                    'keys': [],
                    'error': error,
                }
                continue
            target_details[target.id] = {
                'state': state,
                'keys': keys,
                'error': None,
            }

        parent_ds = None
        parent_ds_error = None
        parent_ds_unmatched = None
        parent_ds_unverified = None
        parent_ds_method = None
        if check_parent:
            parent_ds_method = self.dnssec_ds_lookup
            try:
                found = lookup_parent_ds(zone_name, self.dnssec_ds_lookup)
            except dns.exception.DNSException as e:
                parent_ds_error = str(e)
            else:
                # lenient, the parent's records are what they are, only one
                # that can't be parsed at all fails the lookup
                try:
                    parent_ds = [parse_ds(ds, strict=False) for ds in found]
                except ValueError as e:
                    parent_ds_error = f'unparseable DS at the parent: {e}'
            if parent_ds is not None:
                parent_ds_unmatched = []
                parent_ds_unverified = []
                keys = [
                    key
                    for target in target_details.values()
                    for key in target['keys']
                ]
                for key in keys:
                    key['parent_ds'] = []
                # a target whose keys couldn't be had may hold the key a DS
                # refers to, nothing is known to match none of the keys then
                complete = not any(
                    target['error'] for target in target_details.values()
                )
                for ds in parent_ds:
                    matched = False
                    # a DS whose digest type can't be checked still matches
                    # no key with another key tag or algorithm
                    verifiable = complete
                    for key in keys:
                        match = ds_matches_key(zone_name, key, ds)
                        if match is None:
                            verifiable = False
                        elif match:
                            key['parent_ds'].append(ds)
                            matched = True
                    if matched:
                        continue
                    if verifiable:
                        parent_ds_unmatched.append(ds)
                    else:
                        parent_ds_unverified.append(ds)

        parent_zone, parent_zone_configured = self._dnssec_parent_zone(
            zone_name
        )

        return {
            'enabled': dnssec.get('enabled'),
            'targets': target_details,
            'parent_ds': parent_ds,
            'parent_ds_error': parent_ds_error,
            'parent_ds_method': parent_ds_method,
            'parent_ds_unmatched': parent_ds_unmatched,
            'parent_ds_unverified': parent_ds_unverified,
            'parent_zone': parent_zone,
            'parent_zone_configured': parent_zone_configured,
            'checks': None,
            'verdict': None,
        }

    def _dnssec_verify(self, zone_name, details):
        '''
        Add the live checks and verdict to a zone's :meth:`dnssec_details`
        entry, with the provider's keys and state when every target's are
        known. When any target's couldn't be read the checks give no change
        to make and nothing new to publish.
        '''
        targets = details['targets'].values()
        unreadable = [
            target_id
            for target_id, target in details['targets'].items()
            if target['error']
        ]
        keys = None
        signing = None
        in_progress = None
        ds_blocker = None
        if targets and not unreadable:
            keys = [key for target in targets for key in target['keys']]
            signing = self._dnssec_any(targets, 'signing')
            in_progress = self._dnssec_any(targets, 'in_progress')
            # what holds the DS records back in the records output, so the
            # checks agree with it
            ds_blocker = next(
                (
                    blocker
                    for blocker in (
                        BaseProvider.dnssec_ds_blocker(target['state'])
                        for target in targets
                    )
                    if blocker
                ),
                None,
            )
        details['checks'], details['verdict'] = verify_zone(
            zone_name,
            method=self.dnssec_ds_lookup,
            keys=keys,
            parent_ds=details['parent_ds'],
            parent_ds_error=details['parent_ds_error'],
            signing=signing,
            enabled=details['enabled'],
            configured=True,
            in_progress=in_progress,
            ds_blocker=ds_blocker,
            unreadable=unreadable or None,
        )

    @staticmethod
    def _dnssec_any(targets, field):
        '''
        True when any target's state has ``field`` True, False when they all
        have it False, None otherwise.
        '''
        values = [target['state'][field] for target in targets]
        if True in values:
            return True
        if all(value is False for value in values):
            return False
        return None

    def _dnssec_parent_zone(self, zone_name):
        '''
        Find the zone a zone's DS records are published in, see
        ``parent_zone`` in :meth:`dnssec_details`.

        :param zone_name: The zone's (IDNA encoded) name, a configured zone.
        :return: The parent zone's IDNA encoded name and whether it's a
                 configured zone.
        :rtype: tuple[str, bool]
        '''
        labels = zone_name[:-1].split('.')
        # walk up from the immediate parent, the first configured zone that
        # has this one as a sub-zone is the closest enclosing one
        for i in range(1, len(labels)):
            parent = '.'.join(labels[i:]) + '.'
            if '.'.join(labels[:i]) in self.configured_sub_zones(parent):
                return parent, True
        return '.'.join(labels[1:]) + '.', False

    def get_zone(self, zone_name):
        if not zone_name[-1] == '.':
            raise ManagerException(
                f'Invalid zone name {idna_decode(zone_name)}, missing ending dot'
            )

        zone = self.config['zones'].get(zone_name)
        if zone is not None:
            sub_zones = self.configured_sub_zones(zone_name)
            update_pcent_threshold = zone.get("update_pcent_threshold", None)
            delete_pcent_threshold = zone.get("delete_pcent_threshold", None)
            ignore_subzone_adds = zone.get("ignore_subzone_adds", False)
            context = getattr(zone, 'context', None)
            # Per-zone validator config (e.g. `disable_validators`, additive
            # to the global `manager.validators` config) is interpreted by
            # Zone itself, which raises ZoneException for invalid entries
            # (e.g. attempting to disable a bridge validator).
            validators = zone.get('validators')
            # Effective merger ids: the per-zone `mergers` list overrides the
            # manager-wide global default. Each id is a built-in (like `caa`/
            # `txt`) or a manager-configured merger. Resolve each id to an
            # instance, preferring manager-configured mergers over the
            # built-in ones registered in the module-level registry.
            merger_ids = zone.get('mergers', self.global_mergers)
            mergers = []
            for merger_id in merger_ids:
                merger = self.mergers.get(merger_id)
                if merger is None:
                    merger = merger_registry.mergers.get(merger_id)
                if merger is None:
                    raise ManagerException(
                        f'Unknown merger "{merger_id}" for zone {zone_name}'
                    )
                mergers.append(merger)

            dnssec = self._zone_dnssec_config(zone_name, zone)

            return Zone(
                idna_encode(zone_name),
                sub_zones,
                update_pcent_threshold,
                delete_pcent_threshold,
                ignore_subzone_adds=ignore_subzone_adds,
                context=context,
                validators=validators,
                mergers=mergers,
                dnssec=dnssec,
            )

        raise ManagerException(f'Unknown zone name {idna_decode(zone_name)}')
