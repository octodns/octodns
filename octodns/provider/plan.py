#
#
#

from collections import defaultdict
from html import escape as html_escape
from io import StringIO
from json import dumps
from logging import DEBUG, ERROR, INFO, WARNING, getLogger
from pprint import pformat
from sys import stdout


class UnsafePlan(Exception):
    pass


class RootNsChange(UnsafePlan):
    def __init__(self):
        super().__init__('Root NS record change, force required')


class TooMuchChange(UnsafePlan):
    def __init__(
        self,
        why,
        update_pcent,
        update_threshold,
        change_count,
        existing_count,
        name,
    ):
        msg = f'[{name}] {why}, {update_pcent:.2f}% is over {update_threshold:.2f}% ({change_count}/{existing_count}), force required'
        super().__init__(msg)


class DnssecDisableUnsafe(UnsafePlan):
    def __init__(
        self,
        name,
        ds=None,
        error=None,
        publisher=None,
        remover=None,
        reporter=None,
    ):
        if publisher is not None:
            target, parent = publisher
            why = f'the plan for {parent} on target {target} in this sync creates or updates DS records for it'
        elif remover is not None:
            target, parent = remover
            why = (
                f'the plan for {parent} on target {target} in this sync '
                'removes its DS records, signing must wait until the DS is '
                'gone from the parent and its TTL has expired: sync the DS '
                'removal first, then disable signing in a later sync'
            )
        elif reporter is not None:
            why = f'the provider for target {reporter} reports a DS record for it at its parent'
        elif error is not None:
            # dnspython's messages often end with a period of their own
            error = str(error).rstrip('.')
            why = f'the safety check couldn\'t look for DS records at its parent, the DS lookup failed: {error}'
        else:
            why = f'a DS lookup still finds DS records for it at its parent: {"; ".join(ds)}'
        msg = (
            f'[{name}] Stopping DNSSEC signing is unsafe, {why}. Signing must '
            'stay enabled while a DS record exists at the parent or validating '
            'resolvers will treat the zone as bogus. An empty DS lookup '
            'doesn\'t prove removal, resolvers may still have the records '
            'cached: remove the DS records at the registrar/parent, confirm '
            'they are gone '
            'there, and wait for their TTL to expire before signing stops. '
            'Pass --dnssec-force-disable (force_dnssec_disable=True) to skip '
            'these checks'
        )
        super().__init__(msg)


class Plan(object):
    log = getLogger('Plan')

    MAX_SAFE_UPDATE_PCENT = 0.3
    MAX_SAFE_DELETE_PCENT = 0.3
    MIN_EXISTING_RECORDS = 10

    def __init__(
        self,
        existing,
        desired,
        changes,
        exists,
        update_pcent_threshold=MAX_SAFE_UPDATE_PCENT,
        delete_pcent_threshold=MAX_SAFE_DELETE_PCENT,
        meta=None,
    ):
        self.existing = existing
        self.desired = desired
        # Sort changes to ensure we always have a consistent ordering for
        # things that make assumptions about that. Many providers will do their
        # own ordering to ensure things happen in a way that makes sense to
        # them and/or is as safe as possible.
        self.changes = sorted(changes)
        self.exists = exists
        self.meta = meta

        # Zone thresholds take precedence over provider
        if existing and existing.update_pcent_threshold is not None:
            self.update_pcent_threshold = existing.update_pcent_threshold
        else:
            self.update_pcent_threshold = update_pcent_threshold
        if existing and existing.delete_pcent_threshold is not None:
            self.delete_pcent_threshold = existing.delete_pcent_threshold
        else:
            self.delete_pcent_threshold = delete_pcent_threshold
        change_counts = {'Create': 0, 'Delete': 0, 'Update': 0}
        for change in changes:
            change_counts[change.__class__.__name__] += 1
        self.change_counts = change_counts

        self.log.debug('__init__: %s', self.__repr__())

    @property
    def dnssec_meta(self):
        '''
        The core DNSSEC part of this plan's meta, or None.

        Core plans DNSSEC signing operations under ``meta['dnssec']`` only
        when the desired zone configures ``dnssec.enabled``, see
        :meth:`octodns.provider.base.BaseProvider._plan_dnssec_meta`. This
        returns ``{'dnssec': self.meta['dnssec']}`` when the desired zone
        configures ``dnssec.enabled`` and the meta has DNSSEC operations, and
        None otherwise, so a provider's own meta that happens to use a
        ``dnssec`` key isn't mistaken for core's.

        Processors that build a new ``Plan``, or that would otherwise drop a
        plan without record changes, use this to keep the DNSSEC operations
        while leaving any other meta to the processor, as before.

        :rtype: dict or None
        '''
        if self.desired is None or not isinstance(
            self.desired.dnssec.get('enabled'), bool
        ):
            return None
        if not isinstance(self.meta, dict):
            return None
        dnssec = self.meta.get('dnssec')
        if not isinstance(dnssec, dict) or not dnssec.get('operations'):
            return None
        return {'dnssec': dnssec}

    @property
    def data(self):
        return {'changes': [c.data for c in self.changes], 'meta': self.meta}

    def raise_if_unsafe(self):
        if (
            self.existing
            and len(self.existing.records) >= self.MIN_EXISTING_RECORDS
        ):
            existing_record_count = len(self.existing.records)
            if existing_record_count > 0:
                update_pcent = (
                    self.change_counts['Update'] / existing_record_count
                )
                delete_pcent = (
                    self.change_counts['Delete'] / existing_record_count
                )
            else:
                update_pcent = 0
                delete_pcent = 0

            if update_pcent > self.update_pcent_threshold:
                raise TooMuchChange(
                    'Too many updates',
                    update_pcent * 100,
                    self.update_pcent_threshold * 100,
                    self.change_counts['Update'],
                    existing_record_count,
                    self.existing.decoded_name,
                )
            if delete_pcent > self.delete_pcent_threshold:
                raise TooMuchChange(
                    'Too many deletes',
                    delete_pcent * 100,
                    self.delete_pcent_threshold * 100,
                    self.change_counts['Delete'],
                    existing_record_count,
                    self.existing.decoded_name,
                )

        # If we have any changes of the root NS record for the zone it's a huge
        # deal and force should always be required for extra care
        if self.exists and any(
            c
            for c in self.changes
            if c.record and c.record._type == 'NS' and c.record.name == ''
        ):
            raise RootNsChange()

    def __repr__(self):
        creates = self.change_counts['Create']
        updates = self.change_counts['Update']
        deletes = self.change_counts['Delete']
        try:
            existing = len(self.existing.records)
        except AttributeError:
            existing = 0
        meta = self.meta is not None
        return f'Creates={creates}, Updates={updates}, Deletes={deletes}, Existing={existing}, Meta={meta}'


class _PlanOutput(object):
    def __init__(self, name):
        self.name = name


def _custom_fh(func):
    '''
    Decorator that handles output_filename for plan output classes.
    If output_filename is set, opens that file and passes it as fh.
    '''

    def wrapper(self, *args, **kwargs):
        if self.output_filename is not None:
            with open(self.output_filename, 'w') as fh:
                kwargs['fh'] = fh
                return func(self, *args, **kwargs)
        return func(self, *args, **kwargs)

    return wrapper


class _PlanFhOutput(_PlanOutput):
    '''Intermediate class for plan outputs that write to a file handle.'''

    def __init__(self, name, output_filename=None):
        super().__init__(name)
        self.output_filename = output_filename


class PlanLogger(_PlanOutput):
    def __init__(self, name, level='info'):
        super().__init__(name)
        try:
            self.level = {
                'debug': DEBUG,
                'info': INFO,
                'warn': WARNING,
                'warning': WARNING,
                'error': ERROR,
            }[level.lower()]
        except (AttributeError, KeyError):
            raise Exception(f'Unsupported level: {level}')

    def run(self, log, plans, *args, **kwargs):
        hr = '********************************************************************************\n'
        buf = StringIO()
        buf.write('\n')
        if plans:
            current_zone = None
            for target, plan in plans:
                if plan.desired.decoded_name != current_zone:
                    current_zone = plan.desired.decoded_name
                    buf.write(hr)
                    buf.write('* ')
                    buf.write(current_zone)
                    buf.write('\n')
                    buf.write(hr)

                buf.write('* ')
                buf.write(target.id)
                buf.write(' (')
                buf.write(str(target))
                buf.write(')\n*   ')

                if plan.exists is False:
                    buf.write('Create ')
                    buf.write(str(plan.desired))
                    buf.write('\n*   ')

                for change in plan.changes:
                    buf.write(change.__repr__(leader='* '))
                    buf.write('\n*   ')

                if plan.meta:
                    buf.write('Meta: \n')
                    buf.write(pformat(plan.meta, indent=2, sort_dicts=True))
                    buf.write('\n')

                buf.write('Summary: ')
                buf.write(str(plan))
                buf.write('\n')
        else:
            buf.write(hr)
            buf.write('No changes were planned\n')
        buf.write(hr)
        buf.write('\n')

        log.log(self.level, buf.getvalue())


def _value_stringifier(record, sep, escape=str):
    try:
        values = [str(v) for v in record.values]
    except AttributeError:
        values = [record.value]
    for code, gv in sorted(getattr(record, 'geo', {}).items()):
        vs = ', '.join([str(v) for v in gv.values])
        values.append(f'{code}: {vs}')
    return sep.join(escape(v) for v in values)


def _escape(text):
    # only used for text content, never attributes, so quotes can stay as-is
    return html_escape(text, quote=False)


class PlanJson(_PlanFhOutput):
    def __init__(self, name, indent=None, sort_keys=True, output_filename=None):
        super().__init__(name, output_filename=output_filename)
        self.indent = indent
        self.sort_keys = sort_keys

    @_custom_fh
    def run(self, plans, fh=stdout, *args, **kwargs):
        data = defaultdict(dict)
        for target, plan in plans:
            data[target.id][plan.desired.name] = plan.data

        fh.write(dumps(data, indent=self.indent, sort_keys=self.sort_keys))
        fh.write('\n')


class PlanMarkdown(_PlanFhOutput):
    @_custom_fh
    def run(self, plans, fh=stdout, *args, **kwargs):
        if plans:
            current_zone = None
            for target, plan in plans:
                if plan.desired.decoded_name != current_zone:
                    current_zone = plan.desired.decoded_name
                    fh.write('## ')
                    fh.write(current_zone)
                    fh.write('\n\n')

                fh.write('### ')
                fh.write(target.id)
                fh.write('\n\n')

                fh.write(
                    '| Operation | Name | Type | TTL | Value | Source |\n|--|--|--|--|--|--|\n'
                )

                if plan.exists is False:
                    fh.write('| Create | ')
                    fh.write(str(plan.desired))
                    fh.write(' | | | | |\n')

                for change in plan.changes:
                    existing = change.existing
                    new = change.new
                    record = change.record
                    fh.write('| ')
                    fh.write(change.__class__.__name__)
                    fh.write(' | ')
                    fh.write(record.name)
                    fh.write(' | ')
                    fh.write(record._type)
                    fh.write(' | ')
                    # TTL
                    if existing:
                        fh.write(str(existing.ttl))
                        fh.write(' | ')
                        fh.write(_value_stringifier(existing, '; '))
                        fh.write(' | |\n')
                        if new:
                            fh.write('| | | | ')

                    if new:
                        fh.write(str(new.ttl))
                        fh.write(' | ')
                        fh.write(_value_stringifier(new, '; '))
                        fh.write(' | ')
                        if new.source:
                            fh.write(new.source.id)
                        fh.write(' |\n')

                if plan.meta:
                    fh.write('\nMeta: ')
                    fh.write(pformat(plan.meta, indent=2, sort_dicts=True))
                    fh.write('\n')

                fh.write('\nSummary: ')
                fh.write(str(plan))
                fh.write('\n\n')
        else:
            fh.write('## No changes were planned\n')


class PlanHtml(_PlanFhOutput):
    @_custom_fh
    def run(self, plans, fh=stdout, *args, **kwargs):
        if plans:
            current_zone = None
            for target, plan in plans:
                if plan.desired.decoded_name != current_zone:
                    current_zone = plan.desired.decoded_name
                    fh.write('<h2>')
                    fh.write(_escape(current_zone))
                    fh.write('</h2>\n')

                fh.write('<h3>')
                fh.write(_escape(target.id))
                fh.write('''</h3>
<table>
  <tr>
    <th>Operation</th>
    <th>Name</th>
    <th>Type</th>
    <th>TTL</th>
    <th>Value</th>
    <th>Source</th>
  </tr>
''')

                if plan.exists is False:
                    fh.write('  <tr>\n    <td>Create</td>\n    <td colspan=5>')
                    fh.write(_escape(str(plan.desired)))
                    fh.write('</td>\n  </tr>\n')

                for change in plan.changes:
                    existing = change.existing
                    new = change.new
                    record = change.record
                    fh.write('  <tr>\n    <td>')
                    fh.write(change.__class__.__name__)
                    fh.write('</td>\n    <td>')
                    fh.write(_escape(record.name))
                    fh.write('</td>\n    <td>')
                    fh.write(record._type)
                    fh.write('</td>\n')
                    # TTL
                    if existing:
                        fh.write('    <td>')
                        fh.write(str(existing.ttl))
                        fh.write('</td>\n    <td>')
                        fh.write(_value_stringifier(existing, '<br/>', _escape))
                        fh.write('</td>\n    <td></td>\n  </tr>\n')
                        if new:
                            fh.write('  <tr>\n    <td colspan=3></td>\n')

                    if new:
                        fh.write('    <td>')
                        fh.write(str(new.ttl))
                        fh.write('</td>\n    <td>')
                        fh.write(_value_stringifier(new, '<br/>', _escape))
                        fh.write('</td>\n    <td>')
                        if new.source:
                            fh.write(_escape(new.source.id))
                        fh.write('</td>\n  </tr>\n')

                if plan.meta:
                    fh.write('  <tr>\n    <td colspan=6>Meta: ')
                    fh.write(
                        _escape(pformat(plan.meta, indent=2, sort_dicts=True))
                    )
                    fh.write('</td>\n  </tr>\n')

                fh.write('  <tr>\n    <td colspan=6>Summary: ')
                fh.write(str(plan))
                fh.write('</td>\n  </tr>\n</table>\n')
        else:
            fh.write('<b>No changes were planned</b>')
