#!/usr/bin/env python
'''
Octo-DNS DNSSEC Reporter
'''

from io import StringIO
from json import dumps
from logging import WARNING
from sys import exit, stdout
from textwrap import wrap

from natsort import natsort_keygen

from octodns.cmds.args import ArgumentParser
from octodns.dnssec import key_ds_blocker
from octodns.idna import idna_decode
from octodns.manager import Manager
from octodns.provider.base import BaseProvider
from octodns.record.ds import DsValue
from octodns.yaml import safe_dump

# the order octodns.yaml loads and dumps a zone file's records in
_natural = natsort_keygen()


def _no_keys_note(state):
    # a target that's signing without reporting keys may never report any,
    # some providers don't expose them
    if state['signing']:
        return (
            'No keys reported, the provider may not expose them: take the '
            'zone\'s DS record from its console'
        )
    return 'No keys reported yet'


def _yes_no(value):
    if value is None:
        return 'unknown'
    return 'yes' if value else 'no'


def _ds(ds):
    return {**ds, 'rdata': ds.to_rdata_text()}


def _ds_list(values):
    if values is None:
        return None
    return [_ds(ds) for ds in values]


def _parent_marker(key, ds):
    if key['parent_ds'] is None:
        # the parent wasn't checked, or the lookup failed
        return None
    if ds in key['parent_ds']:
        return 'published at parent'
    return 'not published at parent'


def publish_blocker(state, key, ds):
    '''
    The first reason not to publish one of a key's DS records at the parent,
    None when there's none. The target's state comes first, see
    :meth:`octodns.provider.base.BaseProvider.dnssec_ds_blocker`, then the
    key's, then the DS's digest type: only SHA-256 and SHA-384, see
    :attr:`octodns.record.dnskey.DnskeyValue.DS_DIGEST_TYPES`, are suitable,
    e.g. SHA-1 must not be used for a DS, see RFC 8624 section 3.3.

    :param state: The target's normalized DNSSEC state.
    :param key: The key's entry.
    :param ds: The DS record, one of the key's ``ds``.
    :rtype: str or None
    '''
    blocker = BaseProvider.dnssec_ds_blocker(state)
    if blocker:
        return f'don\'t publish, {blocker}'
    return key_ds_blocker(key, ds)


def _printable(line):
    # wrapping turns ASCII whitespace into spaces, anything else that isn't
    # printable, e.g. a Unicode line separator in an error message, is
    # escaped so it can't end a YAML comment or upset a terminal
    return ''.join(c if c.isprintable() else f'\\u{ord(c):04x}' for c in line)


def _comment(text):
    return [
        f'# {_printable(line)}'
        for line in wrap(text, 78, break_long_words=False)
    ]


def _wrap(text, indent, hanging=2):
    lines = wrap(
        text,
        80,
        initial_indent=' ' * indent,
        subsequent_indent=' ' * (indent + hanging),
        break_long_words=False,
        break_on_hyphens=False,
    )
    return [_printable(line) for line in lines]


# how each check status is labelled and counted, most severe first
_STATUS_LABELS = {
    'problem': ('Problem', 'problem', 'problems'),
    'warning': ('Warning', 'warning', 'warnings'),
    'skipped': ('Skipped', 'skipped', 'skipped'),
    'info': ('Info', 'info', 'info'),
    'ok': ('Passed', 'passed', 'passed'),
}


def _checks_text(zone):
    '''
    A zone's verdict and checks, see :func:`to_text`.
    '''
    lines = _wrap(f'Verdict: {zone["verdict"]["summary"]}', 2, 4)
    counts = []
    for status, (_, singular, plural) in _STATUS_LABELS.items():
        count = sum(1 for c in zone['checks'] if c['status'] == status)
        if count:
            counts.append(f'{count} {singular if count == 1 else plural}')
    lines.append(f'  Checks: {", ".join(counts)}')
    passed = []
    for check in zone['checks']:
        if check['status'] == 'ok':
            passed.append(check)
            continue
        label = _STATUS_LABELS[check['status']][0]
        lines.extend(_wrap(f'{label}: {check["summary"]}', 4, 4))
        if check['detail']:
            lines.extend(_wrap(check['detail'], 6, 0))
    if passed:
        lines.append('    Passed:')
        for check in passed:
            lines.extend(_wrap(check['summary'], 6))
    return lines


def _parent_lookup(zone):
    if zone['parent_ds_error']:
        return f'Parent DS lookup failed: {zone["parent_ds_error"]}'
    found = f'Parent DS lookup found {len(zone["parent_ds"])} DS record(s), '
    if zone['parent_ds_method'] == 'authoritative':
        return found + 'from the parent\'s authoritative servers'
    return found + 'one resolver\'s view, it may be cached'


def to_json(details):
    '''
    Convert :meth:`octodns.manager.Manager.dnssec_details` output to plain
    types, DNSKEY and DS values become dicts with their RDATA text added, a
    key's ``dnskey`` stays None when the provider only reported its DS
    records.
    '''
    ret = {}
    for zone_name, zone in details.items():
        targets = {}
        for target_id, target in zone['targets'].items():
            keys = []
            for key in target['keys']:
                dnskey = key['dnskey']
                if dnskey is not None:
                    dnskey = {**dnskey, 'rdata': dnskey.to_rdata_text()}
                keys.append(
                    {
                        **key,
                        'dnskey': dnskey,
                        'ds': _ds_list(key['ds']),
                        'parent_ds': _ds_list(key['parent_ds']),
                    }
                )
            targets[target_id] = {
                'state': target['state'],
                'keys': keys,
                'error': target['error'],
            }
        ret[zone_name] = {
            **zone,
            'targets': targets,
            'parent_ds': _ds_list(zone['parent_ds']),
            'parent_ds_unmatched': _ds_list(zone['parent_ds_unmatched']),
            'parent_ds_unverified': _ds_list(zone['parent_ds_unverified']),
        }
    return ret


def _unverified(zone, verify):
    # the parent's DS records that can't be checked against the provider's
    # keys, under --verify less those the served keys link to one of them
    linked = zone['verdict']['linked_ds'] if verify else {}
    return [
        ds
        for ds in zone['parent_ds_unverified'] or []
        if ds.to_rdata_text() not in linked
    ]


def _linked(zone, verify, key):
    # the parent's DS records the served keys link to one of the provider's
    # keys, under --verify, those linked to this key, by its DS records
    linked = zone['verdict']['linked_ds'] if verify else {}
    texts = {ds.to_rdata_text() for ds in key['ds']}
    return [
        ds
        for ds in zone['parent_ds_unverified'] or []
        if texts & set(linked.get(ds.to_rdata_text(), ()))
    ]


def _unverified_title(verify):
    if verify:
        return 'Parent DS records that can\'t be checked against these keys:'
    return (
        'Parent DS records that can\'t be checked against these keys from '
        'the provider\'s data alone:'
    )


def to_text(details, check_parent, verify=False):
    '''
    Render :meth:`octodns.manager.Manager.dnssec_details` output as text.
    With ``verify`` each zone's verdict and checks come right after its
    header, the problems, warnings and other findings with their details,
    then the summaries of those that passed.
    '''
    lines = []
    for zone_name, zone in details.items():
        decoded = idna_decode(zone_name)
        header = f'Zone {zone_name}'
        if decoded != zone_name:
            header += f' ({decoded})'
        lines.append(header)
        if verify:
            lines.extend(_checks_text(zone))
        enabled = zone['enabled']
        enabled = 'not set' if enabled is None else str(enabled).lower()
        lines.append(f'  dnssec.enabled: {enabled}')

        if check_parent:
            lines.append(f'  {_parent_lookup(zone)}')

        if not zone['targets']:
            lines.append('  No signing targets')
        for target_id, target in zone['targets'].items():
            state = target['state']
            lines.append(f'  Target {target_id}')
            if target['error'] is not None:
                lines.append(
                    f'    Unable to get its DNSSEC details: {target["error"]}'
                )
                continue
            lines.append(f'    Signing: {_yes_no(state["signing"])}')
            lines.append(f'    In progress: {_yes_no(state["in_progress"])}')
            lines.append(
                '    DS withdrawal requested: '
                f'{_yes_no(state["ds_withdrawal_requested"])}'
            )
            # None only means the provider doesn't report it
            parent_ds_seen = state['parent_ds_seen']
            if parent_ds_seen is None:
                parent_ds_seen = f'not reported by {target_id}'
            else:
                parent_ds_seen = _yes_no(parent_ds_seen)
            lines.append(
                f'    Parent DS seen by the provider: {parent_ds_seen}'
            )
            lines.append(
                f'    Can stop signing: {_yes_no(state["can_stop_signing"])}'
            )
            if state['provider_state'] is not None:
                lines.append(f'    Provider state: {state["provider_state"]}')
            if not target['keys']:
                lines.append(f'    {_no_keys_note(state)}')
            for key in target['keys']:
                dnskey = key['dnskey']
                key_state = (
                    f'state {key["state"]}'
                    if key['state']
                    else f'state not reported by {target_id}'
                )
                lines.append(
                    f'    Key {key["role"]}, key tag {key["key_tag"]}, '
                    f'algorithm {key["algorithm"]}, {key_state}'
                )
                if dnskey is None:
                    lines.append('      DNSKEY not available from the provider')
                else:
                    lines.append(f'      DNSKEY {dnskey.to_rdata_text()}')
                for ds in key['ds']:
                    line = f'      {zone_name} IN DS {ds.to_rdata_text()}'
                    blocker = publish_blocker(state, key, ds)
                    comment = [
                        c for c in (_parent_marker(key, ds), blocker) if c
                    ]
                    if comment:
                        line += f' ; {"; ".join(comment)}'
                    lines.append(line)
                # the parent's DS records for the key that aren't shown
                # above, other digest types or a key without computed DS
                for ds in (key['parent_ds'] or []) + _linked(zone, verify, key):
                    if ds not in key['ds']:
                        lines.append(
                            f'      {zone_name} IN DS {ds.to_rdata_text()} '
                            '; at parent'
                        )

        unmatched = zone['parent_ds_unmatched']
        if unmatched:
            lines.append('  Parent DS records matching none of these keys:')
            for ds in unmatched:
                lines.append(f'    {zone_name} IN DS {ds.to_rdata_text()}')
        unverified = _unverified(zone, verify)
        if unverified:
            lines.append(f'  {_unverified_title(verify)}')
            for ds in unverified:
                lines.append(f'    {zone_name} IN DS {ds.to_rdata_text()}')
        lines.append('')

    lines.append(
        'Publish a DS record at the parent only when its target is signing '
        'the zone, its key is active, and only that target\'s provider\'s '
        'nameservers are in the zone\'s delegation, since every nameserver '
        'there has to serve the signed zone.'
    )
    if not check_parent and not verify:
        lines.append(
            'The parent and the served zone weren\'t checked: add '
            '--check-parent to look up each zone\'s DS records at its parent, '
            'or --verify to also check its delegation, nameservers, keys and '
            'signatures with live DNS queries.'
        )
    return '\n'.join(lines) + '\n'


def _zone_records(zone_name, zone, check_parent, verify=False):
    '''
    One zone's fragment for :func:`to_records`, its record's name, the
    decoded name relative to its parent zone, and its lines.
    '''
    parent = zone['parent_zone']
    if parent == '.':
        name = zone_name[:-1]
    else:
        name = zone_name[: -len(parent) - 1]
    name = idna_decode(name)

    decoded = idna_decode(zone_name)
    header = f'DS records for {zone_name}'
    if decoded != zone_name:
        header += f' ({decoded})'
    lines = _comment(header)
    if verify:
        lines.extend(_comment(f'Verdict: {zone["verdict"]["summary"]}'))
        for check in zone['checks']:
            if check['status'] in ('problem', 'warning'):
                label = _STATUS_LABELS[check['status']][0]
                lines.extend(_comment(f'{label}: {check["summary"]}'))

    # the DS records to publish, by target, and every other one's reason
    publish = []
    emitted = []
    sources = {}
    notes = []
    held = []
    if not zone['targets']:
        notes.append('No signing targets.')
    for target_id, target in zone['targets'].items():
        # with several targets each held back DS names its own
        where = f', target {target_id}' if len(zone['targets']) > 1 else ''
        if target['error'] is not None:
            notes.append(
                f'Target {target_id}: unable to get its DNSSEC details: '
                f'{target["error"]}'
            )
            continue
        if not target['keys']:
            note = _no_keys_note(target['state'])
            notes.append(f'Target {target_id}: {note[0].lower()}{note[1:]}.')
        for key in target['keys']:
            for ds in key['ds']:
                blocker = publish_blocker(target['state'], key, ds)
                publishable = (
                    zone['verdict']['publishable_ds'] if verify else None
                )
                if (
                    not blocker
                    and publishable is not None
                    and ds.to_rdata_text() not in publishable
                ):
                    # under --verify only DS records it verified, or that are
                    # at the parent already, are emitted
                    reason = zone['verdict']['held_ds'].get(ds.to_rdata_text())
                    blocker = (
                        f'--verify found it {reason}'
                        if reason
                        else (
                            '--verify found it can\'t be published yet, see '
                            'the checks above'
                            if zone['verdict']['ds_checked']
                            else '--verify couldn\'t check it'
                        )
                    )
                if (
                    not blocker
                    and verify
                    and zone['verdict']['publish_ds'] is False
                ):
                    blocker = (
                        '--verify says not to publish a DS record yet, see '
                        'the verdict above'
                    )
                if blocker:
                    # a DS record isn't split over lines
                    held.append(
                        f'# not included{where}: {ds.to_rdata_text()} '
                        f'{blocker}'
                    )
                    continue
                tags = sources.setdefault(target_id, [])
                if key['key_tag'] not in tags:
                    tags.append(key['key_tag'])
                # several targets may share a key, its DS goes in once
                if ds not in emitted:
                    emitted.append(ds)
                    publish.append((key, ds))

    # under --verify with DS records at the parent the record is its
    # complete DS RRset: what's there, after the next step of the change
    # --verify gives, else as it is
    planned = None
    pending = []
    if verify and zone['parent_ds']:
        verdict = zone['verdict']
        parent_texts = [ds.to_rdata_text() for ds in zone['parent_ds']]
        texts = verdict['planned_ds']
        if texts is None:
            texts = parent_texts
            notes.append(
                'Under --verify this record is the parent\'s complete DS '
                'RRset as it is, --verify gives no change to make now.'
            )
        else:
            notes.append(
                'Under --verify this record is the parent\'s complete DS '
                'RRset after the next step of the change the checks give.'
            )
        planned = [DsValue(DsValue.from_rdata_text(t)) for t in texts]
        # those in the record aren't held back
        held = [h for h in held if not any(f': {t} ' in h for t in texts)]
        kept = []
        for key, ds in publish:
            if ds.to_rdata_text() in texts:
                kept.append((key, ds))
            else:
                held.append(
                    f'# not included: {ds.to_rdata_text()} --verify gives no '
                    'change that adds it now, see the checks above'
                )
        tags = {key['key_tag'] for key, _ in kept}
        sources = {
            target_id: [tag for tag in found if tag in tags]
            for target_id, found in sources.items()
            if set(found) & tags
        }
        publish = kept
        emitted = [ds for _, ds in publish]
        # without the provider's keys removals are conditional, the record
        # keeps them
        conditional = verdict['conditional_removals']
        when = (
            'once the new DS is visible at the parent, '
            if set(texts) - set(parent_texts)
            else ''
        )
        for ds in zone['parent_ds']:
            text = ds.to_rdata_text()
            if text not in texts:
                pending.append(
                    f'# left out, --verify\'s plan removes it: {text}'
                )
            elif text in conditional:
                pending.append(
                    f'# kept: {when}remove it only if no key rollover that '
                    f'needs it is under way: {text}'
                )
            elif ds not in emitted:
                pending.append(f'# kept, the parent has it: {text}')
        for text in verdict['planned_removals']:
            pending.append(
                '# remove once the new DS is visible at the parent, then run '
                f'--verify again: {text}'
            )

    if publish:
        froms = []
        for target_id, tags in sources.items():
            label = 'key tag' if len(tags) == 1 else 'key tags'
            froms.append(
                f'target {target_id}, {label} '
                f'{", ".join(str(t) for t in tags)}'
            )
        targets = list(sources)
        if len(targets) == 1:
            nameservers = f'{targets[0]}\'s nameservers are'
        else:
            nameservers = (
                f'the nameservers of {", ".join(targets[:-1])} and '
                f'{targets[-1]} are'
            )
        lines.extend(
            _comment(
                f'From {"; ".join(froms)}. Publish only once {nameservers} '
                'the only ones in the zone\'s delegation.'
            )
        )
    elif planned:
        notes.insert(0, 'No new DS record to publish.')
    else:
        notes.insert(0, 'Nothing to publish.')
    for note in notes:
        lines.extend(_comment(note))
    lines.extend(held)
    lines.extend(pending)

    if check_parent:
        lines.extend(_comment(_parent_lookup(zone)))
        if zone['parent_ds'] is not None:
            for key, ds in publish:
                lines.append(
                    f'# {_parent_marker(key, ds)}: {ds.to_rdata_text()}'
                )
            # the parent's DS records for reported keys that aren't in the
            # record, once each since several targets may share a key
            others = []
            for target in zone['targets'].values():
                for key in target['keys']:
                    for ds in key['parent_ds'] + _linked(zone, verify, key):
                        if (
                            ds not in emitted
                            and ds not in (planned or [])
                            and ds not in others
                        ):
                            others.append(ds)
            for ds in others:
                lines.append(
                    f'# at parent, not in this record: {ds.to_rdata_text()}'
                )
            for ds_list, title in (
                (
                    zone['parent_ds_unmatched'],
                    'Parent DS records matching none of these keys:',
                ),
                (_unverified(zone, verify), _unverified_title(verify)),
            ):
                if ds_list:
                    lines.extend(_comment(title))
                    for ds in ds_list:
                        lines.append(f'#   {ds.to_rdata_text()}')

    values = sorted(emitted if planned is None else planned)
    if values:
        record = {'type': 'DS'}
        if len(values) == 1:
            record['value'] = dict(values[0])
        else:
            record['values'] = [dict(ds) for ds in values]
        buf = StringIO()
        safe_dump({name: record}, buf, allow_unicode=True, explicit_start=False)
        lines.append(buf.getvalue().rstrip('\n'))

    return name, lines


def to_records(details, check_parent, verify=False):
    '''
    Render :meth:`octodns.manager.Manager.dnssec_details` output as octoDNS
    DS records for each zone's parent zone, ready to paste into its YAML
    file.

    Zones are grouped by parent zone, in parent name order. Each group is a
    YAML document, it starts with ``---`` and a comment naming the parent
    zone, saying so when the parent isn't in the config, and its records are
    in the natural order the YAML zone files use, so each group loads as the
    parent's zone file.

    Each zone gets comments saying where its DS records come from, followed
    by a record holding the DS records that are fine to publish, see
    :func:`publish_blocker`. Every other DS is listed in a comment with its
    reason, a zone with none to publish gets only comments. With
    ``check_parent`` the parent lookup's findings are added as comments, the
    record is the same either way. With ``verify`` the zone's verdict and
    the summaries of its problems and warnings come first, see
    :func:`to_text`, and with DS records at the parent the record is its
    complete DS RRset: the verdict's ``planned_ds``, else exactly the
    parent's DS records, never leaving one out the change doesn't remove.
    Zones are separated by a blank line.
    '''
    groups = {}
    for zone_name, zone in details.items():
        parent = (zone['parent_zone'], zone['parent_zone_configured'])
        groups.setdefault(parent, []).append(
            _zone_records(zone_name, zone, check_parent, verify)
        )

    documents = []
    for (parent, configured), fragments in sorted(groups.items()):
        header = f'Records for the parent zone {idna_decode(parent)}'
        if not configured:
            header += ', not in this config'
        fragments.sort(key=lambda f: _natural(f[0]))
        lines = ['---', *_comment(header)]
        for _, fragment in fragments:
            lines.append('')
            lines.extend(fragment)
        documents.append('\n'.join(lines) + '\n')
    return '\n'.join(documents)


def main():
    parser = ArgumentParser(description=__doc__.split('\n')[1])

    parser.add_argument(
        '--config-file',
        required=True,
        help='The Manager configuration file to use',
    )
    parser.add_argument(
        '--output-format',
        choices=['text', 'json', 'records'],
        default='text',
        help='Output format, records emits each zone\'s publishable DS '
        'records as an octoDNS record for its parent zone\'s YAML file',
    )
    parser.add_argument(
        '--check-parent',
        action='store_true',
        default=False,
        help='Look up each zone\'s DS records at its parent with a live DNS '
        'query, made as manager.dnssec.ds_lookup sets, exits with status 1 '
        'after printing the report if any zone\'s lookup failed. A "no DS" answer from the zone\'s own side of the '
        'delegation, e.g. with split DNS, counts as a failed lookup. The '
        'status is also 1 if getting any target\'s DNSSEC '
        'details failed, with or without this flag',
    )
    parser.add_argument(
        '--verify',
        action='store_true',
        default=False,
        help='Check each zone with live DNS queries: its delegation at the '
        'parent, each of its nameservers, the keys and signatures they '
        'serve, and the parent\'s DS records against them, and explain the '
        'result. Implies --check-parent. Exits with status 1 after printing '
        'the report if any zone has a problem',
    )
    parser.add_argument(
        'zone',
        nargs='*',
        default=[],
        help='Zone(s) to report, all zones with dnssec enabled if none are given',
    )

    args = parser.parse_args(WARNING)

    manager = Manager(args.config_file)
    check_parent = args.check_parent or args.verify
    details = manager.dnssec_details(
        eligible_zones=args.zone, check_parent=check_parent, verify=args.verify
    )

    if args.output_format == 'json':
        stdout.write(dumps(to_json(details), indent=2))
        stdout.write('\n')
    elif args.output_format == 'records':
        stdout.write(to_records(details, check_parent, args.verify))
    else:
        stdout.write(to_text(details, check_parent, args.verify))

    # a zone the parent says isn't delegated has no DS lookup to fail, with
    # authoritative lookups its DS lookup fails on the NXDOMAIN, the verdict
    # already says what that means
    if check_parent and any(
        zone['parent_ds_error']
        and not (zone['verdict'] and zone['verdict']['status'] == 'undelegated')
        for zone in details.values()
    ):
        exit(1)
    if args.verify and any(
        check['status'] == 'problem'
        for zone in details.values()
        for check in zone['checks']
    ):
        exit(1)
    if any(
        target['error']
        for zone in details.values()
        for target in zone['targets'].values()
    ):
        exit(1)


if __name__ == '__main__':
    main()
