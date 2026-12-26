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
from octodns.idna import idna_decode
from octodns.manager import Manager
from octodns.provider.base import BaseProvider, DnssecKeyState
from octodns.record.dnskey import DnskeyValue
from octodns.yaml import safe_dump

# the order octodns.yaml loads and dumps a zone file's records in
_natural = natsort_keygen()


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
    if key['state'] == DnssecKeyState.RETIRED:
        return 'don\'t publish, the key is retired'
    if key['state'] == DnssecKeyState.UNPUBLISHED:
        return 'don\'t publish, the key isn\'t in the zone\'s DNSKEY set'
    if ds.digest_type == 1:
        return 'don\'t publish, SHA-1 must not be used for a DS'
    if ds.digest_type not in DnskeyValue.DS_DIGEST_TYPES:
        return f'don\'t publish, digest type {ds.digest_type} isn\'t suitable for a DS'
    if key['state'] == DnssecKeyState.PUBLISHED:
        return 'the key isn\'t active, only publish to pre-publish a rollover'
    return None


def _comment_safe(text):
    '''
    Text made safe for a YAML comment line. Whitespace that isn't a space,
    including line breaks such as CR, LF, NEL (U+0085), and the line and
    paragraph separators (U+2028, U+2029), becomes a space, so it can't end
    the comment. Any other character that isn't printable, e.g. a control
    character such as ESC or DEL, which YAML may forbid, becomes its Python
    backslash escape, e.g. ``\\x1b``.
    '''
    ret = []
    for c in text:
        if c.isspace():
            ret.append(' ')
        elif c.isprintable():
            ret.append(c)
        else:
            ret.append(c.encode('unicode_escape').decode('ascii'))
    return ''.join(ret)


def _comment(text):
    return [
        f'# {line}'
        for line in wrap(_comment_safe(text), 78, break_long_words=False)
    ]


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


def to_text(details, check_parent):
    '''
    Render :meth:`octodns.manager.Manager.dnssec_details` output as text.
    '''
    lines = []
    for zone_name, zone in details.items():
        decoded = idna_decode(zone_name)
        header = f'Zone {zone_name}'
        if decoded != zone_name:
            header += f' ({decoded})'
        lines.append(header)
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
            lines.append(
                '    Parent DS seen by the provider: '
                f'{_yes_no(state["parent_ds_seen"])}'
            )
            lines.append(
                f'    Can stop signing: {_yes_no(state["can_stop_signing"])}'
            )
            if state['provider_state'] is not None:
                lines.append(f'    Provider state: {state["provider_state"]}')
            if not target['keys']:
                lines.append('    No keys reported yet')
            for key in target['keys']:
                dnskey = key['dnskey']
                lines.append(
                    f'    Key {key["role"]}, key tag {key["key_tag"]}, '
                    f'algorithm {key["algorithm"]}, '
                    f'state {key["state"] or "unknown"}'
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
                for ds in key['parent_ds'] or []:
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
        unverified = zone['parent_ds_unverified']
        if unverified:
            lines.append(
                '  Parent DS records that can\'t be checked against these '
                'keys:'
            )
            for ds in unverified:
                lines.append(f'    {zone_name} IN DS {ds.to_rdata_text()}')
        lines.append('')

    lines.append(
        'Publish a DS record at the parent only when its target is signing '
        'the zone, its key is active, and only that target\'s provider\'s '
        'nameservers are in the zone\'s delegation, since every nameserver '
        'there has to serve the signed zone.'
    )
    return '\n'.join(lines) + '\n'


def _zone_records(zone_name, zone, check_parent):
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

    # the DS records to publish, by target, and every other one's reason
    publish = []
    emitted = []
    sources = {}
    notes = []
    held = []
    # each target's DS records to publish, those any target holds back, and
    # whether a target couldn't be read, to check several targets agree
    publishable = {}
    blocked = []
    unread = False
    several = len(zone['targets']) > 1
    if not zone['targets']:
        notes.append('No signing targets.')
    for target_id, target in zone['targets'].items():
        # with several targets each held back DS names its own
        where = f', target {_comment_safe(target_id)}' if several else ''
        if target['error'] is not None:
            unread = True
            notes.append(
                f'Target {target_id}: unable to get its DNSSEC details: '
                f'{target["error"]}'
            )
            continue
        if not target['keys']:
            notes.append(f'Target {target_id}: no keys reported yet.')
        elif not any(key['ds'] for key in target['keys']):
            notes.append(
                f'Target {target_id}: reported {len(target["keys"])} key(s), '
                'none with a DS record (only keys with the SEP flag, '
                'key-signing keys, get one).'
            )
        own = publishable[target_id] = []
        for key in target['keys']:
            for ds in key['ds']:
                blocker = publish_blocker(target['state'], key, ds)
                if blocker:
                    blocked.append(ds)
                    # a DS record isn't split over lines
                    held.append(
                        f'# not included{where}: {ds.to_rdata_text()} '
                        f'{blocker}'
                    )
                    continue
                own.append(ds)
                tags = sources.setdefault(target_id, [])
                if key['key_tag'] not in tags:
                    tags.append(key['key_tag'])
                # several targets may share a key, its DS goes in once
                if ds not in emitted:
                    emitted.append(ds)
                    publish.append((key, ds))

    # several targets only get a record when they all agree on it, octoDNS
    # doesn't support several independent signers
    disagreement = None
    if several and emitted:
        if unread:
            disagreement = (
                'not every target\'s DNSSEC details could be read, so they '
                'can\'t be checked for the same DS records'
            )
        elif any(ds in emitted for ds in blocked):
            disagreement = (
                'a target holds back a DS record that another target would '
                'publish'
            )
        elif any(set(own) != set(emitted) for own in publishable.values()):
            disagreement = 'the targets report different DS records'

    if disagreement:
        lines.extend(
            _comment(
                f'No record: {disagreement}. octoDNS doesn\'t support signing '
                'a zone at several independent providers, name the one '
                'signing provider in the zone\'s dnssec.targets.'
            )
        )
        for target_id, own in publishable.items():
            for ds in own:
                # a DS record isn't split over lines
                lines.append(
                    f'# would publish, target {_comment_safe(target_id)}: '
                    f'{ds.to_rdata_text()}'
                )
    elif publish:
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
    else:
        notes.insert(0, 'Nothing to publish.')
    for note in notes:
        lines.extend(_comment(note))
    lines.extend(held)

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
                    for ds in key['parent_ds']:
                        if ds not in emitted and ds not in others:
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
                (
                    zone['parent_ds_unverified'],
                    'Parent DS records that can\'t be checked against these '
                    'keys:',
                ),
            ):
                if ds_list:
                    lines.extend(_comment(title))
                    for ds in ds_list:
                        lines.append(f'#   {ds.to_rdata_text()}')

    if publish and not disagreement:
        values = sorted(emitted)
        record = {'type': 'DS'}
        if len(values) == 1:
            record['value'] = dict(values[0])
        else:
            record['values'] = [dict(ds) for ds in values]
        buf = StringIO()
        safe_dump({name: record}, buf, allow_unicode=True, explicit_start=False)
        lines.append(buf.getvalue().rstrip('\n'))

    return name, lines


def to_records(details, check_parent):
    '''
    Render :meth:`octodns.manager.Manager.dnssec_details` output as octoDNS
    DS records for each zone's parent zone, for its YAML file.

    Zones are grouped by parent zone, in parent name order. Each group is a
    YAML document, it starts with ``---`` and comments naming the parent
    zone, saying so when the parent isn't in the config, and saying how to
    add the records to a parent that already has an entry for the name. Its
    records are in octoDNS's default natural order, so a group loads on its
    own as the zone file of a parent with no other records, unless the
    parent's YamlProvider uses another ``order_mode``. The root zone's group,
    for top-level domains, is informational, octoDNS doesn't manage the root.

    Each zone gets comments saying where its DS records come from, followed
    by a record holding the DS records that are fine to publish, see
    :func:`publish_blocker`. Every other DS is listed in a comment with its
    reason, a zone with none to publish gets only comments. A zone with
    several signing targets only gets a record when every target was read
    and they all report the same DS records to publish, holding none of them
    back, otherwise it gets comments only, listing each target's DS records.
    With ``check_parent`` the parent lookup's findings are added as comments,
    the record is the same either way. Zones are separated by a blank line.
    Text from providers is made safe for a comment, see
    :func:`_comment_safe`.
    '''
    groups = {}
    for zone_name, zone in details.items():
        parent = (zone['parent_zone'], zone['parent_zone_configured'])
        groups.setdefault(parent, []).append(
            _zone_records(zone_name, zone, check_parent)
        )

    documents = []
    for (parent, configured), fragments in sorted(groups.items()):
        header = f'Records for the parent zone {idna_decode(parent)}'
        if not configured:
            header += ', not in this config'
        fragments.sort(key=lambda f: _natural(f[0]))
        lines = [
            '---',
            *_comment(header),
            *_comment(
                'The --- and this group are a complete file only for a parent '
                'with no other records. Where the parent has an entry for a '
                'name, normally its NS records, make it a list holding both '
                'records, not a second entry with the same name.'
            ),
        ]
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
        'zone',
        nargs='*',
        default=[],
        help='Zone(s) to report, all zones with dnssec enabled if none are given',
    )

    args = parser.parse_args(WARNING)

    manager = Manager(args.config_file)
    details = manager.dnssec_details(
        eligible_zones=args.zone, check_parent=args.check_parent
    )

    if args.output_format == 'json':
        stdout.write(dumps(to_json(details), indent=2))
        stdout.write('\n')
    elif args.output_format == 'records':
        stdout.write(to_records(details, args.check_parent))
    else:
        stdout.write(to_text(details, args.check_parent))

    if args.check_parent and any(
        zone['parent_ds_error'] for zone in details.values()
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
