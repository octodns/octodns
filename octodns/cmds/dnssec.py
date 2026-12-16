#!/usr/bin/env python
'''
Octo-DNS DNSSEC Reporter
'''

from json import dumps
from logging import WARNING
from sys import exit, stdout

from octodns.cmds.args import ArgumentParser
from octodns.idna import idna_decode
from octodns.manager import Manager
from octodns.provider.base import BaseProvider, DnssecKeyState
from octodns.record.dnskey import DnskeyValue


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

        parent_ds = zone['parent_ds']
        if check_parent:
            if zone['parent_ds_error']:
                lines.append(
                    f'  Parent DS lookup failed: {zone["parent_ds_error"]}'
                )
            elif zone['parent_ds_method'] == 'authoritative':
                lines.append(
                    f'  Parent DS lookup found {len(parent_ds)} DS record(s), '
                    'from the parent\'s authoritative servers'
                )
            else:
                lines.append(
                    f'  Parent DS lookup found {len(parent_ds)} DS record(s), '
                    'one resolver\'s view, it may be cached'
                )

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


def main():
    parser = ArgumentParser(description=__doc__.split('\n')[1])

    parser.add_argument(
        '--config-file',
        required=True,
        help='The Manager configuration file to use',
    )
    parser.add_argument(
        '--output-format',
        choices=['text', 'json'],
        default='text',
        help='Output format',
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
