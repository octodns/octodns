#!/usr/bin/env python
'''
Octo-DNS DNSSEC Reporter
'''

from json import dumps
from logging import WARNING
from sys import stdout

from octodns.cmds.args import ArgumentParser
from octodns.idna import idna_decode
from octodns.manager import Manager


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


def _at_parent(zone, ds):
    if ds in zone['parent_ds']:
        return 'published at parent'
    # The parent may publish the key with a digest type other than the one
    # shown, those records matched a key so aren't in parent_ds_unmatched
    others = sorted(
        parent.digest_type
        for parent in zone['parent_ds']
        if parent not in zone['parent_ds_unmatched']
        and parent.key_tag == ds.key_tag
        and parent.algorithm == ds.algorithm
    )
    if others:
        others = ', '.join(str(o) for o in others)
        return f'published at parent with digest type {others}'
    return 'not published at parent'


def to_json(details):
    '''
    Convert :meth:`octodns.manager.Manager.dnssec_details` output to plain
    types, DNSKEY and DS values become dicts with their RDATA text added.
    '''
    ret = {}
    for zone_name, zone in details.items():
        targets = {}
        for target_id, target in zone['targets'].items():
            keys = []
            for key in target['keys']:
                dnskey = key['dnskey']
                keys.append(
                    {
                        **key,
                        'dnskey': {**dnskey, 'rdata': dnskey.to_rdata_text()},
                        'ds': _ds_list(key['ds']),
                    }
                )
            targets[target_id] = {'state': target['state'], 'keys': keys}
        ret[zone_name] = {
            **zone,
            'targets': targets,
            'parent_ds': _ds_list(zone['parent_ds']),
            'parent_ds_unmatched': _ds_list(zone['parent_ds_unmatched']),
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
            lines.append(f'    Signing: {_yes_no(state["signing"])}')
            lines.append(f'    In progress: {_yes_no(state["in_progress"])}')
            if state['provider_state'] is not None:
                lines.append(f'    Provider state: {state["provider_state"]}')
            if not target['keys']:
                lines.append('    No keys reported yet')
            for key in target['keys']:
                dnskey = key['dnskey']
                lines.append(
                    f'    Key {key["role"]}, key tag {key["key_tag"]}, '
                    f'algorithm {dnskey.algorithm}, '
                    f'state {key["state"] or "unknown"}'
                )
                lines.append(f'      DNSKEY {dnskey.to_rdata_text()}')
                for ds in key['ds']:
                    line = f'      {zone_name} IN DS {ds.to_rdata_text()}'
                    if parent_ds is not None:
                        line += f' ; {_at_parent(zone, ds)}'
                    lines.append(line)

        unmatched = zone['parent_ds_unmatched']
        if unmatched:
            lines.append('  Parent DS records matching none of these keys:')
            for ds in unmatched:
                lines.append(f'    {zone_name} IN DS {ds.to_rdata_text()}')
        lines.append('')

    lines.append(
        'Publish a target\'s DS records at the parent only once that '
        'target\'s provider serves the zone\'s delegation.'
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
        help='Look up each zone\'s DS records at its parent with a live DNS query',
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


if __name__ == '__main__':
    main()
