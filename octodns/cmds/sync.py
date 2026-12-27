#!/usr/bin/env python
'''
Octo-DNS Multiplexer
'''

from octodns.cmds.args import ArgumentParser
from octodns.manager import Manager


def main():
    parser = ArgumentParser(description=__doc__.split('\n')[1])

    parser.add_argument(
        '--config-file',
        required=True,
        help='The Manager configuration file to use',
    )
    parser.add_argument(
        '--doit',
        action='store_true',
        default=False,
        help='Whether to take action or just show what would change, not needed when a matching --checksum is provided',
    )
    parser.add_argument(
        '--force',
        action='store_true',
        default=False,
        help='Acknowledge that significant changes are being made and do them',
    )
    parser.add_argument(
        '--dnssec-force-disable',
        action='store_true',
        default=False,
        help='Stop DNSSEC signing for zones without the DS safety checks. Without this flag, before a plan that stops signing a zone can proceed octoDNS refuses if another plan in the same sync creates, updates, or deletes the zone\'s DS records, if the target\'s provider reports a DS record at the parent, or if a live DNS query for the zone\'s DS records finds one or fails. Sync a DS removal first and disable signing in a later sync. The query uses the system resolver, or the parent\'s authoritative servers with manager.dnssec.ds_lookup, and an empty answer doesn\'t prove removal: confirm the DS records are gone at the parent and let their TTL expire before signing stops. This one flag skips all of these checks. --force does not skip them. A provider that itself still sees a DS at the parent holds the disable, planning nothing until the DS is gone, and this flag doesn\'t override that',
    )
    parser.add_argument(
        '--checksum',
        default=None,
        help="Provide the expected checksum, apply will only continue if it matches the plan's computed checksum. Requires manager.enable_checksum, applies without --doit",
    )

    parser.add_argument(
        'zone',
        nargs='*',
        default=[],
        help='Limit sync to the specified zone(s)',
    )

    parser.add_argument(
        '--source',
        default=[],
        action='append',
        help='Limit sync to zones with the specified source(s) (all sources will be synchronized for the selected zones)',
    )
    parser.add_argument(
        '--target',
        default=[],
        action='append',
        help='Limit sync to the specified target(s)',
    )

    args = parser.parse_args()

    manager = Manager(args.config_file)
    manager.sync(
        eligible_zones=args.zone,
        eligible_sources=args.source,
        eligible_targets=args.target,
        dry_run=not args.doit,
        force=args.force,
        checksum=args.checksum,
        force_dnssec_disable=args.dnssec_force_disable,
    )


if __name__ == '__main__':
    main()
