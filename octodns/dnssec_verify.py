#
# Checks a zone's DNSSEC setup with live DNS queries and explains the result
#

import re
import warnings
from datetime import datetime, timezone
from importlib import import_module
from logging import getLogger
from time import time

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver

from .dnssec import (
    EDNS_PAYLOAD,
    METHODS,
    QUERY_TIMEOUT,
    NotDelegatedError,
    _IterativeLookup,
    ds_matches_key,
    key_ds_blocker,
)
from .dnssec import parent_ds as parent_ds_lookup
from .idna import idna_decode
from .record.dnskey import DnskeyValue, parse_ds
from .record.rr import RdataParseError

log = getLogger('DnssecVerify')

# A signature expiring sooner than this, in seconds, is a warning, when
# it's also in the last quarter of its validity period. Signers that sign
# answers as they're asked for, e.g. Cloudflare, use validity periods of a
# couple of days, their signatures are always about halfway through.
SIGNATURE_EXPIRY_WARNING = 3 * 24 * 60 * 60

# The statuses a check can have, most severe first.
STATUSES = ('problem', 'warning', 'skipped', 'info', 'ok')

# Each verdict's status.
VERDICTS = (
    'broken',
    'unverified',
    'undelegated',
    'secure',
    'pending',
    'insecure',
)

# Said whenever the provider reports a DNSSEC change in progress.
_IN_PROGRESS = (
    'The provider is still applying a DNSSEC change, so these results may '
    'shift. Run --verify again once it\'s done.'
)

# What happens to a signed zone whose config says not to sign it.
_STOPPING = (
    'dnssec.enabled is false, so signing is being turned off: the next '
    'octodns-sync stops it once its safety checks pass, see Disabling DNSSEC '
    'in the docs. Don\'t publish a DS record.'
)


# Said instead of advice to change the parent's DS records while the
# provider is applying a DNSSEC change.
_WAIT_DS = (
    'The provider is still applying a DNSSEC change: wait for it to finish, '
    'then run --verify again before changing DS records at the parent.'
)


# The provider states in which removing a DS record is what the provider's
# state itself calls for, see BaseProvider.dnssec_ds_blocker.
_REMOVAL_OK = ('DS withdrawal requested', 'the target isn\'t signing')


def _blocker_says(zone, sep=' '):
    '''
    What holds DS changes back, see ``_Zone.ds_blocker``, as a clause.
    '''
    if zone.unreadable:
        return zone.ds_blocker
    return f'the provider\'s state says{sep}{zone.ds_blocker}'


def _ds_advice(zone, advice, remove=False, emergency=False, alternative=None):
    '''
    Every instruction to publish, replace or remove a DS record at the
    parent goes through here, see :func:`_action` for the same rules. While
    the provider's applying a DNSSEC change, or its state holds DS records
    back, it's to wait instead, with the reason, and while the config says
    not to sign the zone nothing's published. Removing one is still advised when the provider's state calls
    for it, a DS withdrawal was requested or it isn't signing, unless a
    change is in progress.

    :param remove: Whether the advice only removes DS records.
    :param emergency: Whether removing the DS is the way out of the zone
                      being bogus now, then that's said after the wait.
    :param alternative: The part of the advice that doesn't change DS
                        records, said before the wait in its place.
    '''
    way_out = (
        ' If the zone has to resolve before then, removing the DS at the '
        'parent is the way out.'
    )
    if zone.changing:
        hold = _WAIT_DS + (way_out if emergency else '')
    elif zone.stopping and not remove:
        # signing is being turned off, the config check says what's next
        hold = (
            'dnssec.enabled is false, so signing is being turned off, see '
            'the config check: don\'t publish a DS record at the parent.'
        )
    elif zone.ds_blocker in _REMOVAL_OK:
        if remove:
            return advice
        # the provider's state itself calls for removing the DS, only
        # publishing one waits
        hold = (
            f'The provider\'s state says {zone.ds_blocker}, so don\'t publish '
            'a DS record at the parent now.'
        )
        if emergency:
            hold += ' Removing the DS at the parent is what resolves it.'
    elif zone.ds_blocker:
        says = _blocker_says(zone)
        hold = (
            f'{says[0].upper()}{says[1:]}: don\'t change DS records at the '
            'parent until that\'s resolved, then run --verify again.'
        ) + (way_out if emergency else '')
    else:
        return advice
    return f'{alternative} {hold}' if alternative else hold


def _change_text(change, caveat=False):
    '''
    The advice for a change to the parent's DS RRset, (add, remove), see
    :meth:`_Zone.plan`, in the order to make it. With caveat, removing is
    only once no key rollover needs them, the provider's keys aren't known.
    '''
    add, remove = change
    parts = []
    if add:
        parts.append(
            'publish '
            + _list(
                f'{ds.to_rdata_text()} (key tag {ds.key_tag})' for ds in add
            )
            + ' at the parent'
        )
    if remove:
        removed = _list(ds.to_rdata_text() for ds in remove)
        text = (
            f'then remove {removed} once the new one is there'
            if add
            else f'remove {removed} at the parent'
        )
        if caveat:
            text += (
                ' unless a key rollover that needs '
                + ('it' if len(remove) == 1 else 'them')
                + ' is under way'
            )
        parts.append(text)
    text = ', '.join(parts) + '.'
    return text[0].upper() + text[1:]


# Why no DS change is given while a nameserver wasn't checked.
_UNCHECKED = (
    '{}, {} may rely on DS records the others don\'t, so keep the DS '
    'records at the parent as they are and run --verify again once every '
    'nameserver answers.'
)


def _unproven(zone):
    # said instead of advice to change the DS records when no change can be
    # shown to keep the zone validating, with why
    if zone.unchecked and (zone.signed or zone.unsigned):
        return _UNCHECKED.format(
            _unchecked_text(zone), 'it' if len(zone.unchecked) == 1 else 'they'
        )
    if not zone.signed and zone.unsigned:
        return (
            'The nameservers that answered serve the zone unsigned, so no DS '
            'record at the parent can be shown to work, see the '
            'nameservers-signed check. Don\'t change the DS records at the '
            'parent until they serve it signed, then run --verify again.'
        )
    if not zone.signed:
        return (
            'No nameserver answered enough to tell whether it serves the zone '
            'signed, so no change to the DS records at the parent can be '
            'shown to be safe. Don\'t change them until the nameservers '
            'answer, then run --verify again.'
        )
    if not zone.checked:
        return (
            'Without the optional cryptography package --verify can\'t tell '
            'which keys sign the zone, so it can\'t show that changing the DS '
            'records at the parent is safe. Install it and run --verify again '
            'before changing them.'
        )
    if zone.unsigned:
        return (
            'Some nameservers serve the zone unsigned, no DS record works for '
            'them, see the nameservers-signed check, so don\'t change the DS '
            'records at the parent until every nameserver serves it signed, '
            'then run --verify again.'
        )
    blocked = zone.blocked()
    if blocked == 'multiple':
        return (
            'The nameservers sign the zone\'s keys with different key signing '
            'keys, and no one key signs them on all of them, so this needs '
            'more than one DS change at once. Don\'t change the DS records at '
            'the parent one at a time: contact the provider, or ask the '
            'registry whether it can replace the DS set in one update, then '
            'run --verify again.'
        )
    if blocked == 'disagree':
        return (
            'The nameservers don\'t all serve, or sign the zone\'s keys with, '
            'the same keys, see the dnskey-consistent and chain checks, a key '
            'change may still be reaching them. Don\'t change the DS records '
            'at the parent until they agree, then run --verify again.'
        )
    if blocked == 'uncertain':
        return (
            'Some of the zone\'s signatures use an algorithm this dnspython '
            'can\'t check, so --verify can\'t show that changing the DS '
            'records at the parent is safe. Don\'t change them based on this.'
        )
    if any(
        result == 'soa'
        for results in zone.current.values()
        for result in results.values()
    ) or any(zone.soa[_ANY][id(server)] is None for server in zone.signed):
        return (
            'The zone\'s SOA record has no valid signature in its validity '
            'period that every validator accepts, see the signature checks, '
            'so no DS record can be shown to work. Don\'t change the DS '
            'records at the parent until that\'s fixed, then run --verify '
            'again.'
        )
    unsigned = [
        server
        for server in zone.signed
        if 'valid' not in zone.signers[id(server)].values()
    ]
    if unsigned:
        return (
            f'On {_list(_label(server) for server in unsigned)} the DNSKEY '
            'records have no valid signature within its validity period, see '
            'the dnskey-signature and signature-validity checks, so no DS '
            'can be shown to work. Don\'t change the DS records at the '
            'parent until the provider signs them again, then run --verify '
            'again.'
        )
    unsigned = [
        server
        for server in zone.signed
        if any(
            value.sep and _eligible_key(value)
            for value in zone.served_keys(server).values()
        )
        and not any(
            signs == 'valid' and zone.served_keys(server)[text].sep
            for text, signs in zone.signers[id(server)].items()
        )
    ]
    if unsigned:
        return (
            f'On {_list(_label(server) for server in unsigned)} the key '
            'signing key doesn\'t sign the zone\'s DNSKEY records, only a '
            'zone signing key does, so no DS can be shown to keep working: a '
            'DS for the zone signing key breaks at its next rollover. Don\'t '
            'change the DS records at the parent, contact the provider, then '
            'run --verify again.'
        )
    if not zone.modern():
        return (
            'The zone\'s keys only use a SHA-1 signing algorithm, RSASHA1 or '
            'RSASHA1-NSEC3-SHA1, and RFC 9905 says not to create DS records '
            'for them, so there\'s no DS to publish, see the '
            'signature-algorithm check. Keep the DS records at the parent as '
            'they are until the zone\'s moved to algorithm 13 (or 8) at the '
            'provider, then run --verify again.'
        )
    algorithm = _waiting_algorithm(zone)
    if algorithm:
        return (
            f'A key of algorithm {algorithm} signs the zone\'s keys, but the '
            f'zone\'s records aren\'t signed with algorithm {algorithm} yet '
            'on every nameserver, so its DS isn\'t published yet: validators '
            'that expect the DS\'s algorithm to sign the zone\'s data could '
            'treat it as bogus. Keep the DS records at the parent as they are '
            'until the provider signs the zone\'s records with it too, then '
            'run --verify again.'
        )
    for ds in zone.rollover_ds():
        displaced = zone.displaces(ds)
        if displaced and not _alone(zone, ds):
            return (
                f'Publishing {ds.to_rdata_text()} would stop validators using '
                f'{_list(other.to_rdata_text() for other in displaced)}, '
                'which a key rollover may still need, and the provider shows '
                'no keys to rule one out. Keep the DS records at the parent '
                'as they are: first rule out a rollover that needs them, or '
                'publish a DS of the same or stronger digest type for the '
                'incoming key as well, then run --verify again.'
            )
    if zone.keys and _provider_mismatch(zone):
        return (
            'No single change to the parent\'s DS records could be shown to '
            'keep the zone validating on every nameserver: the provider\'s '
            'key list and what the nameservers serve and sign with don\'t '
            'line up, see the parent-ds-keys and dnskey-provider checks. '
            'Don\'t change the DS records until they do, then run --verify '
            'again.'
        )
    return (
        'No single change to the parent\'s DS records could be shown to keep '
        'the zone validating on every nameserver, so keep them as they are '
        'until a key that signs the zone\'s keys on every nameserver is in '
        'place, then run --verify again.'
    )


def _plan_advice(zone, concern=(), prefix=''):
    '''
    The advice on the parent's DS records, the one change the report gives,
    see :meth:`_Zone.plan`, else :func:`_unproven`. With concern, the DS
    records a check would see gone: when the change leaves some of them,
    that's said first. When more is wanted after the change, it says to
    make it and run --verify again.

    :return: The advice and whether it only removes DS records.
    '''
    plan = zone.plan()
    if not plan:
        return _unproven(zone), False
    add, remove = plan
    removed = {_ds_key(ds) for ds in remove}
    text = _change_text(plan, caveat=not zone.keys)
    if prefix:
        text = prefix + text[0].lower() + text[1:]
    if zone.leftover():
        text += ' Make this change, then run --verify again.'
    left = [ds for ds in concern if _ds_key(ds) not in removed]
    if left:
        text = (
            f'Removing {_list(ds.to_rdata_text() for ds in left)} isn\'t '
            f'shown to keep the zone validating yet. {text}'
        )
    return text, not add


def _planned(zone, concern=(), prefix='', emergency=False):
    # :func:`_plan_advice` through the guard, see :func:`_ds_advice`
    text, remove = _plan_advice(zone, concern, prefix)
    return _ds_advice(zone, text, remove=remove, emergency=emergency)


def _action(zone):
    '''
    The report's change, see :meth:`_Zone.plan`, when it can be made now,
    else None: not while the provider's applying a DNSSEC change, the config
    says not to sign the zone or the provider's state holds DS records back,
    when :func:`_ds_advice` says to wait or not to publish instead. What the
    verdict says next comes from this.
    '''
    if zone.changing or zone.stopping or zone.ds_blocker:
        return None
    return zone.plan()


def _unchecked_text(zone):
    # the nameservers that weren't checked, see _Zone.unchecked
    return (
        f'{_list(zone.unchecked)} '
        + ('wasn\'t' if len(zone.unchecked) == 1 else 'weren\'t')
        + ' checked'
    )


def _removes(zone, old):
    # whether the report's change, with every nameserver checked, removes
    # these DS records
    plan = zone.plan(held=False)
    return bool(plan) and {_ds_key(ds) for ds in plan[1]} >= {
        _ds_key(ds) for ds in old
    }


def _modern_addition(plan):
    # whether a change publishes a DS for a key not of a SHA-1 algorithm
    return bool(plan) and any(
        ds.algorithm not in _SHA1_ALGORITHMS for ds in plan[0]
    )


def _algorithm_step(zone, move):
    '''
    The next step when validators can't use the parent's DS records for the
    algorithms they support: the report's change when it publishes a DS for
    a key of another algorithm than the SHA-1 ones, else moving the zone to
    such an algorithm when it isn't signed with one throughout, else what
    the report says about the DS records.
    '''
    if _modern_addition(zone.plan()):
        return _planned(zone, prefix='Next step: ')
    if not zone.modern():
        return move
    return _planned(zone)


def _algorithm_verdict(zone, check):
    # the verdict's side of :func:`_algorithm_step`, from :func:`_action`
    if _modern_addition(_action(zone)):
        return f'Next step: change the DS records as the {check} check says.'
    if not zone.modern():
        return (
            'Next step: move the zone to algorithm 13 (or 8) at the provider, '
            f'see the {check} check.'
        )
    return f'See the {check} check for what to do.'


# The results of :meth:`_Zone.validators` for which the parent's DS records
# lead to a key that signs the DNSKEY records, or may.
_LEADS = ('secure', 'unverified', 'soa')


def _stopping(zone):
    # what's next for a zone whose config says not to sign it
    if zone.changing:
        return (
            'The provider is already stopping it, run --verify again once '
            'it\'s done. Don\'t publish a DS record.'
        )
    return _STOPPING


# Why the nameserver checks don't run for a zone that isn't delegated.
_UNDELEGATED_REASON = (
    'The zone isn\'t delegated, so there are no nameservers to check from '
    'the parent\'s side. Run --verify again once it is.'
)

# What to try when nameservers can't be asked directly.
_DIRECT_HINT = (
    'octoDNS asks each nameserver directly on port 53, over UDP and TCP. If '
    'this network only allows DNS through its own resolvers, run --verify '
    'from a host that can reach nameservers directly.'
)

_INSTALL_HINT = (
    'Install it with pip install \'dnspython[dnssec]\' to check the '
    'signatures, everything else is checked without it.'
)

# Terms that are explained the first time they appear in a zone's checks,
# marked [[term]] in the text below: term -> (its words, the explanation's
# key)
_TERMS = {
    'ds': ('DS record', 'ds'),
    'dss': ('DS records', 'ds'),
    'dnskey': ('DNSKEY records', 'dnskey'),
    'rrsig': ('signatures', 'rrsig'),
    'delegation': ('delegation', 'delegation'),
    'bogus': ('bogus', 'bogus'),
    'insecure': ('insecure', 'insecure'),
    'validating': ('validating resolvers', 'validating'),
    'sep': ('SEP flag', 'sep'),
    'chain': ('chain of trust', 'chain'),
}
_GLOSSES = {
    'ds': 'the record in the parent zone that tells validating resolvers '
    'which of the zone\'s keys to trust',
    'dnskey': 'the zone\'s public keys, served by its own nameservers',
    'rrsig': 'RRSIG records, which let resolvers check that an answer came '
    'from the key holder unchanged',
    'delegation': 'the NS records at the parent that say which nameservers '
    'serve the zone',
    'bogus': 'validating resolvers refuse its answers, so it stops '
    'resolving for their users',
    'insecure': 'resolvers accept its answers without checking signatures',
    'validating': 'DNS resolvers that check DNSSEC, used by a large share of '
    'internet users',
    'sep': 'Secure Entry Point, set on the keys meant to be referenced by a '
    'DS record',
    'chain': 'the DS record at the parent vouches for one of the zone\'s '
    'keys, and that key signs the zone\'s other keys',
}
_TERM_RE = re.compile(r'\[\[(\w+)\]\]')


def _gloss(text, seen):
    '''
    Replace the [[term]] markers in text with their words, explaining each
    term the first time it's seen.
    '''
    if text is None:
        return None

    def replace(match):
        if match.group(1) not in _TERMS:
            return match.group(0)
        words, key = _TERMS[match.group(1)]
        # a term that starts a sentence starts with a capital
        if match.start() == 0 or text[: match.start()].endswith('. '):
            words = words[0].upper() + words[1:]
        if key in seen:
            return words
        seen.add(key)
        return f'{words} ({_GLOSSES[key]})'

    return _TERM_RE.sub(replace, text)


def _untrusted(text):
    '''
    Text that came from DNS answers, names and error messages, made safe to
    put in a check: a ``[`` followed by another, which could start a
    [[term]] marker, and anything that isn't printable, such as a newline,
    are escaped the way DNS presentation format escapes a byte, ``\\DDD``,
    so it can't add an explanation or break a line of the text or records
    output.
    '''

    if text is None:
        return None

    def escape(c):
        return f'\\{ord(c):03d}' if ord(c) < 256 else f'\\u{ord(c):04x}'

    text = ''.join(c if c.isprintable() else escape(c) for c in text)
    return _MARKER_START_RE.sub(r'\\091', text)


_MARKER_START_RE = re.compile(r'\[(?=\[)')


def _name_text(name):
    # a dnspython name from a DNS answer, as text that's safe in a check
    return _untrusted(name.to_text())


def _check(id, status, summary, detail=None):
    return {'id': id, 'status': status, 'summary': summary, 'detail': detail}


def _list(items):
    return ', '.join(str(i) for i in items)


def _count(items, singular, plural):
    return f'{len(items)} {singular if len(items) == 1 else plural}'


def _when(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime(
        '%Y-%m-%d %H:%M UTC'
    )


def _error(e):
    if isinstance(e, dns.exception.Timeout):
        return 'no answer, timed out'
    # exceptions about DNS answers may quote the names in them
    return _untrusted(str(e)) or e.__class__.__name__


def _label(server):
    return f'{server["name"]} ({server["address"]})'


def _addresses(decoded_zone_name, ns_name, method):
    '''
    A nameserver's IPv4 and IPv6 addresses, looked up with the system's
    resolver or, with ``authoritative``, from the root servers.

    :raises dns.exception.DNSException: When neither lookup worked.
    '''
    lookup = _IterativeLookup(decoded_zone_name, context='verify')
    addresses = []
    error = None
    for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
        try:
            if method == 'resolver':
                answer = dns.resolver.resolve(ns_name.to_text(), rdtype)
                addresses.extend(rdata.address for rdata in answer)
            else:
                addresses.extend(lookup._lookup_addresses(ns_name, rdtype, 1))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.DNSException as e:
            error = e
    if not addresses and error is not None:
        raise error
    return addresses


def _resolver_parent_servers(name):
    '''
    Find the zone's parent zone and its servers' addresses with the
    system's resolver, the closest ancestor of ``name`` that has NS records.
    '''
    parent = name.parent()
    while True:
        try:
            answer = dns.resolver.resolve(parent.to_text(), 'NS')
            break
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            # past the root this raises dns.name.NoParent, a DNSException
            parent = parent.parent()
    addresses = []
    for rdata in answer:
        try:
            addresses.extend(
                _addresses(
                    idna_decode(name.to_text()), rdata.target, 'resolver'
                )
            )
        except dns.exception.DNSException as e:
            log.info(
                'verify: couldn\'t look up the addresses of %s: %s',
                rdata.target,
                _error(e),
            )
    if not addresses:
        raise dns.exception.DNSException(
            'the system\'s resolver found no addresses for the nameservers '
            f'of the parent zone {parent}'
        )
    return parent, addresses


def _ask(name, rdtype, address):
    query = dns.message.make_query(
        name, rdtype, use_edns=0, payload=EDNS_PAYLOAD, want_dnssec=True
    )
    query.flags &= ~dns.flags.RD
    try:
        response = dns.query.udp(
            query, address, timeout=QUERY_TIMEOUT, raise_on_truncation=True
        )
    except dns.message.Truncated:
        try:
            response = dns.query.tcp(query, address, timeout=QUERY_TIMEOUT)
        except OSError as e:
            # it answered over UDP, so it's reachable, it's failing
            raise dns.exception.DNSException(
                f'its UDP answer was truncated and retrying over TCP failed: '
                f'{e}'
            )
    rrset = response.get_rrset(response.answer, name, dns.rdataclass.IN, rdtype)
    rrsig = response.get_rrset(
        response.answer,
        name,
        dns.rdataclass.IN,
        dns.rdatatype.RRSIG,
        covers=rdtype,
    )
    return response, rrset, rrsig


def _probe(decoded_zone_name, name, ns_name, address, in_parent):
    '''
    Ask one of the zone's nameservers, at one of its addresses, for the
    zone's SOA, DNSKEY and NS records with their signatures, directly and
    without recursion.
    '''
    server = {
        'name': _name_text(ns_name),
        'address': address,
        'in_parent': in_parent,
        'status': 'ok',
        'error': None,
        'soa': None,
        'soa_rrsig': None,
        'dnskey': None,
        'dnskey_rrsig': None,
        'ns': None,
        # the queries it answered authoritatively, kept when a later one
        # fails, what it answered still counts
        'answered': [],
    }
    rdtypes = (
        (dns.rdatatype.SOA, 'soa'),
        (dns.rdatatype.DNSKEY, 'dnskey'),
        (dns.rdatatype.NS, 'ns'),
    )
    for rdtype, field in rdtypes:
        type_text = dns.rdatatype.to_text(rdtype)
        try:
            response, rrset, rrsig = _ask(name, rdtype, address)
        except OSError as e:
            server['status'] = 'unreachable'
            server['error'] = f'can\'t be reached from here: {_error(e)}'
            break
        except (EOFError, dns.exception.DNSException) as e:
            server['status'] = 'no-answer'
            server['error'] = f'{type_text} query: {_error(e)}'
            break
        rcode = response.rcode()
        if not response.flags & dns.flags.AA or rcode != dns.rcode.NOERROR:
            server['status'] = 'lame'
            authority = (
                '' if response.flags & dns.flags.AA else ' without authority'
            )
            server['error'] = (
                f'answered the {type_text} query with '
                f'{dns.rcode.to_text(rcode)}{authority}, it doesn\'t serve '
                'the zone'
            )
            break
        server[field] = rrset
        if field != 'ns':
            server[f'{field}_rrsig'] = rrsig
        server['answered'].append(field)
    log.info(
        'verify: zone=%s, %s (%s): %s%s',
        decoded_zone_name,
        server['name'],
        address,
        server['status'],
        f', {server["error"]}' if server['error'] else '',
    )
    return server


def observe(zone_name, method='resolver'):
    '''
    Look at a zone in live DNS: find its delegation at the parent and ask
    each of its nameservers, those in the delegation and those in the
    zone's own NS records, directly for the zone's SOA, DNSKEY and NS
    records and their signatures.

    With ``method`` ``authoritative`` the delegation and the nameservers'
    addresses are found by following referrals from the root servers,
    without the system's resolver, see
    :func:`octodns.dnssec.authoritative_parent_ds`. With ``resolver`` the
    system's resolver finds the parent zone's nameservers and the zone's
    nameservers' addresses, and the parent's servers are then asked for the
    delegation directly. Either way the zone's own nameservers are asked
    directly, with the DO bit and without recursion, over UDP and over TCP
    when a response is truncated, so that differences between them show.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str
    :param method: ``resolver`` or ``authoritative``, see above.
    :type method: str

    :return: What was seen, a dict with:

             - **delegation**: None if it couldn't be found, otherwise a dict
               with **parent**, the parent zone's name, **nameservers**, the
               names it delegates to, and **shared**, True when the parent's
               servers serve the zone as well and answered from its apex.
             - **delegation_error**: Why the delegation couldn't be found, a
               str, otherwise None.
             - **not_delegated**: None, unless the parent's authoritative
               servers answered that the zone isn't delegated, then a dict
               with **parent**, the name of the zone whose servers answered,
               and **exists**, False when they said the name doesn't exist
               at all.
             - **nameserver_errors**: Nameserver name to why its addresses
               couldn't be found.
             - **servers**: One dict per nameserver address asked, with
               **name**, **address**, **in_parent**, whether the name is in
               the delegation, **status**, ``ok``, ``unreachable`` (it can't
               be reached from this host at all, e.g. IPv6 without a route),
               ``no-answer`` or ``lame`` (it answered but not
               authoritatively for the zone), **error**, why when the status
               isn't ``ok``, and the dnspython RRsets it answered with,
               **soa**, **soa_rrsig**, **dnskey**, **dnskey_rrsig** and
               **ns**, None when missing.
    :rtype: dict
    '''
    decoded_zone_name = idna_decode(zone_name)
    name = dns.name.from_text(zone_name)
    observed = {
        'delegation': None,
        'delegation_error': None,
        'not_delegated': None,
        'nameserver_errors': {},
        'servers': [],
    }
    try:
        start = None
        if method == 'resolver':
            start = _resolver_parent_servers(name)
        lookup = _IterativeLookup(decoded_zone_name, context='verify')
        parent, ns_names, glue, shared = lookup.delegation(name, start=start)
    except NotDelegatedError as e:
        observed['delegation_error'] = _error(e)
        observed['not_delegated'] = {
            'parent': _name_text(e.parent),
            'exists': e.exists,
        }
        log.info(
            'verify: zone=%s, not delegated: %s',
            decoded_zone_name,
            observed['delegation_error'],
        )
        return observed
    except dns.exception.DNSException as e:
        observed['delegation_error'] = _error(e)
        log.info(
            'verify: zone=%s, couldn\'t find the delegation: %s',
            decoded_zone_name,
            observed['delegation_error'],
        )
        return observed
    observed['delegation'] = {
        'parent': _name_text(parent),
        'nameservers': [_name_text(n) for n in ns_names],
        'shared': shared,
    }

    def ask(ns_names, in_parent):
        for ns_name in ns_names:
            # the parent's glue and the nameserver's own addresses, resolvers
            # may use either
            addresses = list(glue.get(ns_name) or [])
            try:
                found = _addresses(decoded_zone_name, ns_name, method)
            except dns.exception.DNSException as e:
                if not addresses:
                    observed['nameserver_errors'][
                        _name_text(ns_name)
                    ] = f'couldn\'t look up its addresses: {_error(e)}'
                    continue
                found = []
            addresses.extend(a for a in found if a not in addresses)
            if not addresses:
                observed['nameserver_errors'][
                    _name_text(ns_name)
                ] = 'it has no addresses'
                continue
            for address in addresses:
                observed['servers'].append(
                    _probe(decoded_zone_name, name, ns_name, address, in_parent)
                )

    ask(ns_names, True)
    # nameservers in the zone's own NS records that the parent doesn't
    # delegate to, resolvers may use them too
    apex = set()
    for server in observed['servers']:
        for rdata in server['ns'] or []:
            apex.add(rdata.target)
    ask(sorted(apex - set(ns_names)), False)
    return observed


def _load_dnssec():
    '''
    dns.dnssec, imported only when signatures are checked: it loads the
    optional cryptography package, whose deprecation warnings would fail
    anything that treats warnings as errors. None when it can't be
    imported.
    '''
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        try:
            return import_module('dns.dnssec')
        except ImportError:
            return None


def _validate(dnssec, rrset, rrsig, dnskeys, now):
    '''
    Check one signature cryptographically, as of a time inside its validity
    period, which is checked separately.

    :return: ``valid``, ``invalid`` or ``unsupported`` when this dnspython
             can't check the key's algorithm.
    :raises ImportError: When cryptography isn't available.
    '''
    if rrsig.algorithm not in _SUPPORTED_KEY_ALGORITHMS:
        return 'unsupported'
    candidates = [
        key
        for key in dnskeys
        if key.algorithm == rrsig.algorithm and _key_tag(key) == rrsig.key_tag
    ]
    policy = getattr(dnssec, 'default_policy', None)
    if (
        candidates
        and policy is not None
        and not any(policy.ok_to_validate(key) for key in candidates)
    ):
        return 'unsupported'
    when = min(max(now, rrsig.inception), rrsig.expiration)
    try:
        dnssec.validate_rrsig(rrset, rrsig, {rrset.name: dnskeys}, now=when)
    except dnssec.UnsupportedAlgorithm:
        return 'unsupported'
    except dnssec.ValidationFailure:
        return 'invalid'
    return 'valid'


def _dnskey(rdata):
    '''
    A served DNSKEY as a :class:`DnskeyValue`, None when it isn't a valid
    one, e.g. a protocol other than 3, which resolvers ignore, or an empty
    public key.
    '''
    try:
        return DnskeyValue(DnskeyValue.from_rdata_text(rdata.to_text()))
    except (ValueError, RdataParseError):
        return None


def _unusable_reason(rdata):
    if rdata.protocol != 3:
        return f'protocol {rdata.protocol}, not 3'
    return 'an empty public key' if not rdata.key else 'it can\'t be parsed'


def _key_tag(rdata):
    value = _dnskey(rdata)
    return None if value is None else value.key_tag


class _Zone(object):
    '''
    The facts the checks share, worked out once from what was seen.
    '''

    def __init__(
        self,
        zone_name,
        observed,
        keys,
        parent_ds,
        signing,
        enabled=None,
        in_progress=None,
        configured=False,
        ds_blocker=None,
        unreadable=None,
    ):
        self.zone_name = zone_name
        # the signing targets whose keys or state couldn't be read, nothing
        # new is published and DS records aren't changed then
        self.unreadable = unreadable
        # why the provider's state says not to publish a DS record, or that
        # it couldn't be read
        self.ds_blocker = (
            'the provider\'s keys/state couldn\'t be read: '
            f'{_list(unreadable)}'
            if unreadable
            else ds_blocker
        )
        # the provider's state comes from octoDNS's config
        self.configured = configured
        self.observed = observed
        self.keys = keys
        self.parent_ds = parent_ds
        self.signing = signing
        self.enabled = enabled
        # the provider is still applying a DNSSEC change
        self.changing = in_progress is True
        # the config says not to sign it, it's on the way to unsigned
        self.stopping = enabled is False
        # the provider's signing and settled but shows no keys, it doesn't
        # expose them
        self.keys_hidden = keys == [] and signing is True and not self.changing
        servers = observed['servers']
        self.answered = [s for s in servers if s['status'] == 'ok']
        self.signed = []
        self.unsigned = []
        for server in servers:
            evidence = _evidence(server)
            if evidence == 'signed':
                self.signed.append(server)
            elif evidence == 'unsigned':
                self.unsigned.append(server)
        # some nameserver answered the DNSKEY query, without that what the
        # provider reports alone is no evidence validators fail the zone
        self.dnskey_answered = any(
            'dnskey' in _answered(server) for server in servers
        )
        # the delegated nameservers none of whose addresses answered enough
        # to tell how they serve the zone, or whose addresses couldn't be
        # found: they may serve other keys, see plan
        told = {server['name'] for server in self.signed + self.unsigned}
        self.unchecked = sorted(
            {server['name'] for server in servers if server['name'] not in told}
            | set(observed['nameserver_errors'])
        )
        # each signed server's keys, rdata text to the key, and the served
        # keys that can't be used, they're left out of what's derived from
        # the keys but stay in the RRset for checking its signatures
        self.served = {}
        self.rdatas = {}
        self.unusable = []
        for server in self.signed:
            served = {}
            rdatas = {}
            for rdata in server['dnskey']:
                value = _dnskey(rdata)
                if value is not None:
                    served[value.to_rdata_text()] = value
                    rdatas[value.to_rdata_text()] = rdata
                else:
                    self.unusable.append(
                        f'{_label(server)}: '
                        f'{_untrusted(rdata.to_text().strip())} '
                        f'({_unusable_reason(rdata)})'
                    )
            self.served[id(server)] = served
            self.rdatas[id(server)] = rdatas
        self.has_ds = bool(parent_ds)
        # the parent's DS records of a digest type that can be checked
        # against a key
        self.checkable_ds = [
            ds
            for ds in parent_ds or []
            if ds.digest_type in DnskeyValue.MATCH_DS_DIGEST_TYPES
        ]
        # the DS records validators that accept any digest type use, see
        # _eligible_ds, and the SHA-1 ones they ignore next to stronger ones
        self.anchor_ds = _eligible_ds(parent_ds or [], _ANY)
        self.ignored_ds = [
            ds
            for ds in self.checkable_ds
            if ds.digest_type == 1
            and ds.algorithm in _SUPPORTED_KEY_ALGORITHMS
            and ds not in self.anchor_ds
        ]
        # set by the chain check when only validators that use the strongest
        # digest type fail the zone
        self.strict_broken = False
        # set by prepare
        self.checked = False
        # some signature that may lead to a DS couldn't be checked
        self.uncertain = False
        # server id to the served keys, rdata text, that sign its DNSKEY
        # records with a signature in its validity period, to ``valid`` when
        # it checked out, ``possible`` when it couldn't be checked
        self.signers = {}
        # policy to server id to whether its SOA record has a signature in
        # its validity period by a key of an algorithm the policy accepts,
        # ``valid``, ``possible`` or None
        self.soa = {}
        # server id to the algorithms of its SOA record's signatures in
        # their validity period, to ``valid`` when one checked out,
        # ``possible`` when one couldn't be checked
        self.soa_algorithms = {}
        self.current = {}
        self.assessed = []
        self._plan = False
        self._matched = {}
        # the DS records that passed proposed-ds, None when they couldn't
        # be checked
        self.proposed = None
        # the DS records proposed-ds held back, RDATA text to why
        self.held = {}

    def served_keys(self, server):
        return self.served[id(server)]

    def rdata(self, server, value):
        # the served DNSKEY rdata a key came from
        return self.rdatas[id(server)][value.to_rdata_text()]

    def all_served(self):
        ret = {}
        for server in self.signed:
            ret.update(self.served_keys(server))
        return ret

    def prepare(self, dnssec, now):
        '''
        Work out what simulating validation needs: each signed server's
        signatures checked, see :func:`_assess`, the served keys that can
        take part in validation and sign its DNSKEY records with a signature
        in its validity period, and for each validator policy whether its
        SOA record has one by a key of an algorithm the policy accepts. A
        signature that checks out is ``valid``, one that couldn't be
        checked, without cryptography or for its algorithm, ``possible``.
        Then how validators see the zone with the parent's DS records, see
        :meth:`validators`.
        '''
        self.assessed, self.checked = _assess(self, dnssec, now)
        for server, _, results in self.assessed:
            signers = {}
            for text, value in self.served_keys(server).items():
                if not _eligible_key(value):
                    continue
                signs = _signs_dnskeys(
                    self, dnssec if self.checked else None, server, value, now
                )
                if signs is not None:
                    signers[text] = signs
            self.signers[id(server)] = signers
            algorithms = {}
            for rrsig, result in results['soa']:
                if _outside(rrsig, now):
                    continue
                if result == 'valid':
                    algorithms[rrsig.algorithm] = 'valid'
                elif result in (None, 'unsupported'):
                    algorithms.setdefault(rrsig.algorithm, 'possible')
            self.soa_algorithms[id(server)] = algorithms
            for policy in _POLICIES:
                algorithms = _policy_algorithms(policy)
                found = [
                    result
                    for rrsig, result in results['soa']
                    if not _outside(rrsig, now)
                    and rrsig.algorithm in algorithms
                ]
                if 'valid' in found:
                    soa = 'valid'
                elif any(result in (None, 'unsupported') for result in found):
                    soa = 'possible'
                else:
                    soa = None
                self.soa.setdefault(policy, {})[id(server)] = soa
            # it can't be told whether some key signs, it may
            if self.checked and (
                'possible' in signers.values()
                or 'possible' in (self.soa[p][id(server)] for p in _POLICIES)
            ):
                self.uncertain = True
        self.current = self.validators(self.parent_ds or [])

    def validators(self, ds_set):
        '''
        How validators of each policy in :data:`_POLICIES` see each
        nameserver that answered signed or unsigned with a DS RRset at the
        parent, the one definition of whether a server validates every
        check uses, see :meth:`_validates`.

        :return: policy to server id to the result.
        '''
        ret = {}
        for policy in _POLICIES:
            usable = _eligible_ds(ds_set, policy)
            ret[policy] = {
                id(server): self._validates(server, usable, policy)
                for server in self.signed + self.unsigned
            }
        return ret

    def _validates(self, server, usable, policy):
        '''
        How validators of a policy see a server with the DS records they
        use: ``insecure`` when they use none, ``unsigned-zone`` when the
        server serves the zone unsigned, ``unmatched`` when no DS matches a
        served key that can take part in validation, ``unsigned`` when none
        of the keys matched signs its DNSKEY records with a signature in its
        validity period, ``soa`` when its SOA record has no valid signature
        in its validity period by a key of an algorithm they accept,
        ``secure`` when the signatures that count checked out and
        ``unverified`` when they would be secure but some of those
        couldn't be checked.
        '''
        if not usable:
            return 'insecure'
        if id(server) not in self.signers:
            return 'unsigned-zone'
        matched = [
            text
            for text, value in self.served_keys(server).items()
            if _eligible_key(value)
            and any(self.matches(value, ds) for ds in usable)
        ]
        if not matched:
            return 'unmatched'
        signs = {self.signers[id(server)].get(text) for text in matched}
        if not signs - {None}:
            return 'unsigned'
        soa = self.soa[policy][id(server)]
        if soa is None:
            return 'soa'
        if 'valid' in signs and soa == 'valid':
            return 'secure'
        return 'unverified'

    def matches(self, value, ds):
        # whether a served key matches a DS, remembered, the change the
        # report gives tries many DS RRsets
        key = (value.to_rdata_text(), _ds_key(ds))
        if key not in self._matched:
            self._matched[key] = value.matches_ds(self.zone_name, ds)
        return self._matched[key]

    def anchoring(self, ds):
        '''
        The signed servers on which a DS matches a served key that signs
        their DNSKEY records, or may, and those on which it matches a served
        key that doesn't.
        '''
        signs = []
        serves = []
        for server in self.signed:
            matched = [
                text
                for text, value in self.served_keys(server).items()
                if _eligible_key(value) and self.matches(value, ds)
            ]
            if any(text in self.signers[id(server)] for text in matched):
                signs.append(server)
            elif matched:
                serves.append(server)
        return signs, serves

    def links(self, key, ds):
        '''
        Whether a DS is for one of the provider's keys, see
        :func:`octodns.dnssec.ds_matches_key`, or through the served key it
        matches, see :meth:`reports`, when their digest types differ. None
        when that can't be told.
        '''
        match = ds_matches_key(self.zone_name, key, ds)
        if match:
            return True
        for value in self.all_served().values():
            if self.matches(value, ds):
                return self.reports(key, value)
        return match

    def in_use(self, ds):
        # the keys the provider still has in use a DS points at, or may
        return [
            key
            for key in self.keys or []
            if key['state'] not in ('retired', 'unpublished')
            and self.links(key, ds) is not False
        ]

    def wanted(self):
        '''
        The parent's DS records the checks would see gone, in order: those
        that lead to no key that signs on any server, those that match none
        of the provider's keys, those for keys it's retiring or doesn't
        publish, and those of an unsuitable digest type.
        '''
        ret = [ds for ds in self.anchor_ds if not self.anchoring(ds)[0]]
        if self.keys:
            for ds in self.parent_ds:
                keys = [key for key in self.keys if self.links(key, ds)]
                if (
                    not keys
                    and all(self.links(key, ds) is False for key in self.keys)
                    and ds.digest_type in DnskeyValue.MATCH_DS_DIGEST_TYPES
                ) or (
                    keys
                    and all(
                        key['state'] in ('retired', 'unpublished')
                        for key in keys
                    )
                ):
                    ret.append(ds)
        ret += [
            ds
            for ds in self.parent_ds
            if ds.digest_type not in DnskeyValue.DS_DIGEST_TYPES
        ]
        seen = set()
        return [
            ds
            for ds in ret
            if _ds_key(ds) not in seen and not seen.add(_ds_key(ds))
        ]

    def no_worse(self, after):
        '''
        Whether how validators see the zone with another DS RRset, see
        :meth:`validators`, is no worse than with the parent's for every
        policy on every server: ``secure`` where it was, otherwise as it
        was, ``secure``, or ``insecure`` for validators that treat the SHA-1
        signing algorithms as unsupported.
        '''
        return all(
            result == 'secure'
            or (
                self.current[policy][sid] != 'secure'
                and (
                    result == self.current[policy][sid]
                    or (result == 'insecure' and not policy[1])
                )
            )
            for policy, servers in after.items()
            for sid, result in servers.items()
        )

    def _after(self, add=(), remove=()):
        # how validators would see the zone after a change, None when a DS
        # to remove points at a key the provider still has in use and no
        # DS left does
        removed = {_ds_key(ds) for ds in remove}
        after = [
            ds for ds in self.parent_ds if _ds_key(ds) not in removed
        ] + list(add)
        for ds in remove:
            for key in self.in_use(ds):
                if not any(self.links(key, other) for other in after):
                    return None
        return self.validators(after)

    def reports(self, key, value):
        '''
        Whether one of the provider's keys is a served key: by its DNSKEY,
        else by any of its DS records whose digest type can be checked, in
        that DS's own digest type. None when that can't be told, the
        provider only reports the key by DS records of digest types that
        can't be checked and they have the served key's tag and algorithm.
        '''
        if key['dnskey'] is not None:
            return key['dnskey'].to_rdata_text() == value.to_rdata_text()
        checkable = [
            ds
            for ds in key['ds']
            if ds.digest_type in DnskeyValue.MATCH_DS_DIGEST_TYPES
        ]
        if any(self.matches(value, ds) for ds in checkable):
            return True
        if (
            not checkable
            and key['key_tag'] == value.key_tag
            and key['algorithm'] == value.algorithm
        ):
            return None
        return False

    def in_service(self, key, value):
        # whether the provider has one of its keys in use as a key signing
        # key, its DS one to publish as far as its state goes, see
        # key_ds_blocker, the served key it is gives the DS
        return key.get('role') != 'zsk' and (
            key_ds_blocker(key, value.ds(self.zone_name)) is None
        )

    def rollover_ds(self):
        '''
        The DS records one of which may be published in a single-key
        rollover or repair, see :meth:`plan`: for a key signing key, a
        served key with the SEP flag whose signature over the DNSKEY records
        checked out on every server, not of a SHA-1 signing algorithm, that
        the provider has in use and doesn't report as a zone signing key,
        or any
        such key when it reports no keys, see :meth:`in_service`. The
        provider's DS records for it first, then SHA-256 and SHA-384 ones, those not at the parent.
        '''
        present = {_ds_key(ds) for ds in self.parent_ds}
        server = self.signed[0]
        ret = []
        for text, signs in self.signers[id(server)].items():
            value = self.served_keys(server)[text]
            if signs != 'valid' or not value.sep:
                continue
            reported = [
                key for key in self.keys or [] if self.reports(key, value)
            ]
            if self.keys and not any(
                self.in_service(key, value) for key in reported
            ):
                continue
            candidates = [ds for key in reported for ds in key['ds']]
            candidates += [
                value.ds(self.zone_name, digest_type)
                for digest_type in DnskeyValue.DS_DIGEST_TYPES
            ]
            for ds in candidates:
                if (
                    _ds_key(ds) not in present
                    and key_ds_blocker({'state': 'active'}, ds) is None
                ):
                    present.add(_ds_key(ds))
                    ret.append(ds)
        return ret

    def blocked(self):
        '''
        Why no change to the parent's DS records can be given, see
        :meth:`plan`, None when one may be: ``unchecked`` when the
        signatures couldn't be checked, ``unsigned`` when some server
        serves the zone unsigned, ``multiple`` when the servers sign with
        different key signing keys, no one key signs on all of them and none
        validates now, so more than one new DS would be needed at once,
        ``disagree`` when they serve or sign with different keys otherwise,
        ``uncertain`` when a signature that counts couldn't be checked.
        '''
        if not self.checked:
            return 'unchecked'
        if self.unsigned:
            return 'unsigned'
        views = []
        for server in self.signed:
            sid = id(server)
            served = self.served_keys(server)
            views.append(
                (
                    frozenset(
                        text
                        for text, value in served.items()
                        if _eligible_key(value)
                    ),
                    frozenset(
                        text
                        for text, signs in self.signers[sid].items()
                        if signs == 'valid'
                    ),
                )
            )
        if len(set(views)) > 1:
            seps = [
                {text for text in signers if self.served_keys(server)[text].sep}
                for server, (_, signers) in zip(self.signed, views)
            ]
            if (
                all(seps)
                and not set.intersection(*seps)
                and 'secure' not in self.current[_ANY].values()
            ):
                return 'multiple'
            return 'disagree'
        if self.uncertain:
            return 'uncertain'
        return None

    def plan(self, held=True):
        '''
        The one change to the parent's DS RRset the report gives, as (add,
        remove), every check that gives DS change advice renders it, see
        :func:`_plan_advice`. Only when nothing stands in the way, see
        :meth:`blocked`, and the parent has DS records, a first one is the
        enable flow's, and only of two shapes:

        - removing DS records :meth:`wanted` gone, all of them or else only
          those that lead to no key that signs, when the rest leave the
          zone :meth:`no_worse`;
        - publishing one DS from :meth:`rollover_ds` that would validate
          the zone on its own, then removing those :meth:`wanted` gone, or
          none, when both the RRset with it added and the one after the
          removals are no worse.

        Of those that leave no validator seeing it as bogus anywhere, it's
        ``secure`` or, for validators that treat the SHA-1 signing
        algorithms as unsupported, ``insecure``, and that leave it
        ``secure`` in more places or remove something, the one that's secure everywhere, then
        secure in the most places, then removes the most, then adds
        nothing. None when there's none.

        While a delegated nameserver wasn't checked, see :attr:`unchecked`,
        it may rely on DS records the others don't: removing one could
        break it, and so could adding one, a stronger digest type makes
        validators ignore weaker ones, so no change is given.

        When some nameserver serves the zone unsigned and validators can't
        use any of the parent's DS records, removing them all is the
        change: validators see the zone the same with or without them.

        :param held: False for the change there'd be with every nameserver
                     checked.
        '''
        if held and self.unchecked:
            return None
        if self._plan is False:
            self._plan = self._make_plan()
        return self._plan

    def _make_plan(self):
        if self.parent_ds and not self.anchor_ds and self.unsigned:
            return ((), list(self.parent_ds))
        if self.blocked() or not self.parent_ds:
            return None

        def secure(results):
            return sum(
                result == 'secure'
                for servers in results.values()
                for result in servers.values()
            )

        total = len(_POLICIES) * len(self.signed)
        wanted = self.wanted()
        dead = [ds for ds in wanted if not self.anchoring(ds)[0]]
        options = []
        for remove in (wanted, dead):
            after = self._after(remove=remove) if remove else None
            if after and self.no_worse(after):
                options.append(((), remove, after))
                break
        for ds in self.rollover_ds():
            added = self._after(add=(ds,))
            if (
                not self.no_worse(added)
                or _alone(self, ds)
                or self.displaces(ds)
            ):
                continue
            after = self._after(add=(ds,), remove=wanted) if wanted else None
            if after and self.no_worse(after):
                options.append(((ds,), wanted, after))
            else:
                options.append(((ds,), [], added))
        # a change leaves no validator seeing the zone as bogus anywhere,
        # and does something
        options = [
            option
            for option in options
            if all(
                result == 'secure' or (result == 'insecure' and not policy[1])
                for policy, servers in option[2].items()
                for result in servers.values()
            )
            and (option[1] or secure(option[2]) > secure(self.current))
        ]
        if not options:
            return None
        add, remove, _ = max(
            options,
            key=lambda option: (
                secure(option[2]) == total,
                secure(option[2]),
                len(option[1]),
                -len(option[0]),
            ),
        )
        return (add, remove)

    def displaces(self, ds):
        '''
        Without the provider's keys, the parent's DS records that adding a
        DS would make validators of some policy ignore, see
        :func:`_eligible_ds`: a key rollover may still need them, so the
        addition isn't made. Empty with the provider's keys.
        '''
        if self.keys:
            return []
        after = self.parent_ds + [ds]
        ret = []
        for policy in _POLICIES:
            kept = {_ds_key(other) for other in _eligible_ds(after, policy)}
            for other in _eligible_ds(self.parent_ds, policy):
                if _ds_key(other) not in kept and other not in ret:
                    ret.append(other)
        return ret

    def modern(self):
        '''
        Whether every signed server has a key of an algorithm other than the
        SHA-1 ones whose signature over its DNSKEY records checked out.
        '''
        return bool(self.signed) and all(
            any(
                signs == 'valid'
                and self.served_keys(server)[text].algorithm
                not in _SHA1_ALGORITHMS
                for text, signs in self.signers[id(server)].items()
            )
            for server in self.signed
        )

    def incoming(self):
        '''
        Whether a key signing key the provider has in use is served but
        doesn't sign the DNSKEY records on every signed server yet.
        '''
        for key in self.keys or []:
            for server in self.signed:
                for text, value in self.served_keys(server).items():
                    if (
                        value.sep
                        and self.reports(key, value)
                        and self.in_service(key, value)
                        and self.signers[id(server)].get(text) != 'valid'
                    ):
                        return True
        return False

    def leftover(self):
        # the DS records :meth:`wanted` gone that the plan leaves
        plan = self.plan() or ((), ())
        removed = {_ds_key(ds) for ds in plan[1]}
        return [ds for ds in self.wanted() if _ds_key(ds) not in removed]

    def observed_anchors(self):
        '''
        What each of the parent's DS records that validators can use leads
        to on the signed servers, in words.
        '''
        parts = []
        for ds in self.anchor_ds:
            signs, serves = self.anchoring(ds)
            text = f'{ds.to_rdata_text()} points at key tag {ds.key_tag}'
            if signs:
                parts.append(
                    f'{text}, which signs the [[dnskey]] on '
                    f'{_list(_label(s) for s in signs)}'
                )
            if serves:
                parts.append(
                    f'{text}, which {_list(_label(s) for s in serves)} '
                    'serve but don\'t sign the [[dnskey]] with'
                )
            if not signs and not serves:
                parts.append(
                    f'{ds.to_rdata_text()} matches no key the nameservers '
                    'serve'
                )
        return '; '.join(parts)


_QUERIES = ('soa', 'dnskey', 'ns')

# The validator policies the checks simulate, as (only uses the strongest
# DS digest type present, still accepts the SHA-1 signing algorithms):
# validators that use any digest type the parent has, or only the strongest
# one present, and that still accept RSASHA1 and RSASHA1-NSEC3-SHA1, or
# treat them as unsupported as RFC 9905 has their operators do.
_ANY = (False, True)
_STRONGEST = (True, True)
_CURRENT_ANY = (False, False)
_CURRENT_STRONGEST = (True, False)
_POLICIES = (_ANY, _STRONGEST, _CURRENT_ANY, _CURRENT_STRONGEST)

# How strong each DS digest type that can be checked is, SHA-1, SHA-256
# and SHA-384.
_DIGEST_STRENGTH = {1: 1, 2: 2, 4: 3}
_DIGEST_NAMES = {1: 'SHA-1', 2: 'SHA-256', 4: 'SHA-384'}

# Signing algorithms that use SHA-1. RFC 9905 deprecates them: DS records
# mustn't be created for them, and validating resolver operators are to
# treat them as unsupported, while resolver implementations keep validating
# them. Many deployed resolvers still do.
_SHA1_ALGORITHMS = DnskeyValue.NO_DS_ALGORITHMS

# The key algorithms validators support, the one definition used both for
# checking signatures and for which DS records count: RSAMD5, DSA, GOST and
# unknown algorithms aren't checked and their DS records are disregarded
# (RFC 6840 section 5.2). The SHA-1 ones are still checked and their DS
# records still count when choosing the strongest digest type, some
# validators still use them, the verdict accounts for current guidance.
_SUPPORTED_KEY_ALGORITHMS = {8, 10, 13, 14, 15, 16} | set(_SHA1_ALGORITHMS)


def _policy_algorithms(policy):
    # the key algorithms validators of a policy support
    if policy[1]:
        return _SUPPORTED_KEY_ALGORITHMS
    return _SUPPORTED_KEY_ALGORITHMS - set(_SHA1_ALGORITHMS)


def _eligible_key(value):
    '''
    Whether a served key can take part in validation: a zone key, not
    revoked, protocol 3 and an algorithm validators support. The one test
    every check uses, others are only reported.
    '''
    return bool(
        value.flags & DnskeyValue.ZONE_KEY_FLAG
        and not value.flags & DnskeyValue.REVOKE_FLAG
        and value.protocol == DnskeyValue.PROTOCOL
        and value.algorithm in _SUPPORTED_KEY_ALGORITHMS
    )


def _eligible_ds(ds_set, policy):
    '''
    The DS records validators of a policy use, the one filter every check
    uses, others are only reported: of a digest type that can be checked,
    for a key algorithm they support (RFC 6840 section 5.2), the SHA-1 ones
    ignored when there's a stronger one (RFC 4509 section 3) and, for those
    that only use the strongest digest type present, only those.
    '''
    algorithms = _policy_algorithms(policy)
    usable = [
        ds
        for ds in ds_set
        if ds.digest_type in _DIGEST_STRENGTH and ds.algorithm in algorithms
    ]
    if any(ds.digest_type != 1 for ds in usable):
        usable = [ds for ds in usable if ds.digest_type != 1]
    if policy[0] and usable:
        top = max(_DIGEST_STRENGTH[ds.digest_type] for ds in usable)
        usable = [
            ds for ds in usable if _DIGEST_STRENGTH[ds.digest_type] == top
        ]
    return usable


def _ds_key(ds):
    # what makes two DS records the same, ignoring the digest's case
    return (ds.key_tag, ds.algorithm, ds.digest_type, ds.digest.lower())


def _answered(server):
    # the queries a server answered authoritatively
    return server.get('answered', _QUERIES if server['status'] == 'ok' else ())


def _evidence(server):
    '''
    Whether a server's answers show it serves the zone ``signed`` or
    ``unsigned``, None when it didn't answer enough to tell. An answer
    without signatures is enough to tell it's unsigned, even when a later
    query failed.
    '''
    answered = _answered(server)
    if 'soa' in answered and not (server['soa'] and server['soa_rrsig']):
        return 'unsigned'
    if 'dnskey' in answered and not (
        server['dnskey'] and server['dnskey_rrsig']
    ):
        return 'unsigned'
    if 'soa' in answered and 'dnskey' in answered:
        return 'signed'
    return None


def _unsigned_reason(server):
    if not (server['soa'] and server['soa_rrsig']):
        if 'dnskey' not in server.get('answered', _QUERIES):
            # the DNSKEY query wasn't answered
            return 'an SOA record without a signature'
    if not server['dnskey']:
        return 'no DNSKEY records'
    if not server['dnskey_rrsig']:
        return 'DNSKEY records without signatures'
    return 'an SOA record without a signature'


def _check_parent_ds(zone, parent_ds_error, method):
    if zone.parent_ds is None:
        lookup_error = (
            _untrusted(parent_ds_error)
            or 'it wasn\'t made, no parent DS records or lookup result were '
            'given'
        )
        if method == 'authoritative':
            hint = (
                'Make sure this host can reach nameservers on port 53, UDP '
                'and TCP, or set manager.dnssec.ds_lookup to resolver.'
            )
        else:
            hint = (
                'Try again, or set manager.dnssec.ds_lookup to '
                'authoritative to ask the parent\'s nameservers directly.'
            )
        return _check(
            'parent-ds',
            'skipped',
            'Couldn\'t look up the zone\'s [[dss]] at the parent',
            f'The lookup failed: {lookup_error}. Without it '
            'there\'s no '
            'telling whether [[validating]] expect the zone to be signed, so '
            f'the [[chain]] wasn\'t checked. {hint}',
        )
    if zone.parent_ds:
        where = (
            'the parent\'s nameservers'
            if method == 'authoritative'
            else 'the system\'s resolver, which may answer from its cache'
        )
        return _check(
            'parent-ds',
            'ok',
            f'The parent has {_count(zone.parent_ds, "[[ds]]", "[[dss]]")} '
            f'for the zone, found with {where}',
        )
    if zone.observed['not_delegated']:
        return _check(
            'parent-ds',
            'ok',
            'The parent has no [[ds]] for the zone, as expected while it '
            'isn\'t delegated',
        )
    if zone.stopping and (zone.signed or zone.signing):
        return _check(
            'parent-ds',
            'ok',
            'The parent has no [[ds]] for the zone, as expected while signing '
            'is being turned off',
            _stopping(zone),
        )
    # don't call it signed when nothing serves signatures
    no_ds = (
        'The zone is signed but has no [[ds]] at the parent yet'
        if zone.signed
        else 'The provider reports it\'s signing the zone, but there\'s no '
        '[[ds]] at the parent yet'
    )
    if zone.changing and (zone.signed or zone.signing):
        return _check(
            'parent-ds',
            'info',
            no_ds,
            'Until the parent publishes a DS record for one of the zone\'s '
            f'keys, resolvers treat the zone as [[insecure]]. {_IN_PROGRESS} '
            'Don\'t publish a DS record before then.',
        )
    if (zone.signed or zone.signing) and zone.ds_blocker:
        return _check(
            'parent-ds',
            'info',
            no_ds,
            'Until the parent publishes a DS record for one of the zone\'s '
            'keys, resolvers treat the zone as [[insecure]]. Don\'t publish a '
            f'DS record, {_blocker_says(zone, ": ")}.',
        )
    if zone.signed or zone.signing:
        if zone.keys_hidden and zone.proposed:
            tags = sorted({int(text.split()[0]) for text in zone.proposed})
            source = (
                f'a DS record for {"key tag" if len(tags) == 1 else "key tags"} '
                f'{_list(str(tag) for tag in tags)}, from the provider\'s '
                'console as the provider reports no keys, computed from the '
                f'served key it\'s {_list(zone.proposed)},'
            )
        elif zone.keys_hidden:
            source = (
                'a DS record for the zone\'s key signing key, from the '
                'provider\'s console as the provider reports no keys,'
            )
        elif zone.keys == []:
            source = (
                'the DS records that octodns-dnssec --output-format records '
                'shows once the provider reports its keys,'
            )
        else:
            source = (
                'the DS records that octodns-dnssec --output-format records '
                'shows,'
            )
        return _check(
            'parent-ds',
            'info',
            no_ds,
            'Until the parent publishes a DS record for one of the zone\'s '
            'keys, resolvers treat the zone as [[insecure]]. Next step: once '
            f'there are no problems or warnings here, publish {source} at the '
            'parent, usually through your registrar, then run --verify again.',
        )
    return _check(
        'parent-ds',
        'ok',
        'The parent has no [[ds]] for the zone, as expected while it isn\'t '
        'signed',
    )


def _check_parent_ds_digest(zone):
    if not zone.parent_ds:
        return None
    bad = [
        ds
        for ds in zone.parent_ds
        if ds.digest_type not in DnskeyValue.DS_DIGEST_TYPES
    ]
    if not bad:
        return _check(
            'parent-ds-digest',
            'ok',
            'Every [[ds]] at the parent uses a suitable digest type, SHA-256 '
            'or SHA-384',
        )
    sha1 = all(ds.digest_type == 1 for ds in bad)
    kind = 'a SHA-1 digest' if sha1 else 'an unsuitable digest type'
    return _check(
        'parent-ds-digest',
        'warning',
        f'The parent has a [[ds]] with {kind}',
        f'{_list(ds.to_rdata_text() for ds in bad)}. SHA-1 (digest type 1) '
        'and GOST (3) must not be used for DS records any more (RFC 8624), '
        'some validating resolvers ignore them, and a zone whose only DS '
        'records are ignored is treated as insecure. '
        + _digest_advice(zone, bad),
    )


def _digest_advice(zone, bad):
    '''
    What to do about DS records of unsuitable digest types: the report's
    change when it removes them, see :meth:`_Zone.plan`, which replaces them
    with SHA-256 ones for the same keys when that's proven. Never a new DS
    for a key of a SHA-1 signing algorithm, RFC 9905 says not to create
    those.
    '''
    plan = zone.plan()
    removed = {_ds_key(ds) for ds in plan[1]} if plan else set()
    legacy = [ds for ds in bad if ds.algorithm in _SHA1_ALGORITHMS]
    if legacy and not all(_ds_key(ds) in removed for ds in bad):
        return (
            f'{_list(ds.to_rdata_text() for ds in legacy)} '
            + ('is' if len(legacy) == 1 else 'are')
            + ' for a key using RSASHA1 or RSASHA1-NSEC3-SHA1, and RFC 9905 '
            'says not to create DS records for those algorithms, of any '
            'digest type. Next step: move the zone to algorithm 13 (ECDSA '
            'P-256), or 8 (RSA/SHA-256), at the provider first, then run '
            '--verify again, it says which DS to use in its place.'
        )
    return _planned(zone, bad)


def _no_keys(zone, id, summary):
    '''
    The skipped check for a comparison with the provider's keys when there
    are none to compare with, None when there are.
    '''
    if zone.keys is None:
        detail = (
            'The provider\'s keys aren\'t available: the zone has no signing '
            'target, or getting its DNSSEC details failed.'
        )
    elif zone.keys_hidden:
        detail = (
            'The provider reports no keys for the zone, so there\'s nothing '
            'to compare with. Some providers don\'t expose their keys, the '
            'checks against what the nameservers serve still apply.'
        )
    elif not zone.keys:
        detail = (
            'The provider reports no keys for the zone, they aren\'t '
            'available yet while it isn\'t signing it or is still applying '
            'a DNSSEC change. Run octodns-dnssec again once signing is in '
            'place. The checks against what the nameservers serve still '
            'apply.'
        )
    else:
        return None
    return _check(id, 'skipped', summary, detail)


# Said when the provider's key list and the served zone disagree but
# resolvers validate the zone.
_LIST_DISAGREES = (
    'The nameservers serve a key these match and the zone validates, so the '
    'provider\'s key list and what\'s served disagree: its API may lag '
    'behind, or the configured signing target isn\'t the provider the zone '
    'is delegated to. Work out which is right before changing the DS '
    'records at the parent, changing them to match the provider\'s list '
    'could break a zone that works.'
)


# Why the provider's key list alone is no evidence the zone fails.
_NO_DNSKEY_ANSWER = (
    'None of the zone\'s nameservers answered with its keys, see the '
    'nameservers-answer check, so'
)


def _check_parent_ds_keys(zone, validates=False):
    if not zone.parent_ds:
        return []
    skipped = _no_keys(
        zone,
        'parent-ds-keys',
        'The parent\'s [[dss]] weren\'t compared with the provider\'s keys',
    )
    if skipped:
        return [skipped]
    matched = {}
    unmatched = []
    unverified = []
    for ds in zone.parent_ds:
        results = [(key, zone.links(key, ds)) for key in zone.keys]
        keys = [key for key, match in results if match]
        if keys:
            matched[ds.to_rdata_text()] = keys
        elif any(match is None for _, match in results):
            unverified.append(ds)
        else:
            unmatched.append(ds)
    checks = []
    # every DS is known to match none of the provider's keys
    none = unmatched and not matched and not unverified
    if none and validates:
        checks.append(
            _check(
                'parent-ds-keys',
                'warning',
                'None of the parent\'s [[dss]] match a key the provider '
                'reports, though the zone validates',
                f'{_list(ds.to_rdata_text() for ds in unmatched)}. '
                + (
                    'They\'re likely for an old key. '
                    + _planned(zone, unmatched)
                    if _removes(zone, unmatched)
                    else _LIST_DISAGREES
                ),
            )
        )
    elif none and not zone.anchor_ds:
        # validators disregard them, see the chain check
        algorithms = [
            ds
            for ds in unmatched
            if ds.algorithm not in _SUPPORTED_KEY_ALGORITHMS
        ]
        digests = [ds for ds in unmatched if ds not in algorithms]
        why = []
        if algorithms:
            why.append(
                f'{_list(ds.to_rdata_text() for ds in algorithms)} '
                + ('is' if len(algorithms) == 1 else 'are')
                + ' for key algorithms validators don\'t support'
            )
        if digests:
            why.append(
                f'{_list(ds.to_rdata_text() for ds in digests)} '
                + ('uses' if len(digests) == 1 else 'use')
                + ' a digest type validators, and this check, can\'t use'
            )
        checks.append(
            _check(
                'parent-ds-keys',
                'warning',
                'None of the parent\'s [[dss]] match a key the provider '
                'reports',
                f'{"; ".join(why)}. So validators disregard them and treat '
                'the zone as [[insecure]], see the chain check. '
                + _planned(zone, unmatched),
            )
        )
    elif none and not zone.dnskey_answered:
        # the provider's key list alone is no evidence validators fail it
        checks.append(
            _check(
                'parent-ds-keys',
                'warning',
                'None of the parent\'s [[dss]] match a key the provider '
                'reports',
                f'{_list(ds.to_rdata_text() for ds in unmatched)}. They\'re '
                'likely for an old key or another provider\'s key. '
                + _NO_DNSKEY_ANSWER
                + ' whether they serve a key these match can\'t be checked, '
                'if they don\'t the zone is [[bogus]]. '
                + _planned(zone, unmatched),
            )
        )
    elif none:
        checks.append(
            _check(
                'parent-ds-keys',
                'problem',
                'None of the parent\'s [[dss]] match a key the provider '
                'reports',
                f'{_list(ds.to_rdata_text() for ds in unmatched)}. They\'re '
                'likely for an old key or another provider\'s key. If the '
                'zone\'s nameservers don\'t serve a key they match either, '
                'see the chain check, the zone is [[bogus]]. '
                + _planned(zone, unmatched),
            )
        )
    elif unmatched:
        plan = zone.plan(held=False)
        gone = plan and {_ds_key(ds) for ds in plan[1]} >= {
            _ds_key(ds) for ds in unmatched
        }
        checks.append(
            _check(
                'parent-ds-keys',
                'warning',
                f'{len(unmatched)} of the parent\'s [[dss]] match no key the '
                'provider reports',
                f'{_list(ds.to_rdata_text() for ds in unmatched)}. '
                + (
                    'The zone validates without it, so it\'s likely left over '
                    'from an old key or another provider. '
                    if gone
                    else '--verify can\'t show the zone validates without it, '
                    'see the chain check: the provider\'s key list and what\'s '
                    'served may disagree, its API may lag behind, or the '
                    'configured signing target isn\'t the provider the zone is '
                    'delegated to. '
                )
                + (
                    f'{_list(ds.to_rdata_text() for ds in unverified)} can\'t '
                    'be checked against the provider\'s keys, see the '
                    'parent-ds-digest check. '
                    if unverified
                    else ''
                )
                + _planned(zone, unmatched),
            )
        )
    elif unverified:
        checks.append(
            _check(
                'parent-ds-keys',
                'warning',
                'Some of the parent\'s [[dss]] can\'t be checked against the '
                'provider\'s keys',
                f'{_list(ds.to_rdata_text() for ds in unverified)}. Their '
                'digest type isn\'t one octoDNS can check, SHA-1, SHA-256 or '
                'SHA-384, or the provider only reports the key by DS records '
                'of other digest types, see the parent-ds-digest check.',
            )
        )
    else:
        checks.append(
            _check(
                'parent-ds-keys',
                'ok',
                'Every [[ds]] at the parent matches a key the provider '
                'reports',
            )
        )
    if matched:
        checks.append(
            _check_parent_ds_key_state(zone, matched, validates, unverified)
        )
    return checks


def _check_parent_ds_key_state(zone, matched, validates=False, unverified=()):
    retired = []
    unpublished = []
    good = False
    for ds, keys in matched.items():
        states = {key['state'] for key in keys}
        if states - {'retired', 'unpublished'}:
            good = True
        elif 'retired' in states:
            retired.append(ds)
        else:
            unpublished.append(ds)
    if not retired and not unpublished:
        return _check(
            'parent-ds-key-state',
            'ok',
            'The parent\'s [[dss]] point at keys the provider has in use',
        )
    parts = []
    if retired:
        parts.append(f'for retired keys: {_list(retired)}')
    if unpublished:
        parts.append(
            'for keys that aren\'t in the zone\'s DNSKEY set: '
            f'{_list(unpublished)}'
        )
    detail = f'The parent has DS records {"; ".join(parts)}. '
    old = [
        ds
        for ds in zone.parent_ds
        if ds.to_rdata_text() in retired + unpublished
    ]
    if good:
        return _check(
            'parent-ds-key-state',
            'warning',
            'The parent has a [[ds]] for a key the provider is retiring or '
            'doesn\'t publish',
            detail
            + 'Another DS points at a key in use. '
            + _planned(zone, old),
        )
    if validates:
        return _check(
            'parent-ds-key-state',
            'warning',
            'The parent\'s [[dss]] only point at keys the provider is '
            'retiring or doesn\'t publish, though the zone validates',
            detail
            + (
                _planned(zone, old)
                if _removes(zone, old)
                else (
                    _unproven(zone)
                    if zone.blocked() or _waiting_algorithm(zone)
                    else (
                        (
                            'The key the provider has in use doesn\'t sign the '
                            'zone\'s keys yet, so keep the DS records at the parent '
                            'as they are until it does, then run --verify again.'
                        )
                        if zone.incoming()
                        else _LIST_DISAGREES.replace(
                            'serve a key these match',
                            'serve and sign with these keys',
                        )
                    )
                )
            ),
        )
    if not zone.anchor_ds:
        # validators use none of them, retiring the key changes nothing
        return _check(
            'parent-ds-key-state',
            'warning',
            'The parent\'s [[dss]] only point at keys the provider is '
            'retiring or doesn\'t publish',
            detail
            + 'Validators can\'t use any of the parent\'s DS records, so the '
            'zone is [[insecure]] either way, see the parent-ds-keys check. '
            + _planned(zone, old),
        )
    possible = [ds for ds in unverified if zone.in_use(ds)]
    if not zone.dnskey_answered and possible:
        # the provider's state alone is no evidence validators fail it
        return _check(
            'parent-ds-key-state',
            'warning',
            'The parent has a [[ds]] for a key the provider is retiring or '
            'doesn\'t publish',
            detail
            + 'The parent\'s DS records may include one for a key in use: '
            f'{_list(ds.to_rdata_text() for ds in possible)} can\'t be '
            'checked against the provider\'s keys without the nameservers\' '
            'answers. '
            + _NO_DNSKEY_ANSWER
            + ' whether the zone validates can\'t be checked. '
            + _planned(zone, old),
        )
    if not zone.dnskey_answered:
        # the provider's state alone is no evidence validators fail it
        return _check(
            'parent-ds-key-state',
            'warning',
            'The parent\'s [[dss]] only point at keys the provider is '
            'retiring or doesn\'t publish',
            detail
            + _NO_DNSKEY_ANSWER
            + ' whether the zone still validates can\'t be checked. When the '
            'provider stops publishing the key the zone becomes [[bogus]]. '
            + _planned(zone, old),
        )
    if possible:
        # those may point at a key in use
        return _check(
            'parent-ds-key-state',
            'warning',
            'The parent has a [[ds]] for a key the provider is retiring or '
            'doesn\'t publish',
            detail
            + f'{_list(ds.to_rdata_text() for ds in possible)} can\'t be '
            'checked against the provider\'s keys, it may point at a key in '
            'use. ' + _planned(zone, old),
        )
    return _check(
        'parent-ds-key-state',
        'problem',
        'The parent\'s [[dss]] only point at keys the provider is retiring or '
        'doesn\'t publish',
        detail + 'When the provider stops publishing the key the zone '
        'becomes [[bogus]]. ' + _planned(zone, old),
    )


def _check_undelegated(zone):
    not_delegated = zone.observed['not_delegated']
    parent = not_delegated['parent']
    zone_name = zone.zone_name
    label = _name_text(
        dns.name.from_text(zone_name).relativize(dns.name.from_text(parent))
    )
    if not_delegated['exists']:
        found = (
            f'The nameservers for {parent} answer for {zone_name} themselves '
            f'and have no NS records for it'
        )
    else:
        found = (
            f'The nameservers for {parent} say {zone_name} doesn\'t exist, '
            'there are no NS records for it'
        )
    octodns = (
        f'If {parent} is managed with octoDNS, they go in its zone config as '
        f'an NS record named {label}'
    )
    if zone.has_ds:
        return _check(
            'delegation',
            'warning',
            'The parent has a [[ds]] for the zone but doesn\'t delegate it',
            f'{found}, so resolvers never reach the zone\'s nameservers and '
            f'answer from {parent} instead. A DS record only means something '
            'alongside a [[delegation]], so this one has no effect yet. Next '
            f'step: add NS records for {zone_name} to {parent}, pointing at '
            f'the signing provider\'s nameservers. {octodns}, next to the DS '
            'record. '
            + _ds_advice(
                zone,
                'If the zone isn\'t meant to be delegated, remove the DS record '
                'instead.',
                remove=True,
            ),
        )
    return _check(
        'delegation',
        'info',
        'The zone isn\'t delegated from its parent',
        f'{found}, so resolvers don\'t use the zone or its nameservers yet. '
        f'Next step: add NS records for {zone_name} to {parent}, pointing at '
        f'the provider\'s nameservers. {octodns}. '
        + _ds_advice(
            zone,
            'Publish a DS record only once the [[delegation]] is in place and '
            '--verify shows the zone served signed.',
        ),
    )


def _undelegated_skip(id, summary):
    return _check(id, 'skipped', summary, _UNDELEGATED_REASON)


def _check_delegation(zone):
    observed = zone.observed
    delegation = observed['delegation']
    if observed['not_delegated']:
        return _check_undelegated(zone)
    if delegation is None:
        return _check(
            'delegation',
            'skipped',
            'Couldn\'t find the zone\'s [[delegation]] at the parent',
            f'The lookup failed: {observed["delegation_error"]}. '
            'The zone\'s nameservers weren\'t checked. ' + _DIRECT_HINT,
        )
    # names are compared, and shown, lower cased, DNS names aren't case
    # sensitive
    parent = {name.lower() for name in delegation['nameservers']}
    if delegation['shared']:
        return _check(
            'delegation',
            'info',
            'The parent\'s nameservers serve the zone too, so its '
            '[[delegation]] can\'t be seen on its own',
            'They answered for the zone itself, with its own NS records, '
            f'{_list(sorted(parent))}. Make sure the NS records at the '
            'parent match these, e.g. in the parent zone\'s config.',
        )
    by_server = {}
    for server in zone.answered:
        if server['ns'] is not None:
            names = tuple(
                sorted({_name_text(r.target).lower() for r in server['ns']})
            )
            by_server.setdefault(names, []).append(_label(server))
    if not by_server:
        return _check(
            'delegation',
            'skipped',
            'Couldn\'t get the zone\'s own NS records from its nameservers',
            'None of them answered for the zone, see the nameserver check, '
            'so the parent\'s [[delegation]] couldn\'t be compared with them.',
        )
    apex = set()
    for names in by_server:
        apex.update(names)
    notes = []
    if parent - apex:
        notes.append(f'Only at the parent: {_list(sorted(parent - apex))}.')
    if apex - parent:
        notes.append(f'Only in the zone: {_list(sorted(apex - parent))}.')
    if len(by_server) > 1:
        notes.append(
            'The nameservers disagree about the zone\'s NS records: '
            + '; '.join(
                f'{_list(servers)} have {_list(names)}'
                for names, servers in sorted(by_server.items())
            )
            + '.'
        )
    if notes:
        return _check(
            'delegation',
            'warning',
            'The nameservers in the parent\'s [[delegation]] don\'t match the '
            'zone\'s own NS records',
            ' '.join(notes) + ' Resolvers may use either list, so every '
            'nameserver in both has to serve the zone, signed the same way '
            'once there\'s a DS at the parent. Bring them in line: change the '
            'parent\'s NS records through your registrar and the zone\'s own '
            'NS records in your config. After a change, wait at least the '
            'old NS records\' TTL before relying on it.',
        )
    return _check(
        'delegation',
        'ok',
        'The parent\'s [[delegation]] matches the zone\'s own NS records, '
        f'{_count(parent, "nameserver", "nameservers")}',
    )


def _check_nameservers_answer(zone):
    observed = zone.observed
    if observed['not_delegated']:
        return _undelegated_skip(
            'nameservers-answer', 'The zone\'s nameservers weren\'t checked'
        )
    if observed['delegation'] is None:
        return None
    servers = observed['servers']
    if not zone.answered:
        problems = [f'{_label(s)}: {s["error"]}' for s in servers]
        problems.extend(
            f'{name}: {error}'
            for name, error in observed['nameserver_errors'].items()
        )
        return _check(
            'nameservers-answer',
            'skipped',
            'None of the zone\'s nameservers answered for it',
            f'{"; ".join(problems)}. Either they\'re all down or broken, '
            'which would stop the zone resolving, or they can\'t be reached '
            'from here. ' + _DIRECT_HINT,
        )
    failed = [
        f'{_label(s)}: {s["error"]}'
        for s in servers
        if s['status'] in ('no-answer', 'lame')
    ]
    failed.extend(
        f'{name}: {error}'
        for name, error in observed['nameserver_errors'].items()
    )
    # nameservers none of whose addresses can be reached from here at all,
    # one that also timed out or answered badly is listed above
    statuses = {}
    for server in servers:
        statuses.setdefault(server['name'], set()).add(server['status'])
    unchecked = sorted(
        name for name, found in statuses.items() if found == {'unreachable'}
    )
    failed.extend(
        f'{name}: none of its addresses can be reached from here, it wasn\'t '
        'checked'
        for name in unchecked
    )
    if failed:
        return _check(
            'nameservers-answer',
            'warning',
            'Some of the zone\'s nameservers didn\'t answer for it properly',
            f'{"; ".join(failed)}. Resolvers that try these waste time '
            'before trying the others, and if none of the others work the '
            'zone stops resolving. Fix them, or take them out of the zone\'s '
            '[[delegation]].',
        )
    unreachable = [s for s in servers if s['status'] == 'unreachable']
    if unreachable:
        return _check(
            'nameservers-answer',
            'info',
            'Some nameserver addresses can\'t be reached from here and '
            'weren\'t checked',
            f'{_list(sorted(_label(s) for s in unreachable))}, often IPv6 '
            'addresses on a host without IPv6. Every nameserver answered at '
            'another address. Run --verify from a host that can reach them to '
            'check those too.',
        )
    return _check(
        'nameservers-answer',
        'ok',
        'Every nameserver address answered for the zone, '
        f'{len(zone.answered)} in all',
    )


def _no_usable_ds(zone):
    # how there's no DS at the parent that counts
    if zone.has_ds:
        return 'no DS validators can use at the parent'
    return 'no DS record at the parent'


def _check_nameservers_signed(zone):
    if zone.observed['not_delegated']:
        return _undelegated_skip(
            'nameservers-signed',
            'Whether the nameservers serve the zone signed wasn\'t checked',
        )
    if not zone.answered and not zone.signed and not zone.unsigned:
        return None
    unsigned = [
        f'{_label(s)} serves {_unsigned_reason(s)}' for s in zone.unsigned
    ]
    if not zone.signed:
        if zone.has_ds and not zone.anchor_ds:
            # validators disregard them, see the chain check
            return _check(
                'nameservers-signed',
                'warning',
                'None of the nameservers serve the zone signed, and the '
                'parent has [[dss]] validators can\'t use',
                f'{"; ".join(unsigned)}. Validators disregard '
                f'{_list(ds.to_rdata_text() for ds in zone.parent_ds)} and '
                'treat the zone as [[insecure]]. '
                + _planned(zone, zone.parent_ds),
            )
        if zone.has_ds:
            return _check(
                'nameservers-signed',
                'problem',
                'The parent has a [[ds]] but none of the nameservers serve '
                'the zone signed',
                f'{"; ".join(unsigned)}. [[validating]] expect '
                '[[rrsig]] because of the DS record, find none, and treat '
                'the zone as [[bogus]]. '
                + _ds_advice(
                    zone,
                    'Finish turning signing on at the provider whose '
                    'nameservers these are, or remove the DS at the parent.',
                    remove=True,
                    emergency=True,
                    alternative='Finish turning signing on at the provider '
                    'whose nameservers these are.',
                ),
            )
        if zone.stopping and zone.signing:
            return _check(
                'nameservers-signed',
                'info',
                'None of the nameservers serve the zone signed, as expected '
                'while signing is being turned off',
                'The provider still reports it\'s signing the zone, it '
                'should catch up. ' + _stopping(zone),
            )
        if zone.signing and zone.changing:
            return _check(
                'nameservers-signed',
                'info',
                'The provider reports it\'s signing the zone, but none of the '
                'nameservers serve [[rrsig]] yet',
                f'{_IN_PROGRESS} Don\'t publish a DS record before then.',
            )
        if zone.signing:
            return _check(
                'nameservers-signed',
                'warning',
                'The provider reports it\'s signing the zone, but none of the '
                'nameservers serve [[rrsig]] yet',
                'Signing may still be starting up at the provider, or the '
                'zone\'s [[delegation]] points at nameservers that aren\'t '
                'the signing provider\'s. Don\'t publish a DS record until '
                'this passes.',
            )
        return _check(
            'nameservers-signed',
            'info',
            'None of the nameservers serve the zone signed, it isn\'t signed',
        )
    if not zone.unsigned:
        return _check(
            'nameservers-signed',
            'ok',
            'Every nameserver address serves the zone signed, with [[dnskey]] '
            f'and [[rrsig]], {len(zone.signed)} in all',
        )
    if zone.anchor_ds:
        return _check(
            'nameservers-signed',
            'problem',
            'Some nameservers serve the zone unsigned while the parent has a '
            '[[ds]]',
            f'{"; ".join(unsigned)}. Resolvers that reach them get answers '
            'without signatures and treat the zone as [[bogus]], so it fails '
            'for some users some of the time. This happens when more than '
            'one provider serves the zone but only one signs it. Take the '
            'unsigned provider\'s nameservers out of the zone\'s '
            + _ds_advice(
                zone,
                '[[delegation]], at the parent and in the zone\'s NS records, '
                'or remove the DS until they\'re gone.',
                remove=True,
                emergency=True,
                alternative='[[delegation]], at the parent and in the zone\'s '
                'NS records.',
            ),
        )
    if zone.changing or zone.stopping:
        return _check(
            'nameservers-signed',
            'info',
            'Some nameservers serve the zone unsigned',
            f'{"; ".join(unsigned)}. That\'s harmless while there\'s '
            + _no_usable_ds(zone)
            + '. '
            + (_stopping(zone) if zone.stopping else _IN_PROGRESS),
        )
    return _check(
        'nameservers-signed',
        'warning',
        'Some nameservers serve the zone unsigned',
        f'{"; ".join(unsigned)}. That\'s harmless while there\'s '
        + _no_usable_ds(zone)
        + ', but publishing one now would break the zone for resolvers that '
        'reach these. '
        + _ds_advice(
            zone,
            'Make sure only the signing provider\'s nameservers are in the '
            'zone\'s [[delegation]] before you publish a DS.',
            alternative='Make sure only the signing provider\'s nameservers '
            'are in the zone\'s [[delegation]].',
        ),
    )


def _check_dnskey_consistent(zone):
    if len(zone.signed) < 2:
        return None
    sets = {}
    for server in zone.signed:
        tags = tuple(
            sorted(k.key_tag for k in zone.served_keys(server).values())
        )
        names = tuple(sorted(zone.served_keys(server)))
        sets.setdefault(names, (tags, []))[1].append(_label(server))
    if len(sets) == 1:
        tags = next(iter(sets.values()))[0]
        return _check(
            'dnskey-consistent',
            'ok',
            'All nameservers serve the same [[dnskey]], key tags '
            f'{_list(tags)}',
        )
    return _check(
        'dnskey-consistent',
        'warning',
        'The nameservers serve different [[dnskey]]',
        '; '.join(
            f'{_list(servers)} serve key tags {_list(tags)}'
            for tags, servers in sorted(sets.values())
        )
        + '. That\'s normal for a short while after a key change, while the '
        'nameservers catch up. If it lasts, some nameservers aren\'t getting '
        'the provider\'s updates or another signer serves them, and '
        'resolvers get different answers depending on which one they ask.',
    )


def _check_dnskey_unusable(zone):
    if not zone.unusable:
        return None
    return _check(
        'dnskey-unusable',
        'warning',
        'Some nameservers serve [[dnskey]] that can\'t be used',
        f'{"; ".join(zone.unusable)}. Resolvers ignore a key like this, the '
        'other checks leave it out too. It doesn\'t break anything by itself, '
        'but it\'s a sign of a fault at the signer: if it was meant to be the '
        'zone\'s key, the zone fails once nothing else signs it. Contact the '
        'provider.',
    )


def _plain_zsk(value):
    # a zone key without SEP that isn't revoked
    return (
        bool(value.flags & DnskeyValue.ZONE_KEY_FLAG)
        and not value.sep
        and not value.flags & DnskeyValue.REVOKE_FLAG
    )


def _only_unreported_zsks(keys, extra):
    '''
    True when every served key the provider doesn't report is a plain zone
    signing key and the provider reports no zone signing keys at all, it
    only shows its key signing keys. A key reported only by its DS counts
    as a key signing key.
    '''
    if not all(_plain_zsk(value) for value in extra):
        return False
    for key in keys:
        if key['role'] == 'zsk':
            return False
        if key['dnskey'] is not None and not key['dnskey'].sep:
            return False
    return True


def _check_dnskey_provider(zone):
    if not zone.signed:
        return None
    skipped = _no_keys(
        zone,
        'dnskey-provider',
        'The served [[dnskey]] weren\'t compared with the provider\'s keys',
    )
    if skipped:
        return skipped
    missing, extra = _provider_diff(zone)
    if not missing and extra and _only_unreported_zsks(zone.keys, extra):
        # some providers' APIs, e.g. Route 53's, only show the key signing
        # keys, the zone signing keys they serve aren't a mismatch
        return _check(
            'dnskey-provider',
            'ok',
            'The served [[dnskey]] match the keys the provider reports, it '
            'doesn\'t report its zone signing keys, key tags '
            f'{_list(sorted(value.key_tag for value in extra))}',
        )
    extra = sorted(value.key_tag for value in extra)
    if not missing and not extra:
        return _check(
            'dnskey-provider',
            'ok',
            'The served [[dnskey]] match the keys the provider reports',
        )
    notes = []
    if missing:
        notes.append(
            'The provider reports keys that the nameservers don\'t serve, key '
            f'tags {_list(sorted(missing))}.'
        )
    if extra:
        notes.append(
            'The nameservers serve keys the provider doesn\'t report, key '
            f'tags {_list(extra)}.'
        )
    return _check(
        'dnskey-provider',
        'warning',
        'The served [[dnskey]] don\'t match the keys the provider reports',
        ' '.join(notes) + ' This is usually a key rollover in progress, '
        'another signer serving some of the nameservers, or the provider\'s '
        'API lagging behind what it serves. Run this again in a while; if it '
        'lasts, check the zone\'s keys in the provider\'s console.',
    )


def _provider_diff(zone):
    '''
    The provider's keys the nameservers don't serve, key tags, and the
    served keys it doesn't report, see :meth:`_Zone.reports`.
    '''
    served = zone.all_served()
    reported = set()
    missing = []
    for key in zone.keys:
        found = False
        for text, value in served.items():
            if zone.reports(key, value):
                reported.add(text)
                found = True
        # a retired key may or may not still be in the DNSKEY RRset
        if not found and key['state'] not in ('retired', 'unpublished'):
            missing.append(key['key_tag'])
    extra = [value for text, value in served.items() if text not in reported]
    return missing, extra


def _provider_mismatch(zone):
    '''
    Whether the provider's key list and what's served or at the parent
    don't line up, what the dnskey-provider and parent-ds-keys checks warn
    about: a key one side has and the other doesn't, other than zone signing
    keys a provider doesn't report, or a DS at the parent that matches none
    of the provider's keys.
    '''
    missing, extra = _provider_diff(zone)
    if missing or (extra and not _only_unreported_zsks(zone.keys, extra)):
        return True
    return any(
        ds.digest_type in DnskeyValue.MATCH_DS_DIGEST_TYPES
        and all(zone.links(key, ds) is False for key in zone.keys)
        for ds in zone.parent_ds or []
    )


def _ds_matches(zone, server):
    '''
    The parent's DS records that match a key the server serves, and notes
    on those that only match a key that can't anchor the chain.
    '''
    matched = {}
    notes = []
    for ds in zone.anchor_ds:
        for value in zone.served_keys(server).values():
            if not value.matches_ds(zone.zone_name, ds):
                continue
            if not value.flags & DnskeyValue.ZONE_KEY_FLAG:
                notes.append(
                    f'{ds.to_rdata_text()} matches key tag {value.key_tag}, '
                    'which isn\'t a zone key, so resolvers ignore it'
                )
            elif value.flags & DnskeyValue.REVOKE_FLAG:
                notes.append(
                    f'{ds.to_rdata_text()} matches key tag {value.key_tag}, '
                    'which is revoked'
                )
            else:
                if not value.sep:
                    notes.append(
                        f'{ds.to_rdata_text()} matches key tag '
                        f'{value.key_tag}, which doesn\'t have the [[sep]] '
                        'set. Resolvers accept it, but it\'s usually a zone '
                        'signing key, which providers change more often, '
                        'check it\'s the key the provider means the DS for'
                    )
                matched[ds.to_rdata_text()] = value
    return matched, notes


def _check_chain(zone):
    if zone.has_ds and zone.observed['not_delegated']:
        return _undelegated_skip(
            'chain',
            'The parent\'s [[dss]] weren\'t checked against the keys the '
            'nameservers serve',
        )
    if not zone.has_ds or not zone.signed:
        return None
    if not zone.checkable_ds:
        return _check(
            'chain',
            'skipped',
            'The parent\'s [[dss]] weren\'t checked against the keys the '
            'nameservers serve',
            'None of them uses a digest type octoDNS can check, SHA-1, '
            'SHA-256 or SHA-384: '
            f'{_list(ds.to_rdata_text() for ds in zone.parent_ds)}. See the '
            'parent-ds-digest check, a SHA-256 DS record for the zone\'s key '
            'can be checked.',
        )
    notes = []
    for server in zone.signed:
        for note in _ds_matches(zone, server)[1]:
            if note not in notes:
                notes.append(note)
    unverifiable = [
        ds.to_rdata_text()
        for ds in zone.parent_ds
        if ds.digest_type not in DnskeyValue.MATCH_DS_DIGEST_TYPES
    ]
    if unverifiable:
        notes.append(
            f'{_list(unverifiable)} can\'t be checked, its digest type '
            'isn\'t SHA-1, SHA-256 or SHA-384'
        )
    unsupported = [
        ds
        for ds in zone.checkable_ds
        if ds.algorithm not in _SUPPORTED_KEY_ALGORITHMS
    ]
    if unsupported and zone.anchor_ds:
        notes.append(
            f'{_list(ds.to_rdata_text() for ds in unsupported)} is for a key '
            'algorithm validators don\'t support, they disregard it (RFC 6840 '
            'section 5.2)'
        )
    ignored = ''
    if zone.ignored_ds:
        ignored = (
            f' {_list(ds.to_rdata_text() for ds in zone.ignored_ds)} isn\'t '
            'used: validators ignore SHA-1 DS records when the parent has '
            'SHA-256 or stronger ones (RFC 4509), so the chain was judged on '
            'those.'
        )
    extra = f' Notes: {"; ".join(notes)}.' if notes else ''
    extra += ignored
    if not zone.anchor_ds:
        return _check(
            'chain',
            'warning',
            'No [[ds]] at the parent is for a key algorithm validators '
            'support',
            f'{_list(f"{ds.to_rdata_text()} (algorithm {ds.algorithm})" for ds in zone.checkable_ds)}. '
            'Validators disregard a DS for a key algorithm they don\'t '
            'support, and treat a zone with no other as [[insecure]] (RFC 6840 '
            'section 5.2), so the zone isn\'t validated. '
            + _algorithm_step(
                zone,
                'Next step: move the zone to algorithm 13 (ECDSA P-256), or 8 '
                '(RSA/SHA-256), at the provider, then run --verify again, it '
                'says which DS to use.',
            )
            + extra,
        )
    seen = zone.current[_ANY]
    observed = zone.observed_anchors()
    broken = [
        s for s in zone.signed if seen[id(s)] in ('unmatched', 'unsigned')
    ]
    unmatched = all(seen[id(s)] == 'unmatched' for s in broken)
    if broken and len(broken) == len(zone.signed):
        advice, remove = _plan_advice(zone)
        if not zone.plan() and not zone.changing and not zone.ds_blocker:
            advice += (
                ' If the zone has to resolve before then, removing the DS at '
                'the parent is the way out.'
            )
        return _check(
            'chain',
            'problem',
            (
                'None of the parent\'s [[dss]] match a key the nameservers serve'
                if unmatched
                else 'None of the parent\'s [[dss]] point at a key that signs the '
                'zone\'s keys'
            ),
            f'{observed}. [[validating]] can\'t follow the [[chain]] from the '
            'parent and treat the zone as [[bogus]]. '
            + (
                'The DS is usually for an old key or another provider\'s key. '
                if unmatched
                else 'If the zone\'s keys just changed, the provider may still '
                'be re-signing. '
            )
            + _ds_advice(zone, advice, remove=remove, emergency=True)
            + extra,
        )
    if broken:
        return _check(
            'chain',
            'problem',
            (
                'Some nameservers don\'t serve a key the parent\'s [[dss]] match'
                if unmatched
                else 'Some nameservers don\'t sign the zone\'s keys with a key the '
                'parent\'s [[dss]] point at'
            ),
            f'{observed}. [[validating]] that ask '
            f'{_list(_label(s) for s in broken)} can\'t follow the [[chain]] '
            'and treat the zone as [[bogus]]. The other nameservers lead to a '
            'key a DS points at, so this is usually a key change that hasn\'t '
            'reached every nameserver, or another signer serving these. Don\'t '
            'remove the DS records the other nameservers need. '
            + (
                _ds_advice(
                    zone,
                    _unproven(zone)
                    + ' This is normal for a short while after a key change; '
                    'if it lasts, contact the provider.'
                    + (
                        ''
                        if zone.changing or zone.ds_blocker
                        else ' If the zone has to resolve before then, '
                        'removing the DS at the parent is the way out.'
                    ),
                    emergency=True,
                )
                if zone.blocked() == 'disagree'
                else _planned(zone)
            )
            + extra,
        )
    strict = [
        s
        for s in zone.signed
        if any(
            zone.current[(True, sha1)][id(s)] not in _LEADS
            and zone.current[(False, sha1)][id(s)] in _LEADS
            for sha1 in (True, False)
        )
    ]
    if strict:
        zone.strict_broken = True
        return _check(
            'chain',
            'warning',
            'The zone fails for validators that only use the parent\'s '
            'strongest DS digest type',
            f'On {_list(_label(s) for s in strict)} none of the parent\'s DS '
            'records of its strongest digest type, '
            f'{_DIGEST_NAMES[_eligible_ds(zone.parent_ds, _STRONGEST)[0].digest_type]}, '
            'leads to a key that signs the zone\'s keys, a DS of a weaker type '
            'does: '
            f'{observed}. Validators that use any digest type the parent has '
            'accept the zone, but some only use the strongest type present '
            'and treat it as [[bogus]]. '
            + _planned(zone, prefix='Next step: ')
            + extra,
        )
    stale = [ds for ds in zone.anchor_ds if not zone.anchoring(ds)[0]]
    # those for a key the provider's pre-published for a rollover
    prepublished = [
        ds
        for ds in stale
        if any(
            key['state'] == 'published' and zone.links(key, ds) is not False
            for key in zone.keys or []
        )
    ]
    old = [ds for ds in stale if ds not in prepublished]
    # those only possibly for it, the same key tag and algorithm
    possibly = [
        ds
        for ds in prepublished
        if not any(
            key['state'] == 'published' and zone.links(key, ds)
            for key in zone.keys
        )
    ]
    if stale:
        return _check(
            'chain',
            'warning',
            (
                f'{len(stale)} of the parent\'s [[dss]] match no key the '
                'nameservers serve'
                if not any(zone.anchoring(ds)[1] for ds in stale)
                else f'{len(stale)} of the parent\'s [[dss]] point at a key that '
                'doesn\'t sign the zone\'s keys'
            ),
            f'{observed}. Another DS leads to a key that signs them'
            + (
                ', so the zone validates'
                if all(
                    result == 'secure'
                    for results in zone.current.values()
                    for result in results.values()
                )
                else ''
            )
            + (
                ', but '
                + (
                    f'{_list(ds.to_rdata_text() for ds in old)} is'
                    if prepublished and len(old) == 1
                    else (
                        _list(ds.to_rdata_text() for ds in old) + ' are'
                        if prepublished
                        else 'this one is' if len(old) == 1 else 'these are'
                    )
                )
                + ' likely left over from an old key.'
                if old
                else '.'
            )
            + ''.join(
                f' {_list(ds.to_rdata_text() for ds in group)} '
                + (
                    'may be for a key the provider has pre-published (same '
                    'key tag and algorithm, the digest can\'t be compared), '
                    + ('leave it' if len(group) == 1 else 'leave them')
                    + ' at the parent.'
                    if group is possibly
                    else (
                        'is for a key the provider has pre-published for a '
                        'rollover, leave it at the parent.'
                        if len(group) == 1
                        else 'are for keys the provider has pre-published for a '
                        'rollover, leave them at the parent.'
                    )
                )
                for group in (
                    [ds for ds in prepublished if ds not in possibly],
                    possibly,
                )
                if group
            )
            + (' ' + _planned(zone, old) if old else '')
            + extra,
        )
    if notes:
        return _check(
            'chain',
            'warning',
            'The parent\'s [[dss]] match served keys, with a caveat',
            f'{"; ".join(notes)}.' + ignored,
        )
    return _check(
        'chain',
        'ok',
        'Every [[ds]] at the parent matches a key the nameservers serve, so '
        'the [[chain]] holds',
        ignored.strip() or None,
    )


def _check_signatures(zone, dnssec, now):
    '''
    The DNSKEY and SOA signature checks, cryptographic, and the signatures'
    validity periods, which don't need cryptography.
    '''
    if not zone.signed:
        return []
    assessed = zone.assessed
    checks = (
        _check_signed(zone, assessed) if zone.checked else _signatures_skipped()
    )
    checks.append(_check_validity(zone, assessed, now))
    checks.append(_check_algorithm(zone, assessed, now))
    return checks


def _check_algorithm(zone, assessed, now):
    '''
    With a DS at the parent validators can use, from how they see the zone, see
    :meth:`_Zone.validators`: a warning when only the DS records for SHA-1
    signing algorithms can be used, validators that treat those as
    unsupported treat the zone as insecure, and a problem when there's one
    for another algorithm but on some server only the SHA-1 ones lead to
    valid signatures, those validators treat it as bogus. Without one, as
    they treat the zone the same with or without the parent's DS records, a
    warning when on some server the DNSKEY or SOA records' only usable
    signatures use a SHA-1 signing algorithm: of those that count, checked
    valid and in their validity period now; without cryptography, in their
    validity period and not checked at all. None otherwise.
    '''
    if zone.anchor_ds:
        return _check_algorithm_ds(zone)
    found = set()
    servers = []
    for server, anchors, results in assessed:
        for field, rows in results.items():
            current = [
                (rrsig, result)
                for rrsig, result in _relevant(field, rows, anchors)
                if not _outside(rrsig, now)
            ]
            algorithms = {
                rrsig.algorithm
                for rrsig, result in current
                if result == 'valid'
            } or {
                rrsig.algorithm for rrsig, result in current if result is None
            }
            if algorithms and algorithms <= set(_SHA1_ALGORITHMS):
                found.update(algorithms)
                if _label(server) not in servers:
                    servers.append(_label(server))
    if not found:
        return None
    names = _list(
        f'{_SHA1_ALGORITHMS[algorithm]} (algorithm {algorithm})'
        for algorithm in sorted(found)
    )
    return _check(
        'signature-algorithm',
        'warning',
        'The zone is only signed with a SHA-1 signing algorithm, which '
        'current guidance has validators treat as unsupported',
        f'On {_list(servers)} the only usable signatures use {names}. RFC 9905 '
        'deprecates these: operators of validating resolvers are to treat '
        'them as unsupported, so up-to-date validators treat the zone as '
        '[[insecure]], while resolver software keeps validating them and '
        'some deployed resolvers still do. Next step: move the zone to '
        'algorithm 13 (ECDSA P-256), or 8 (RSA/SHA-256), at the provider, '
        'before publishing a DS record.',
    )


def _check_algorithm_ds(zone):
    names = _list(
        f'{name} (algorithm {algorithm})'
        for algorithm, name in _SHA1_ALGORITHMS.items()
    )
    if not _eligible_ds(zone.parent_ds, _CURRENT_ANY):
        return _check(
            'signature-algorithm',
            'warning',
            (
                'The parent\'s only [[dss]] validators can use are for keys '
                'using a SHA-1 signing algorithm, which current guidance has '
                'validators treat as unsupported'
                if zone.modern()
                else 'The zone is only signed with a SHA-1 signing algorithm, '
                'which current guidance has validators treat as unsupported'
            ),
            'The parent\'s only DS records validators can use are for keys '
            f'using {names}. RFC 9905 deprecates these: operators of '
            'validating resolvers are to treat them as unsupported, so '
            'up-to-date validators treat the zone as [[insecure]], while '
            'resolver software keeps validating them and some deployed '
            'resolvers still do. '
            + _algorithm_step(
                zone,
                'Next step: move the zone to algorithm 13 (ECDSA P-256), or 8 '
                '(RSA/SHA-256), at the provider.',
            ),
        )
    failing = []
    for server in zone.signed:
        sid = id(server)
        if zone.current[_ANY][sid] != 'secure':
            # it fails for every validator, the other checks say why
            continue
        result = zone.current[_CURRENT_ANY][sid]
        if result in ('unmatched', 'unsigned'):
            failing.append(f'the [[dnskey]] on {_label(server)}')
        elif result == 'soa':
            failing.append(f'the SOA record on {_label(server)}')
    if not failing:
        return None
    return _check(
        'signature-algorithm',
        'problem',
        'The zone is [[bogus]] for validators that treat SHA-1 signing '
        'algorithms as unsupported',
        f'For {_list(failing)} the only valid signatures in their validity '
        f'period that lead to the parent\'s DS records use {names}. The '
        'parent also has a DS for a key of another algorithm, so validators '
        'whose operators follow RFC 9905 and treat the SHA-1 algorithms as '
        'unsupported expect valid signatures by that algorithm, find none, '
        'and treat the zone as [[bogus]]; validators that still accept them '
        'validate it. Next step: have the provider sign the zone with '
        'algorithm 13 (ECDSA P-256), or 8 (RSA/SHA-256), throughout, or move '
        'it to that algorithm entirely.',
    )


def _proposed(zone):
    '''
    The DS records the checks would say to publish, as (what to call it,
    the DS): those the provider reports for its keys that nothing about the
    key holds back, see :func:`octodns.dnssec.key_ds_blocker`. When the
    provider shows no keys, SHA-256 ones computed from the served key
    signing keys, or any served zone key without one, of those that can
    take part in validation and aren't for a SHA-1 signing algorithm.
    '''
    if zone.keys:
        candidates = []
        for key in zone.keys:
            for ds in key['ds']:
                if key_ds_blocker(key, ds) is None and ds not in [
                    c[1] for c in candidates
                ]:
                    candidates.append(
                        (f'{ds.to_rdata_text()}: key tag {key["key_tag"]}', ds)
                    )
        return candidates
    usable = [
        value
        for value in zone.all_served().values()
        if _eligible_key(value) and value.algorithm not in _SHA1_ALGORITHMS
    ]
    usable = [value for value in usable if value.sep] or usable
    return [
        (f'key tag {value.key_tag}', value.ds(zone.zone_name, 2))
        for value in usable
    ]


def _signs_dnskeys(zone, dnssec, server, value, now):
    # whether a served key signs the server's DNSKEY records with a
    # signature in its validity period: ``valid`` when one checks out,
    # ``possible`` when one couldn't be checked, without cryptography or
    # for its algorithm, None when it doesn't
    ret = None
    for rrsig in server['dnskey_rrsig']:
        if (rrsig.key_tag, rrsig.algorithm) != (
            value.key_tag,
            value.algorithm,
        ) or _outside(rrsig, now):
            continue
        if dnssec is None:
            ret = 'possible'
            continue
        result = _validate(
            dnssec, server['dnskey'], rrsig, [zone.rdata(server, value)], now
        )
        if result == 'valid':
            return 'valid'
        if result == 'unsupported':
            ret = 'possible'
    return ret


# Why a DS alone wouldn't validate the zone on a server, by the result of
# :meth:`_Zone.validators`, worst first.
_ALONE = {
    'unsigned-zone': 'can\'t vouch for the unsigned zone {} serve',
    'insecure': 'is for a key algorithm validators don\'t support, on {}',
    'unmatched': 'isn\'t served as a usable key by {}',
    'unsigned': 'doesn\'t sign the DNSKEY records on {}',
    'soa': 'would leave the SOA record without a valid signature every '
    'validator accepts on {}',
    'unverified': 'has signatures on {} that couldn\'t be checked',
}


def _alone(zone, ds):
    '''
    Why a DS wouldn't validate the zone if it were the parent's only one,
    for every validator policy on every nameserver that answered, see
    :meth:`_Zone.validators`. Empty when it would.

    :return: (result, reason) for each way it wouldn't, as :data:`_ALONE`.
    '''
    results = zone.validators([ds])
    found = {}
    for server in zone.signed + zone.unsigned:
        worst = [
            result
            for result in _ALONE
            if any(results[policy][id(server)] == result for policy in results)
        ]
        if worst:
            found.setdefault(worst[0], []).append(_label(server))
    unsigned = _unsigned_algorithm(zone, ds)
    # a signature of the algorithm that couldn't be checked may be valid
    for server in [
        server
        for server in unsigned
        if zone.soa_algorithms[id(server)].get(ds.algorithm) == 'possible'
    ]:
        unsigned.remove(server)
        if not any(_label(server) in servers for servers in found.values()):
            found.setdefault('unverified', []).append(_label(server))
    ret = [
        (result, _ALONE[result].format(_list(found[result])))
        for result in _ALONE
        if result in found
    ]
    if unsigned:
        ret.append(
            (
                'algorithm',
                f'is for algorithm {ds.algorithm}, the zone\'s records aren\'t '
                f'signed with algorithm {ds.algorithm} yet on '
                f'{_list(_label(server) for server in unsigned)}',
            )
        )
    return ret


def _unsigned_algorithm(zone, ds):
    '''
    The signed servers whose SOA record has no valid signature in its
    validity period of a DS's key algorithm, whatever the parent has. Its
    DS is only published once the zone's records are signed with it too, see
    RFC 6781 section 4.1.4: a validator that supports that algorithm and
    none of the others would find the zone's keys but no signature over its
    records it can use.
    '''
    return [
        server
        for server in zone.signed
        if zone.soa_algorithms[id(server)].get(ds.algorithm) != 'valid'
    ]


def _waiting_algorithm(zone):
    # the algorithm of a DS the report's change could publish but for the
    # zone's records not being signed with it yet, see _unsigned_algorithm
    for ds in zone.rollover_ds():
        if [result for result, _ in _alone(zone, ds)] == ['algorithm']:
            return ds.algorithm
    return None


def _check_proposed_ds(zone):
    '''
    Before the checks or the records output present a DS record to publish:
    whether the zone would validate on every signed nameserver, for every
    validator policy, with it as the parent's only DS, see :func:`_alone`,
    else publishing it could break the zone. With DS records at the parent
    it's the provider's DS records that would replace them or be added, the
    check is only reported when one of them isn't at the parent already.

    :return: The check, None when it isn't made, the DS records that pass,
             RDATA text, and whether they were checked. When they couldn't
             be, it's the provider's DS records already at the parent,
             publishing those changes nothing.
    '''
    present = {_ds_key(ds) for ds in zone.parent_ds or []}
    at_parent = [
        ds.to_rdata_text()
        for key in zone.keys or []
        for ds in key['ds']
        if _ds_key(ds) in present
    ]
    if (
        zone.parent_ds is None
        or (zone.has_ds and not zone.keys)
        or not zone.signed
        or zone.stopping
        or zone.changing
        or zone.observed['not_delegated']
        or not zone.checked
    ):
        return None, at_parent, False
    candidates = _proposed(zone)
    if not candidates and zone.has_ds:
        return None, [], True
    if not candidates:
        return (
            _check(
                'proposed-ds',
                'warning',
                (
                    'The provider reports no DS record to publish'
                    if zone.keys
                    else 'None of the served keys can have a DS record'
                ),
                (
                    'None of the provider\'s keys has a DS record that can be '
                    'published, its key signing keys are retired, not '
                    'published, use a SHA-1 signing algorithm (RSASHA1 or '
                    'RSASHA1-NSEC3-SHA1, RFC 9905 says not to create DS '
                    'records for them) or only have DS records of unsuitable '
                    'digest types.'
                    if zone.keys
                    else 'The served keys that can take part in validation all '
                    'use a SHA-1 signing algorithm, RSASHA1 or '
                    'RSASHA1-NSEC3-SHA1, and RFC 9905 says not to create DS '
                    'records for them.'
                )
                + ' Check the zone\'s keys at the provider before publishing '
                'a DS record.',
            ),
            [],
            True,
        )
    passed = []
    tags = []
    failed = []
    unchecked = []
    # the algorithms of the DS records held back only until the zone's
    # records are signed with them, None once one's held back otherwise
    waiting = set()
    # those held back only until every nameserver's checked
    unanswered = []
    for name, ds in candidates:
        reasons = _alone(zone, ds)
        if (
            not reasons
            and zone.has_ds
            and zone.unchecked
            and _ds_key(ds) not in present
        ):
            # a nameserver that wasn't checked may rely on DS records the
            # others don't, a new one could break it, see _Zone.plan
            reasons = [
                (
                    'unchecked',
                    f'can\'t be published while {_unchecked_text(zone)}, it '
                    'may rely on DS records the others don\'t',
                )
            ]
            unanswered.append(ds)
        if {result for result, _ in reasons} == {'unverified'}:
            unchecked.append(f'{name} {reasons[0][1]}')
        elif reasons:
            reason = " and ".join(reason for _, reason in reasons)
            failed.append(f'{name} {reason}')
            zone.held[ds.to_rdata_text()] = reason
            waiting.add(
                ds.algorithm
                if [result for result, _ in reasons] == ['algorithm']
                else None
            )
        else:
            passed.append(ds)
            tag = name.split('key tag ')[-1]
            if tag not in tags:
                tags.append(tag)
    if unchecked:
        # only what's shown to work is published
        return (
            _check(
                'proposed-ds',
                'warning',
                'The keys the [[dss]] to publish point at couldn\'t all be '
                'checked',
                f'{"; ".join(unchecked)}. They use an algorithm this dnspython '
                'can\'t check, so --verify can\'t show the zone would '
                'validate with them. Don\'t publish a DS record based on '
                'this.',
            ),
            at_parent,
            False,
        )
    publishable = [ds.to_rdata_text() for ds in passed]
    if all(_ds_key(ds) in present for _, ds in candidates):
        # nothing that isn't at the parent already, the other checks cover
        # those
        return None, publishable, True
    label = 'key tag' if len(tags) == 1 else 'key tags'
    algorithms = (
        _list(str(algorithm) for algorithm in sorted(waiting))
        if None not in waiting
        else None
    )
    if unanswered and len(unanswered) == len(failed):
        return (
            _check(
                'proposed-ds',
                'warning',
                'The DS records to publish wait for every nameserver to answer',
                f'{"; ".join(failed)}. Keep the DS records at the parent as '
                'they are until every nameserver answers, then run --verify '
                'again.',
            ),
            publishable,
            True,
        )
    if not passed and algorithms:
        return (
            _check(
                'proposed-ds',
                'warning',
                f'The zone\'s records aren\'t signed with algorithm '
                f'{algorithms} yet on every nameserver',
                f'{"; ".join(failed)}. Keep the DS records at the parent as '
                'they are until the provider signs the zone\'s records with '
                f'algorithm {algorithms} on every nameserver, then run '
                '--verify again.',
            ),
            publishable,
            True,
        )
    if not passed and len(waiting) > 1:
        # some only wait for the zone's records to be signed
        return (
            _check(
                'proposed-ds',
                'warning',
                'Some DS records can\'t be published yet',
                f'{"; ".join(failed)}. Publishing one of these now could '
                'make the zone [[bogus]]. Keep the DS records at the parent as '
                'they are until what each needs is in place, then run '
                '--verify again.',
            ),
            publishable,
            True,
        )
    if not passed:
        # different nameservers serving different key signing keys look like
        # more than one signer
        seps = {
            frozenset(
                text
                for text, value in zone.served_keys(server).items()
                if value.sep
            )
            for server in zone.signed
        }
        if zone.has_ds:
            advice = (
                'Keep the DS records at the parent as they are, don\'t '
                'replace them with these, until the provider signs with the '
                'key, then run --verify again.'
            )
        elif len(seps) > 1:
            advice = (
                'Different nameservers serve different key signing keys, so '
                'the zone looks like it has more than one signer. Then every '
                'signer\'s DS record would have to be published together, and '
                'octoDNS doesn\'t support that yet. Make sure only one '
                'provider signs and serves the zone before publishing.'
            )
        else:
            advice = (
                'Check the zone\'s keys at the provider, it may still be '
                'setting up its key signing key, and run --verify again '
                'before publishing.'
            )
        return (
            _check(
                'proposed-ds',
                'warning',
                'The key a [[ds]] would point at doesn\'t sign the zone\'s '
                'keys',
                f'{"; ".join(failed)}. A DS record only works for a key that '
                'signs the zone\'s [[dnskey]] on every nameserver, publishing '
                f'one for these keys would make the zone [[bogus]]. {advice}',
            ),
            publishable,
            True,
        )
    if failed:
        return (
            _check(
                'proposed-ds',
                'info',
                'The DS records to publish point at keys that sign the zone\'s '
                f'keys, {label} {_list(tags)}, '
                + (
                    'the zone\'s records aren\'t signed with algorithm '
                    f'{algorithms} yet on every nameserver'
                    if algorithms
                    else (
                        'some DS records can\'t be published yet'
                        if len(waiting) > 1
                        else (
                            'some of the provider\'s don\'t'
                            if zone.keys
                            else 'some of the served key signing keys don\'t'
                        )
                    )
                ),
                f'{"; ".join(failed)}. Those are left out of what --verify says '
                'to publish.',
            ),
            publishable,
            True,
        )
    return (
        _check(
            'proposed-ds',
            'ok',
            'The [[ds]] to publish points at a key that signs the zone\'s keys '
            f'on every nameserver, {label} {_list(tags)}',
        ),
        publishable,
        True,
    )


def _signatures_skipped():
    return [
        _check(
            'dnskey-signature',
            'skipped',
            'The [[rrsig]] weren\'t checked, the optional cryptography '
            'package isn\'t installed',
            _INSTALL_HINT,
        ),
        _check(
            'soa-signature',
            'skipped',
            'The SOA record\'s signature wasn\'t checked, the optional '
            'cryptography package isn\'t installed',
            _INSTALL_HINT,
        ),
    ]


def _anchors(zone, server):
    '''
    The served DNSKEY rdata the parent's DS records anchor on a server,
    exactly the keys they match, a key with the same key tag and algorithm
    isn't one of them. None when there are no DS records that can be
    checked, then any of the zone's keys will do.
    '''
    if not zone.anchor_ds:
        return None
    matched, _ = _ds_matches(zone, server)
    return [zone.rdata(server, value) for value in matched.values()]


def _assess(zone, dnssec, now):
    '''
    Check every DNSKEY and SOA signature each signed server serves.

    :return: A list of (server, anchors, results) with results mapping
             ``dnskey`` and ``soa`` to a list of (rrsig, result), result as
             :func:`_validate` returns it or None when it couldn't be
             checked, and whether signatures could be checked at all.
    '''
    checked = dnssec is not None
    assessed = []
    for server in zone.signed:
        anchors = _anchors(zone, server)
        # the DNSKEY records only count when signed by a key the DS anchors,
        # the other records by any of the keys
        keyrings = {'dnskey': server['dnskey'], 'soa': server['dnskey']}
        if anchors is not None:
            keyrings['dnskey'] = anchors
        results = {}
        for field in ('dnskey', 'soa'):
            rows = []
            for rrsig in server[f'{field}_rrsig']:
                result = None
                if checked:
                    try:
                        result = _validate(
                            dnssec, server[field], rrsig, keyrings[field], now
                        )
                    except ImportError:
                        checked = False
                rows.append((rrsig, result))
            results[field] = rows
        assessed.append((server, anchors, results))
    if not checked:
        # cryptography went missing part way, nothing counts as checked
        for _, _, results in assessed:
            for field, rows in results.items():
                results[field] = [(rrsig, None) for rrsig, _ in rows]
    return assessed, checked


def _relevant(field, rows, anchors):
    # the signatures that count, the DNSKEY set has to be signed by a key
    # the parent's DS anchors
    if field == 'dnskey' and anchors is not None:
        tags = {(_key_tag(rdata), rdata.algorithm) for rdata in anchors}
        return [
            (rrsig, result)
            for rrsig, result in rows
            if (rrsig.key_tag, rrsig.algorithm) in tags
        ]
    return rows


def _outcome(rows, anchored):
    '''
    ``valid`` when a signature that counts checks out, ``unsupported`` when
    none does because of an algorithm this dnspython can't check, those
    that count when they're anchored, all of them otherwise, else
    ``invalid``.
    '''
    results = [result for _, result in rows]
    if 'valid' in results:
        return 'valid'
    if anchored:
        unsupported = 'unsupported' in results
    else:
        unsupported = bool(results) and all(
            result == 'unsupported' for result in results
        )
    return 'unsupported' if unsupported else 'invalid'


def _check_signed(zone, assessed):
    dnskey_bad = []
    dnskey_unsupported = []
    soa_bad = []
    soa_unsupported = []
    for server, anchors, results in assessed:
        outcome = _outcome(
            _relevant('dnskey', results['dnskey'], anchors), anchors is not None
        )
        if outcome == 'unsupported':
            dnskey_unsupported.append(_label(server))
        elif outcome == 'invalid':
            dnskey_bad.append(_label(server))
        outcome = _outcome(results['soa'], False)
        if outcome == 'unsupported':
            soa_unsupported.append(_label(server))
        elif outcome == 'invalid':
            soa_bad.append(_label(server))

    # validators only expect signatures with a DS they can use
    severity = 'problem' if zone.anchor_ds else 'warning'
    consequence = (
        'so [[validating]] treat the zone as [[bogus]]'
        if zone.anchor_ds
        else 'which would make the zone [[bogus]] once a DS record '
        + ('validators can use is published' if zone.has_ds else 'is published')
    )
    checks = []
    signer = (
        'the key the parent\'s [[ds]] points at'
        if zone.anchor_ds
        else 'one of the zone\'s keys'
    )
    if dnskey_bad:
        checks.append(
            _check(
                'dnskey-signature',
                severity,
                f'The [[dnskey]] aren\'t validly signed by {signer}',
                f'On {_list(dnskey_bad)}. Resolvers check this signature '
                f'first, {consequence}. If the zone\'s keys just changed, '
                'the provider may still be re-signing; if it lasts, contact '
                'the provider.',
            )
        )
    elif dnskey_unsupported:
        checks.append(
            _check(
                'dnskey-signature',
                'skipped',
                'The [[dnskey]]\' signatures use an algorithm this dnspython '
                'can\'t check',
                f'On {_list(dnskey_unsupported)}. Many resolvers no longer '
                'support old algorithms either and treat the zone as '
                'insecure, consider moving to algorithm 13 (ECDSA P-256).',
            )
        )
    else:
        checks.append(
            _check(
                'dnskey-signature',
                'ok',
                f'The [[dnskey]] are validly signed by {signer}',
            )
        )
    if soa_bad:
        checks.append(
            _check(
                'soa-signature',
                severity,
                'The SOA record isn\'t validly signed by one of the zone\'s '
                'keys',
                f'On {_list(soa_bad)}. The SOA record stands for the zone\'s '
                f'records in general, {consequence}. Contact the provider.',
            )
        )
    elif soa_unsupported:
        checks.append(
            _check(
                'soa-signature',
                'skipped',
                'The SOA record\'s signature uses an algorithm this '
                'dnspython can\'t check',
                f'On {_list(soa_unsupported)}.',
            )
        )
    else:
        checks.append(
            _check(
                'soa-signature',
                'ok',
                'The SOA record is validly signed by one of the zone\'s keys',
            )
        )
    return checks


def _outside(rrsig, now):
    # why a signature is outside its validity period, None when it isn't
    type_text = dns.rdatatype.to_text(rrsig.type_covered)
    what = f'{type_text} signature by key tag {rrsig.key_tag}'
    if rrsig.expiration < now:
        return f'{what} expired {_when(rrsig.expiration)}'
    if rrsig.inception > now:
        return f'{what} only valid from {_when(rrsig.inception)}'
    return None


def _check_validity(zone, assessed, now):
    '''
    Per server and record set, the signatures that count have to include
    one in its validity period, one that isn't known to be invalid if
    there's any. Others outside theirs alongside a good one are left over
    and harmless, resolvers only need one.
    '''
    bad = set()
    leftover = set()
    soon = set()
    unjudged = []
    earliest = None
    for server, anchors, results in assessed:
        for field, rows in results.items():
            relevant = _relevant(field, rows, anchors) or rows
            if all(result is None for _, result in relevant):
                # not checked cryptographically, the windows alone
                candidates = [rrsig for rrsig, _ in relevant]
            else:
                # a signature counts when it checks out, judged on its own
                # validity period, one that can't be checked or doesn't
                # check out lends it none, the signature checks report those
                candidates = [
                    rrsig for rrsig, result in relevant if result == 'valid'
                ]
                if not candidates:
                    unjudged.append(f'{field.upper()} on {_label(server)}')
                    continue
            good = [rrsig for rrsig in candidates if not _outside(rrsig, now)]
            notes = {_outside(rrsig, now) for rrsig, _ in rows} - {None}
            if not good:
                bad.update(_outside(rrsig, now) for rrsig in candidates)
                continue
            leftover.update(notes)
            best = max(good, key=lambda rrsig: rrsig.expiration)
            if (
                best.expiration - now < SIGNATURE_EXPIRY_WARNING
                and (best.expiration - now) * 4
                < best.expiration - best.inception
            ):
                type_text = dns.rdatatype.to_text(best.type_covered)
                soon.add(
                    f'{type_text} signature by key tag {best.key_tag} '
                    f'expires {_when(best.expiration)}'
                )
            if earliest is None or best.expiration < earliest:
                earliest = best.expiration
    severity = 'problem' if zone.anchor_ds else 'warning'
    if bad:
        return _check(
            'signature-validity',
            severity,
            'Some of the zone\'s [[rrsig]] are expired or not valid yet',
            f'{"; ".join(sorted(bad))}, with no other signature in its '
            'validity period for the same records. Resolvers refuse '
            'signatures outside their validity period'
            + (
                ', so the zone is [[bogus]] for them.'
                if zone.anchor_ds
                else ', so the zone would be bogus once a DS record is '
                'published.'
            )
            + ' The provider re-signs the zone regularly, a signature that '
            'isn\'t valid yet usually means this host\'s or the signer\'s '
            'clock is wrong, an expired one that re-signing has stopped. '
            'Contact the provider.',
        )
    if leftover:
        return _check(
            'signature-validity',
            'warning',
            'Some served [[rrsig]] are expired or not valid yet, alongside '
            'valid ones',
            f'{"; ".join(sorted(leftover))}. Every signed record set also has '
            'a signature in its validity period, and resolvers only need one, '
            'so this doesn\'t break anything. A signer normally drops old '
            'signatures when it re-signs, if this lasts, ask the provider.',
        )
    if earliest is None:
        return _check(
            'signature-validity',
            'skipped',
            'The [[rrsig]]\' validity periods weren\'t judged',
            'None of the signatures that count could be checked, see the '
            'signature checks, and a signature\'s validity period only '
            'counts for one that checks out.',
        )
    if soon:
        return _check(
            'signature-validity',
            'warning',
            'Some of the zone\'s [[rrsig]] expire within 3 days',
            f'{"; ".join(sorted(soon))}. Providers normally re-sign well '
            'before then; if this is still the case tomorrow, re-signing may '
            'have stopped, contact the provider before they expire.',
        )
    if unjudged:
        return _check(
            'signature-validity',
            'ok',
            'The [[rrsig]] that check out are in their validity period, the '
            f'first expires {_when(earliest)}',
            f'Not judged, as none of their signatures that count check out, '
            f'see the signature checks: {_list(unjudged)}.',
        )
    return _check(
        'signature-validity',
        'ok',
        'All of the zone\'s [[rrsig]] are in their validity period, the '
        f'first expires {_when(earliest)}',
    )


def _check_config(zone, enabled):
    if not zone.answered:
        return None
    value = 'not set' if enabled is None else str(enabled).lower()
    if enabled is not True and zone.has_ds:
        if not zone.signed and zone.anchor_ds:
            return _check(
                'config',
                'problem',
                f'dnssec.enabled is {value} and the zone isn\'t signed, but '
                'the parent has a [[ds]]',
                'Resolvers expect signatures because of the DS record and '
                'treat the unsigned zone as [[bogus]]. '
                + _ds_advice(
                    zone,
                    'Remove the DS at the parent, or set dnssec.enabled: true '
                    'and sync to sign the zone again.',
                    remove=True,
                    emergency=True,
                    alternative='Set dnssec.enabled: true and sync to sign the '
                    'zone again.',
                ),
            )
        if enabled is False:
            return _check(
                'config',
                'warning',
                'dnssec.enabled is false, but the parent still has a [[ds]]',
                'Signing can\'t stop safely while the DS record is there, '
                'octodns-sync refuses to stop signing while it finds a DS. '
                + _ds_advice(
                    zone,
                    'Remove it at the parent and wait at least its TTL first.',
                    remove=True,
                ),
            )
    if enabled is True and not zone.signed and zone.changing:
        return _check(
            'config',
            'info',
            'dnssec.enabled is true and the provider is still turning signing '
            'on',
            _IN_PROGRESS,
        )
    if enabled is False and not zone.has_ds and zone.signed:
        return _check(
            'config',
            'info',
            'dnssec.enabled is false and the zone is still signed, signing is '
            'being turned off',
            'With no DS record at the parent that\'s the expected step on the '
            'way to unsigned. ' + _stopping(zone),
        )
    if enabled is True and not zone.signed and zone.signing is not True:
        return _check(
            'config',
            'info',
            'dnssec.enabled is true, but the zone isn\'t signed yet',
            'Next step: run octodns-sync to turn signing on at the provider, '
            'then run --verify again. Some providers take a while.',
        )
    if enabled is True and not zone.signed:
        return _check(
            'config',
            'info',
            'dnssec.enabled is true and the provider reports it\'s signing the '
            'zone, but no nameserver serves it signed yet',
            'See the nameservers-signed check, signing may still be starting '
            'up at the provider.',
        )
    return _check(
        'config',
        'ok',
        f'dnssec.enabled ({value}) is consistent with what the nameservers '
        'serve',
    )


# The skipped checks that leave it unknown whether publishing a DS record
# would break the zone. A skipped comparison with the provider's keys
# doesn't, some providers don't expose their keys.
_BLOCKING_SKIPS = {
    'parent-ds',
    'delegation',
    'nameservers-answer',
    'chain',
    'dnskey-signature',
    'soa-signature',
}


def _ds_blockers(zone, checks):
    '''
    The summaries of what stands in the way of publishing a DS record, most
    severe first.
    '''
    blockers = sorted(
        (
            check
            for check in checks
            if check['status'] in ('problem', 'warning')
            or (check['status'] == 'skipped' and check['id'] in _BLOCKING_SKIPS)
        ),
        key=lambda check: STATUSES.index(check['status']),
    )
    blockers = [check['summary'] for check in blockers]
    if zone.configured and zone.signing is None:
        blockers.append('the provider\'s signing state isn\'t known')
    elif zone.configured and zone.signing is False:
        blockers.append('the provider reports it isn\'t signing the zone')
    return blockers


def _verdict(zone, checks):
    '''
    The verdict's status, its summary and whether it says publishing a DS
    record is safe now, None when there's one at the parent.
    '''
    status, summary = _verdict_summary(zone, checks)
    if zone.has_ds:
        publish_ds = None
    else:
        publish_ds = summary.endswith(_PUBLISH)
    return status, summary, publish_ds


_PUBLISH = 'Next step: publish the DS record at the parent.'


def _verdict_summary(zone, checks):
    by_id = {check['id']: check for check in checks}
    if zone.observed['not_delegated']:
        summary = (
            'Not delegated: the parent zone has no NS records for the zone, '
            'so resolvers don\'t use it.'
        )
        if zone.has_ds:
            summary += (
                ' The [[ds]] at the parent has no effect until it\'s '
                'delegated.'
            )
        summary += ' Next step: add the NS records at the parent.'
        return 'undelegated', summary
    for check in checks:
        if check['status'] == 'problem':
            return 'broken', f'Broken: {check["summary"]}.'
    for id in ('parent-ds', 'delegation', 'nameservers-answer', 'chain'):
        check = by_id.get(id)
        if check and check['status'] == 'skipped':
            return 'unverified', f'Couldn\'t be verified: {check["summary"]}.'
    if zone.has_ds and not zone.anchor_ds and not zone.signed:
        return (
            'insecure',
            'Not signed, and validators can\'t use the parent\'s [[dss]], so '
            'they disregard them and treat the zone as [[insecure]]. Next '
            'step: see the nameservers-signed check.',
        )
    if zone.has_ds and zone.checkable_ds and not zone.anchor_ds:
        return (
            'insecure',
            'Insecure: the parent\'s [[dss]] are all for key algorithms '
            'validators don\'t support'
            + (
                ' or of a digest type they can\'t use'
                if len(zone.checkable_ds) < len(zone.parent_ds)
                else ''
            )
            + ', so they disregard them and treat the zone as [[insecure]]. '
            + _algorithm_verdict(zone, 'chain'),
        )
    if zone.has_ds:
        for id in ('dnskey-signature', 'soa-signature'):
            if by_id[id]['status'] == 'skipped':
                return (
                    'unverified',
                    'Not fully verified: the parent\'s [[dss]] match the '
                    'served keys, but '
                    + by_id[id]['summary'][0].lower()
                    + by_id[id]['summary'][1:]
                    + '.',
                )
        if any(
            result == 'unverified'
            for results in zone.current.values()
            for result in results.values()
        ):
            return (
                'unverified',
                'Not fully verified: the parent\'s [[dss]] match the served '
                'keys, but some of the signatures they lead to use an '
                'algorithm this dnspython can\'t check, so some validators\' '
                'view of the zone can\'t be confirmed.',
            )
        if 'signature-algorithm' in by_id:
            return (
                'insecure',
                'Insecure under current guidance: the zone\'s [[chain]] '
                'checks out, but '
                + (
                    'the parent\'s only [[dss]] validators can use are for '
                    'keys using a SHA-1 algorithm'
                    if zone.modern()
                    else 'it\'s only signed with a SHA-1 algorithm'
                )
                + ' that current guidance (RFC 9905) has validators treat as '
                'unsupported, so up-to-date validators treat the zone as '
                '[[insecure]], even though some deployed resolvers still '
                'validate it. '
                + _algorithm_verdict(zone, 'signature-algorithm'),
            )
        if zone.strict_broken:
            return (
                'secure',
                'Secure for validators that use any of the parent\'s DS digest '
                'types: the zone is signed and the [[chain]] from the parent '
                'to its keys checks out on every nameserver that answered, but '
                'validators that only use the strongest digest type present '
                'treat it as [[bogus]], see the chain check.',
            )
        return (
            'secure',
            'Secure: the zone is signed and the [[chain]] from the parent to '
            'its keys checks out on every nameserver that answered, so '
            '[[validating]] should accept its answers.',
        )
    if zone.signed and zone.stopping:
        return (
            'insecure',
            'Signed but no [[ds]] at the parent: the zone is [[insecure]], '
            'and signing is being turned off as dnssec.enabled is false. '
            + (
                'The provider is already stopping it, run --verify again '
                'once it\'s done.'
                if zone.changing
                else 'Next step: octodns-sync stops signing once its safety '
                'checks pass.'
            )
            + ' Don\'t publish a DS record.',
        )
    if zone.signed:
        blockers = _ds_blockers(zone, checks)
        if zone.changing:
            next_step = (
                f'{_IN_PROGRESS} Don\'t publish the DS record before then.'
            )
        elif zone.ds_blocker:
            next_step = (
                f'Don\'t publish a DS record, {_blocker_says(zone, ": ")}.'
            )
        elif blockers:
            return (
                'pending',
                'Signed, but not ready for a [[ds]] yet: there\'s none at the '
                'parent, so resolvers treat the zone as [[insecure]], and '
                'publishing one now could break it. Fix what\'s listed first, '
                f'starting with: {blockers[0]}. Don\'t publish the DS record '
                'yet.',
            )
        else:
            next_step = _PUBLISH
        return (
            'pending',
            'Signed, but not validated yet: there\'s no [[ds]] at the '
            f'parent, so resolvers treat the zone as [[insecure]]. {next_step}',
        )
    if zone.changing:
        return (
            'insecure',
            'Not signed and no [[ds]] at the parent: the zone is [[insecure]] '
            f'for now. {_IN_PROGRESS}',
        )
    if zone.signing is True and not zone.stopping:
        return (
            'insecure',
            'Not signed yet and no [[ds]] at the parent: the zone is '
            '[[insecure]]. The provider reports it\'s signing the zone, but '
            'no nameserver serves signatures yet, see the nameservers-signed '
            'check.',
        )
    if zone.enabled is True:
        return (
            'insecure',
            'Not signed yet and no [[ds]] at the parent: the zone is '
            '[[insecure]] until signing is turned on, see the config check.',
        )
    return (
        'insecure',
        'Not signed and no [[ds]] at the parent: the zone is [[insecure]], '
        'which is fine if you don\'t want DNSSEC.',
    )


def _escaped(observed):
    '''
    A copy of what :func:`observe` saw with the text from DNS answers in it
    escaped, see :func:`_untrusted`. observe already escapes it, escaping
    again changes nothing, this covers what came from elsewhere.
    '''

    text = _untrusted

    ret = dict(observed)
    delegation = observed['delegation']
    if delegation is not None:
        ret['delegation'] = {
            **delegation,
            'parent': text(delegation['parent']),
            'nameservers': [text(n) for n in delegation['nameservers']],
        }
    ret['delegation_error'] = text(observed['delegation_error'])
    if observed['not_delegated'] is not None:
        ret['not_delegated'] = {
            **observed['not_delegated'],
            'parent': text(observed['not_delegated']['parent']),
        }
    ret['nameserver_errors'] = {
        text(name): text(error)
        for name, error in observed['nameserver_errors'].items()
    }
    ret['servers'] = [
        {**server, 'name': text(server['name']), 'error': text(server['error'])}
        for server in observed['servers']
    ]
    return ret


def evaluate(
    zone_name,
    observed,
    keys=None,
    parent_ds=None,
    parent_ds_error=None,
    method='resolver',
    signing=None,
    enabled=None,
    configured=False,
    now=None,
    in_progress=None,
    ds_blocker=None,
    unreadable=None,
):
    '''
    Run the checks on what :func:`observe` saw, see :func:`verify_zone`
    for the arguments and what's returned. ``observed`` is meant to come
    from :func:`observe`, which escapes the text from DNS answers in it,
    names and errors, so it can't add to or break the checks' text; it's
    escaped again here in case it came from elsewhere.
    '''
    if now is None:
        now = time()
    observed = _escaped(observed)
    not_delegated = observed['not_delegated']
    if parent_ds is None and not_delegated and not not_delegated['exists']:
        # the parent's servers said the name doesn't exist, so there's no DS
        # for it there either, whatever made the DS lookup fail
        parent_ds = []
    if parent_ds is not None:
        parent_ds = [parse_ds(ds, strict=False) for ds in parent_ds]
    zone = _Zone(
        zone_name,
        observed,
        keys,
        parent_ds,
        signing,
        enabled=enabled if configured else None,
        in_progress=in_progress,
        configured=configured,
        ds_blocker=ds_blocker,
        unreadable=unreadable,
    )
    dnssec = _load_dnssec() if zone.signed else None
    zone.prepare(dnssec, now)
    proposed, publishable, ds_checked = _check_proposed_ds(zone)
    if unreadable:
        # with a signing target's keys or state unknown nothing new is
        # publishable
        at_parent = {ds.to_rdata_text() for ds in parent_ds or []}
        publishable = [text for text in publishable if text in at_parent]
        if proposed and proposed['status'] == 'ok':
            proposed = _check(
                'proposed-ds',
                'skipped',
                'No DS record to publish was checked',
                f'{_blocker_says(zone)[0].upper()}'
                f'{_blocker_says(zone)[1:]}. Run --verify again once they '
                'can be.',
            )
    zone.proposed = publishable if ds_checked else None

    checks = [
        _check_parent_ds(zone, parent_ds_error, method),
        _check_delegation(zone),
        _check_nameservers_answer(zone),
        _check_nameservers_signed(zone),
        _check_chain(zone),
        *_check_signatures(zone, dnssec, now),
        _check_dnskey_consistent(zone),
        _check_dnskey_unusable(zone),
        _check_dnskey_provider(zone),
    ]
    checks.append(proposed)
    # the checks against the provider's keys only find problems when the
    # served zone doesn't show they're harmless
    statuses = {check['id']: check['status'] for check in checks if check}
    validates = (
        bool(zone.anchor_ds)
        and statuses.get('chain') in ('ok', 'warning')
        and statuses.get('dnskey-signature') == 'ok'
        and statuses.get('soa-signature') == 'ok'
        and statuses.get('signature-validity') != 'problem'
    )
    checks.extend(
        (*_check_parent_ds_keys(zone, validates), _check_parent_ds_digest(zone))
    )
    if configured:
        checks.append(_check_config(zone, enabled))
    checks = [check for check in checks if check is not None]
    status, summary, publish_ds = _verdict(zone, checks)
    # the parent's DS RRset after the change's next step, see _action, and
    # what's to be removed after that. Without the provider's keys a removal
    # is only made if no key rollover that needs the DS is under way, see
    # _plan_advice, so the set keeps it and it's listed as conditional
    action = _action(zone) if zone.parent_ds else None
    planned_ds = None
    planned_removals = []
    conditional_removals = []
    if action:
        add, remove = action
        if not zone.keys:
            planned = list(zone.parent_ds) + list(add)
            conditional_removals = [ds.to_rdata_text() for ds in remove]
        elif add:
            planned = list(zone.parent_ds) + list(add)
            planned_removals = [ds.to_rdata_text() for ds in remove]
        else:
            removed = {_ds_key(ds) for ds in remove}
            planned = [
                ds for ds in zone.parent_ds if _ds_key(ds) not in removed
            ]
        planned_ds = [ds.to_rdata_text() for ds in planned]

    # non-ok checks first, most severe first, then the ones that passed,
    # with each term explained the first time it shows, verdict first
    checks.sort(key=lambda check: STATUSES.index(check['status']))
    seen = set()
    verdict = {
        'status': status,
        'summary': _gloss(summary, seen),
        'publish_ds': publish_ds,
        'publishable_ds': publishable,
        'ds_checked': ds_checked,
        'held_ds': zone.held if ds_checked else {},
        'planned_ds': planned_ds,
        'planned_removals': planned_removals,
        'conditional_removals': conditional_removals,
        'linked_ds': {
            ds.to_rdata_text(): [
                other.to_rdata_text()
                for key in zone.keys or []
                if zone.links(key, ds)
                for other in key['ds']
            ]
            for ds in zone.parent_ds or []
            if any(zone.links(key, ds) for key in zone.keys or [])
        },
    }
    for check in checks:
        check['summary'] = _gloss(check['summary'], seen)
        check['detail'] = _gloss(check['detail'], seen)
    return checks, verdict


def verify_zone(
    zone_name,
    method='resolver',
    keys=None,
    parent_ds=None,
    parent_ds_error=None,
    signing=None,
    enabled=None,
    configured=False,
    now=None,
    in_progress=None,
    ds_blocker=None,
    unreadable=None,
):
    '''
    Check a zone's DNSSEC setup with live DNS queries, see :func:`observe`,
    and explain the result in plain words.

    Nothing here needs a provider: without ``keys`` the checks that compare
    the served zone and the parent with the provider's keys are skipped.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str
    :param method: How to make the queries, ``resolver`` or
                   ``authoritative``, see :func:`observe` and
                   ``manager.dnssec.ds_lookup``.
    :type method: str
    :param keys: The provider's keys for the zone, as
                 :meth:`octodns.provider.base.BaseProvider.dnssec_keys`
                 returns them, None when they aren't known.
    :type keys: list[dict] or None
    :param parent_ds: The zone's DS records at its parent,
                      :class:`octodns.record.ds.DsValue` or RDATA text.
                      Looked up with :func:`octodns.dnssec.parent_ds` when
                      neither it nor ``parent_ds_error`` is given.
    :type parent_ds: list or None
    :param parent_ds_error: Why looking up the parent's DS records failed.
    :type parent_ds_error: str or None
    :param signing: Whether the provider reports signing the zone, None if
                    unknown.
    :type signing: bool or None
    :param enabled: The zone's ``dnssec.enabled``, None when it isn't set.
    :type enabled: bool or None
    :param configured: Whether ``enabled`` comes from an octoDNS config, the
                       ``config`` check only runs then.
    :type configured: bool
    :param now: The time to check signatures' validity periods against, in
                seconds since the epoch, the current time by default.
    :type now: int or None
    :param in_progress: Whether the provider reports a DNSSEC change still
                        being applied, None if unknown. While one is, the
                        checks don't advise syncing or publishing a DS.
    :type in_progress: bool or None
    :param ds_blocker: Why the provider's state says not to publish a DS
                       record, see
                       :meth:`octodns.provider.base.BaseProvider.dnssec_ds_blocker`,
                       None when it doesn't.
    :type ds_blocker: str or None
    :param unreadable: The signing targets whose keys or state couldn't be
                       read. With any, the checks give no change to make and
                       nothing new to publish, they say why instead.
    :type unreadable: list[str] or None

    :return: The checks and the verdict. Each check is a dict with **id**,
             a stable identifier, **status**, one of ``problem``,
             ``warning``, ``skipped``, ``info`` or ``ok``, **summary**, a
             line, and **detail**, what it means and what to do, None for
             most that passed. Checks are ordered most severe first. The
             verdict is a dict with **status**, one of ``broken``,
             ``unverified``, ``undelegated``, ``secure``, ``pending`` or
             ``insecure``, **summary**, **publish_ds**, True when it says to
             publish a DS record now, False when there's none at the parent
             and it says not to, None when there's one, and
             **publishable_ds**, a list of DS records, RDATA text, the
             zone would validate with alone on every nameserver, the
             provider's or, when it shows no keys, computed from the served
             keys, **ds_checked**, whether that could be checked; when
             it couldn't, publishable_ds lists the provider's DS records
             already at the parent, **held_ds**, the DS records proposed-ds
             checked and held back, RDATA text to why, and **linked_ds**, the
             parent's DS records, RDATA text, that match one of the
             provider's keys, directly or through the served key they
             match, each to the DS records, RDATA text, of the provider's
             keys it matches, **planned_ds**, the parent's DS RRset, RDATA
             text, after the next step of the change the checks give, None
             when there's none to make now or no DS at the parent,
             **planned_removals**, the DS records to remove after that step,
             and **conditional_removals**, when the provider's keys aren't
             known, the DS records the change would remove, now or after
             that step, only if no key rollover that needs them is under
             way: planned_ds keeps them and planned_removals doesn't list
             them.
             See the DNSSEC docs for every check.
    :rtype: tuple(list[dict], dict)

    :raises ValueError: When ``method`` isn't a known lookup method.
    '''
    if method not in METHODS:
        raise ValueError(f'Unknown DS lookup method: {method}')
    log.info(
        'verify_zone: zone=%s, method=%s, making live DNS queries',
        idna_decode(zone_name),
        method,
    )
    if parent_ds is None and parent_ds_error is None:
        try:
            parent_ds = [
                parse_ds(ds, strict=False)
                for ds in parent_ds_lookup(zone_name, method)
            ]
        except dns.exception.DNSException as e:
            parent_ds_error = str(e) or e.__class__.__name__
        except ValueError as e:
            parent_ds_error = f'unparseable DS at the parent: {e}'
    observed = observe(zone_name, method)
    return evaluate(
        zone_name,
        observed,
        keys=keys,
        parent_ds=parent_ds,
        parent_ds_error=parent_ds_error,
        method=method,
        signing=signing,
        enabled=enabled,
        configured=configured,
        now=now,
        in_progress=in_progress,
        ds_blocker=ds_blocker,
        unreadable=unreadable,
    )
