#
# Looks up a zone's DS records and delegation at its parent
#

from logging import getLogger

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver

from .idna import idna_decode
from .record.dnskey import DnskeyValue

log = getLogger('Dnssec')

# The root servers' names and addresses, IPv4 then IPv6, from IANA's root
# hints file, https://www.internic.net/domain/named.root (last update
# November 12, 2026).
ROOT_SERVERS = (
    ('a.root-servers.net.', '198.41.0.4', '2001:503:ba3e::2:30'),
    ('b.root-servers.net.', '170.247.170.2', '2801:1b8:10::b'),
    ('c.root-servers.net.', '192.33.4.12', '2001:500:2::c'),
    ('d.root-servers.net.', '199.7.91.13', '2001:500:2d::d'),
    ('e.root-servers.net.', '192.203.230.10', '2001:500:a8::e'),
    ('f.root-servers.net.', '192.5.5.241', '2001:500:2f::f'),
    ('g.root-servers.net.', '192.112.36.4', '2001:500:12::d0d'),
    ('h.root-servers.net.', '198.97.190.53', '2001:500:1::53'),
    ('i.root-servers.net.', '192.36.148.17', '2001:7fe::53'),
    ('j.root-servers.net.', '192.58.128.30', '2001:503:c27::2:30'),
    ('k.root-servers.net.', '193.0.14.129', '2001:7fd::1'),
    ('l.root-servers.net.', '199.7.83.42', '2001:500:9f::42'),
    ('m.root-servers.net.', '202.12.27.33', '2001:dc3::35'),
)

# Seconds to wait for each UDP or TCP query to one server.
QUERY_TIMEOUT = 3
# Servers that answer or time out per step of the walk before it gives up,
# ones that can't be reached at all, e.g. IPv6 without a route, don't count.
MAX_SERVERS_PER_STEP = 4
# Referrals followed for one name before giving up.
MAX_REFERRALS = 16
# How deep looking up a nameserver's addresses, when its referral had no
# glue for it, can nest.
MAX_NAMESERVER_DEPTH = 3
# Queries sent for one DS lookup, glueless nameserver lookups included. With
# QUERY_TIMEOUT this bounds how long a lookup can take, a typical one needs
# 2 to 6.
MAX_QUERIES = 40
# The EDNS UDP payload size to advertise, https://www.dnsflagday.net/2020/
EDNS_PAYLOAD = 1232


class DsLookupError(dns.exception.DNSException):
    '''
    A DS lookup got an answer that can't be trusted to show whether the
    zone's parent has DS records for it.
    '''

    msg = 'The DS lookup answer can\'t be trusted'


class NotDelegatedError(DsLookupError):
    '''
    The authoritative servers for the zone that would be a name's parent
    answered that the name isn't delegated: there are no NS records for it
    there, or it doesn't exist at all.
    '''

    def __init__(self, message, parent, exists):
        super().__init__(message)
        #: The zone whose servers answered, a :class:`dns.name.Name`.
        self.parent = parent
        #: False when they said the name doesn't exist (NXDOMAIN).
        self.exists = exists


def _not_from_parent(name, response):
    '''
    Explain why a response without DS records can't be trusted to have come
    from the parent side of the zone's delegation.

    A server authoritative for the zone itself, e.g. an internal one with
    split DNS, answers a DS query from the child side, NOERROR with no DS and
    the zone's own SOA in the authority section, whatever the public parent
    publishes. Only an SOA owned by a strict ancestor of the zone shows the
    answer came from the parent side.

    :param name: The zone's name.
    :type name: dns.name.Name
    :param response: The response that had no DS records, None if there
                     wasn't one.
    :type response: dns.message.Message or None

    :return: Why the response can't be trusted, None if it came from the
             parent side.
    :rtype: str or None
    '''
    owners = []
    if response is not None:
        owners = [
            rrset.name
            for rrset in response.authority
            if rrset.rdtype == dns.rdatatype.SOA
        ]
    if not owners:
        return (
            'the answer with no DS records has no SOA in its authority '
            'section, can\'t confirm it came from the parent'
        )
    for owner in owners:
        # dns.name comparisons are case-insensitive
        if owner.is_subdomain(name):
            return (
                'the answer with no DS records came from the child side of '
                f'the delegation, its authority section has the SOA of '
                f'{owner.to_text()} rather than the parent\'s, e.g. from a '
                'server authoritative for the zone with split DNS'
            )
        if not name.is_subdomain(owner):
            return (
                'the answer with no DS records has the SOA of '
                f'{owner.to_text()} in its authority section, not one of the '
                'zone\'s ancestors, can\'t confirm it came from the parent'
            )
    return None


def resolver_parent_ds(zone_name):
    '''
    Look up a zone's DS records with the system's recursive resolver.

    The resolver answers DS queries from the parent side of the delegation.
    This is a limited view: the answer is one resolver's view of the parent,
    and may come from its cache. Finding no DS records doesn't prove the
    parent has removed them, or that the old records' TTL has expired.

    An answer with no DS records, NXDOMAIN included, is only accepted when
    its authority section holds the SOA of one of the zone's ancestors, the
    parent side. One that
    holds the zone's own SOA, or one below it, came from the child side, e.g.
    from a server authoritative for the zone with split DNS, and one without
    an SOA can't be confirmed, both raise :class:`DsLookupError`.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str

    :return: The text form of each DS record found, empty if this resolver
             found none.
    :rtype: list[str]

    :raises dns.exception.DNSException: When the lookup fails or its answer
                                        can't be trusted, so it can't
                                        establish whether DS records exist.
    '''
    decoded_zone_name = idna_decode(zone_name)
    try:
        answer = dns.resolver.resolve(zone_name, 'DS')
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as e:
        # both are "no DS" answers and both are only trusted from the parent
        # side, NXDOMAIN keeps its responses by query name, there's only one
        if isinstance(e, dns.resolver.NXDOMAIN):
            responses = e.kwargs.get('responses') or {}
            response = next(iter(responses.values()), None)
        else:
            response = e.kwargs.get('response')
        reason = _not_from_parent(dns.name.from_text(zone_name), response)
        if reason:
            error = DsLookupError(reason)
            log.info(
                'resolver_parent_ds: zone=%s, DS lookup failed: %s',
                decoded_zone_name,
                error,
            )
            raise error from e
        log.info(
            'resolver_parent_ds: zone=%s, no DS records found (%s), this is one resolver\'s view, confirm removal at the parent and let the old DS TTL expire before signing stops',
            decoded_zone_name,
            e.__class__.__name__,
        )
        return []
    except dns.exception.DNSException as e:
        log.info(
            'resolver_parent_ds: zone=%s, DS lookup failed: %s',
            decoded_zone_name,
            e,
        )
        raise
    ds = [rdata.to_text() for rdata in answer]
    log.info(
        'resolver_parent_ds: zone=%s, found DS records: %s',
        decoded_zone_name,
        ds,
    )
    return ds


class _IterativeLookup(object):
    '''
    Asks the authoritative servers for a name, without recursion, by
    following referrals down from the root servers. It never uses the
    system's resolver, not even for the nameservers' addresses.

    One instance makes one lookup, :attr:`queries` counts the queries it
    sends so the whole lookup, glueless nameserver lookups included, is
    capped by :data:`MAX_QUERIES`. ``context`` names the caller in its log
    lines.
    '''

    def __init__(self, decoded_zone_name, context='authoritative_parent_ds'):
        self.decoded_zone_name = decoded_zone_name
        self.context = context
        self.queries = 0

    def _log(self, msg, *args):
        log.info(
            '%s: zone=%s, ' + msg, self.context, self.decoded_zone_name, *args
        )

    def _send(self, query, address):
        '''
        Send a query to one server, over UDP and then over TCP when the UDP
        response is truncated.
        '''
        if self.queries >= MAX_QUERIES:
            raise DsLookupError(
                f'gave up after {MAX_QUERIES} queries to authoritative servers'
            )
        self.queries += 1
        try:
            return dns.query.udp(
                query, address, timeout=QUERY_TIMEOUT, raise_on_truncation=True
            )
        except dns.message.Truncated:
            self._log(
                '%s truncated its UDP response, retrying over TCP', address
            )
            return dns.query.tcp(query, address, timeout=QUERY_TIMEOUT)

    def _responses(self, query, addresses):
        '''
        Send a query to each address in turn, yielding each response until
        the caller stops asking or :data:`MAX_SERVERS_PER_STEP` servers have
        answered or timed out. A server that can't be reached at all, e.g.
        an IPv6 address without a route, is skipped and doesn't count.
        '''
        tried = 0
        for address in addresses:
            if tried >= MAX_SERVERS_PER_STEP:
                return
            try:
                response = self._send(query, address)
            except DsLookupError:
                raise
            except OSError as e:
                self._log('skipping %s, it can\'t be reached: %s', address, e)
                continue
            except (EOFError, dns.exception.DNSException) as e:
                tried += 1
                self._log('no usable response from %s: %r', address, e)
                continue
            tried += 1
            yield address, response

    def _addresses(self, ns_names, bailiwick, response, depth):
        '''
        Yield the nameservers' addresses, IPv4 before IPv6, from the
        referral's glue first. Only glue for names in the referring servers'
        own zone, ``bailiwick``, is used, the others' addresses are looked up
        from the root, lazily, when the servers before them didn't answer.
        '''
        glued = []
        for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            for rrset in response.additional:
                if (
                    rrset.rdtype == rdtype
                    and rrset.name in ns_names
                    and rrset.name.is_subdomain(bailiwick)
                ):
                    glued.append(rrset.name)
                    for rdata in rrset:
                        yield rdata.address
        for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            for name in ns_names:
                if name in glued:
                    continue
                try:
                    yield from self._lookup_addresses(name, rdtype, depth + 1)
                except dns.exception.DNSException as e:
                    if self.queries >= MAX_QUERIES:
                        # out of queries, the whole lookup gives up
                        raise
                    self._log(
                        'couldn\'t look up nameserver %s %s: %s',
                        name,
                        dns.rdatatype.to_text(rdtype),
                        e,
                    )

    def _lookup_addresses(self, name, rdtype, depth):
        if depth > MAX_NAMESERVER_DEPTH:
            raise DsLookupError(
                f'gave up looking up nameserver {name}, its lookup nested '
                f'more than {MAX_NAMESERVER_DEPTH} deep'
            )
        _, response = self.query(name, rdtype, depth)
        rrset = response.get_rrset(
            response.answer, name, dns.rdataclass.IN, rdtype
        )
        return [rdata.address for rdata in rrset or []]

    def _referral(self, name, rdtype, zone, response):
        '''
        The cut and nameserver names a referral delegates to, or why the
        response isn't a usable referral.
        '''
        if response.rcode() != dns.rcode.NOERROR or response.answer:
            return None, 'not a referral'
        ns = [
            rrset
            for rrset in response.authority
            if rrset.rdtype == dns.rdatatype.NS
        ]
        if len(ns) != 1:
            return None, 'not a referral'
        cut = ns[0].name
        if not name.is_subdomain(cut) or cut == zone:
            return None, f'a referral to {cut} isn\'t closer to {name}'
        if not cut.is_subdomain(zone):
            return None, f'a referral to {cut} isn\'t below {zone}'
        if rdtype == dns.rdatatype.DS and cut == name:
            # RFC 4035 section 3.1.4.1, the parent's servers answer a DS
            # query for a delegation themselves rather than referring it
            return None, (
                f'a referral to {cut}\'s own nameservers rather than an '
                'answer from its parent'
            )
        return (cut, sorted(rdata.target for rdata in ns[0])), None

    def query(self, name, rdtype, depth=0):
        '''
        Follow referrals from the root servers to an authoritative,
        NOERROR or NXDOMAIN, response for ``name`` and ``rdtype``.

        :return: The zone whose servers answered and their response.
        :rtype: tuple(dns.name.Name, dns.message.Message)

        :raises dns.exception.DNSException: When no authoritative response
                                            can be had.
        '''
        zone, response, _ = self._walk(name, rdtype, depth)
        return zone, response

    def delegation(self, name, start=None):
        '''
        Find a zone's delegation, the nameservers its parent's servers refer
        it to, by following referrals until the referral to ``name`` itself.

        :param name: The zone's name.
        :type name: dns.name.Name
        :param start: Where to start instead of the root servers, a zone and
                      its servers' addresses.
        :type start: tuple(dns.name.Name, list[str]) or None

        :return: The parent zone, whose servers answered, the nameserver
                 names, sorted, the addresses of those the referral had glue
                 for, and whether the parent's servers answered for the zone
                 themselves, serving it as well as its parent, so that the
                 parent's side of the delegation can't be seen on its own.
        :rtype: tuple(dns.name.Name, list[dns.name.Name],
                dict[dns.name.Name, list[str]], bool)

        :raises NotDelegatedError: When the authoritative servers say
                 ``name`` isn't delegated.
        :raises dns.exception.DNSException: When no delegation can be found.
        '''
        zone, response, ns_names = self._walk(
            name, dns.rdatatype.NS, start=start, delegation=True
        )
        if ns_names is not None:
            glue = {}
            for rrset in response.additional:
                if (
                    rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA)
                    and rrset.name in ns_names
                    and rrset.name.is_subdomain(zone)
                ):
                    glue.setdefault(rrset.name, []).extend(
                        rdata.address for rdata in rrset
                    )
            return zone, ns_names, glue, False
        if response.rcode() == dns.rcode.NXDOMAIN:
            raise NotDelegatedError(
                f'the authoritative servers for {zone} say {name} doesn\'t '
                'exist, it isn\'t delegated in public DNS',
                zone,
                False,
            )
        rrset = response.get_rrset(
            response.answer, name, dns.rdataclass.IN, dns.rdatatype.NS
        )
        if not rrset:
            raise NotDelegatedError(
                f'the authoritative servers for {zone} have no delegation '
                f'for {name}, it\'s a name inside {zone} rather than a zone '
                'of its own',
                zone,
                True,
            )
        # the parent's servers serve the zone too and answered from its apex
        return zone, sorted(rdata.target for rdata in rrset), {}, True

    def _walk(self, name, rdtype, depth=0, start=None, delegation=False):
        '''
        Follow referrals from the root servers, or ``start``, to an
        authoritative response for ``name`` and ``rdtype``, or with
        ``delegation`` to the referral to ``name`` itself if that comes
        first.

        :return: The zone whose servers answered, their response and, for
                 the referral to ``name``, its nameserver names, None for an
                 authoritative response.
        '''
        query = dns.message.make_query(
            name, rdtype, use_edns=0, payload=EDNS_PAYLOAD
        )
        query.flags &= ~dns.flags.RD
        type_text = dns.rdatatype.to_text(rdtype)
        if start is None:
            zone = dns.name.root
            addresses = [server[1] for server in ROOT_SERVERS] + [
                server[2] for server in ROOT_SERVERS
            ]
        else:
            zone, addresses = start
        for _ in range(MAX_REFERRALS):
            referral = None
            for address, response in self._responses(query, addresses):
                aa = response.flags & dns.flags.AA
                rcode = response.rcode()
                if aa and rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                    self._log(
                        '%s, for %s, answered %s %s: %s',
                        address,
                        zone,
                        name,
                        type_text,
                        dns.rcode.to_text(rcode),
                    )
                    return zone, response, None
                if aa:
                    why = f'authoritative {dns.rcode.to_text(rcode)}'
                else:
                    referral, why = self._referral(name, rdtype, zone, response)
                if referral:
                    break
                self._log(
                    'unusable response from %s, for %s, to %s %s: %s',
                    address,
                    zone,
                    name,
                    type_text,
                    why,
                )
            if referral is None:
                raise DsLookupError(
                    f'no usable response from the servers for {zone} to '
                    f'{name} {type_text}'
                )
            bailiwick = zone
            zone, ns_names = referral
            self._log(
                '%s, for %s, referred %s %s to %s: %s',
                address,
                bailiwick,
                name,
                type_text,
                zone,
                ', '.join(n.to_text() for n in ns_names),
            )
            if delegation and zone == name:
                return bailiwick, response, ns_names
            addresses = self._addresses(ns_names, bailiwick, response, depth)
        raise DsLookupError(
            f'gave up on {name} {type_text} after {MAX_REFERRALS} referrals'
        )


def authoritative_parent_ds(zone_name):
    '''
    Look up a zone's DS records at the parent's authoritative servers,
    following referrals down from the root servers, whose addresses are in
    :data:`ROOT_SERVERS`, without recursion. It never uses the system's
    resolver, so split DNS and the resolver's cache don't affect the answer.
    A response is only accepted from a server authoritative for one of the
    zone's ancestors. Any doubt fails the lookup, there's no fallback to the
    system's resolver.

    Finding no DS records is the parent's current answer. Resolvers may
    still have the old DS records cached until their TTL expires. Only a
    NOERROR answer with no DS records counts as that. An NXDOMAIN for the
    zone always fails the lookup, whatever its authority section holds: the
    public parent says the zone isn't delegated in public DNS, which is how a
    zone that's only delegated in internal DNS usually looks.

    Limits:

    - Responses aren't validated with DNSSEC, the lookup trusts the servers
      it's referred to.
    - It needs outbound access to port 53, UDP and TCP, on servers across
      the internet.
    - A zone that's only delegated in internal DNS can't be checked this
      way, the public servers don't know about the delegation. They usually
      answer NXDOMAIN, which fails the lookup, but when public DNS has a name
      at or below the zone they answer with no DS records, which this lookup
      can't tell from a public delegation without a DS.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str

    :return: The text form of each DS record found, empty if the parent has
             none.
    :rtype: list[str]

    :raises dns.exception.DNSException: When the lookup fails or its answer
                                        can't be trusted, so it can't
                                        establish whether DS records exist.
    '''
    decoded_zone_name = idna_decode(zone_name)
    name = dns.name.from_text(zone_name)
    lookup = _IterativeLookup(decoded_zone_name)
    try:
        zone, response = lookup.query(name, dns.rdatatype.DS)
        rcode = response.rcode()
        rrset = response.get_rrset(
            response.answer, name, dns.rdataclass.IN, dns.rdatatype.DS
        )
        if rrset and rcode == dns.rcode.NOERROR:
            ds = sorted(rdata.to_text() for rdata in rrset)
            log.info(
                'authoritative_parent_ds: zone=%s, found DS records: %s',
                decoded_zone_name,
                ds,
            )
            return ds
        if response.answer:
            raise DsLookupError(
                f'the servers for {zone} answered with records other than '
                'the DS records asked for'
            )
        if rcode == dns.rcode.NXDOMAIN:
            # the public parent says the zone isn't delegated, which is how a
            # zone whose parent only exists in internal DNS looks, never "no
            # DS"
            raise DsLookupError(
                f'the authoritative servers for {zone} say {name} doesn\'t '
                'exist, it isn\'t delegated in public DNS, a zone whose '
                'parent only exists in internal DNS can\'t be checked with '
                'the authoritative lookup'
            )
        reason = _not_from_parent(name, response)
        if reason:
            raise DsLookupError(reason)
        for other in response.authority:
            if not other.name.is_subdomain(zone):
                raise DsLookupError(
                    'the answer with no DS records from the servers for '
                    f'{zone} has records for {other.name} in its '
                    'authority section, outside of their zone'
                )
    except dns.exception.DNSException as e:
        log.info(
            'authoritative_parent_ds: zone=%s, DS lookup failed: %s',
            decoded_zone_name,
            e,
        )
        raise
    log.info(
        'authoritative_parent_ds: zone=%s, no DS records found by the authoritative servers for %s, resolvers may still have the old DS cached, let its TTL expire before signing stops',
        decoded_zone_name,
        zone,
    )
    return []


METHODS = {
    'authoritative': authoritative_parent_ds,
    'resolver': resolver_parent_ds,
}


def key_ds_blocker(key, ds):
    '''
    The first reason, from the key's state, then its algorithm and then the
    DS's digest type, not to publish one of a key's DS records at the
    parent, None when there's none. DS records mustn't be created for the
    SHA-1 signing algorithms, RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7), see
    RFC 9905 section 2. Only SHA-256 and SHA-384 digests are suitable, SHA-1
    must not be used for a DS, see RFC 8624 section 3.3. The target's state comes
    first, see :func:`octodns.cmds.dnssec.publish_blocker`.

    :param key: The key's entry, see
                :meth:`octodns.provider.base.BaseProvider.dnssec_keys`.
    :param ds: The DS record, one of the key's ``ds``.
    :rtype: str or None
    '''
    if key['state'] == 'retired':
        return 'don\'t publish, the key is retired'
    if key['state'] == 'unpublished':
        return 'don\'t publish, the key isn\'t in the zone\'s DNSKEY set'
    if ds.algorithm in DnskeyValue.NO_DS_ALGORITHMS:
        return (
            f'don\'t publish, {DnskeyValue.NO_DS_ALGORITHMS[ds.algorithm]} '
            f'(algorithm {ds.algorithm}) must not be used for a DS'
        )
    if ds.digest_type == 1:
        return 'don\'t publish, SHA-1 must not be used for a DS'
    if ds.digest_type not in DnskeyValue.DS_DIGEST_TYPES:
        return (
            f'don\'t publish, digest type {ds.digest_type} isn\'t suitable '
            'for a DS'
        )
    if key['state'] == 'published':
        return 'the key isn\'t active, only publish to pre-publish a rollover'
    return None


def ds_matches_key(zone_name, key, ds):
    '''
    Whether a DS record refers to one of a provider's keys.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str
    :param key: A key as :meth:`octodns.provider.base.BaseProvider.dnssec_keys`
                returns them.
    :type key: dict
    :param ds: The DS record.
    :type ds: octodns.record.ds.DsValue

    :return: True if it does, False if it doesn't, None when that can't be
             told: the DS's digest type can't be computed, or the key is
             only known by its DS records, none of the DS's digest type,
             and the DS has the key's tag and algorithm.
    :rtype: bool or None
    '''
    if key['dnskey'] is not None:
        return key['dnskey'].matches_ds(zone_name, ds)
    if ds in key['ds']:
        return True
    if (
        ds.key_tag == key['key_tag']
        and ds.algorithm == key['algorithm']
        and ds.digest_type not in {d.digest_type for d in key['ds']}
    ):
        return None
    return False


def parent_ds(zone_name, method='resolver'):
    '''
    Look up the DS records for a zone at its parent with a live DNS query.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str
    :param method: How to look them up, ``resolver`` uses the system's
                   recursive resolver, see :func:`resolver_parent_ds`,
                   ``authoritative`` asks the parent's authoritative servers,
                   found from the root servers, see
                   :func:`authoritative_parent_ds`.
    :type method: str

    :return: The text form of each DS record found, empty if none were.
    :rtype: list[str]

    :raises ValueError: When ``method`` isn't a known lookup method.
    :raises dns.exception.DNSException: When the lookup fails or its answer
                                        can't be trusted, so it can't
                                        establish whether DS records exist.
    '''
    try:
        lookup = METHODS[method]
    except KeyError:
        raise ValueError(f'Unknown DS lookup method: {method}')
    log.info(
        'parent_ds: zone=%s, method=%s, making a live DNS query for its DS records',
        idna_decode(zone_name),
        method,
    )
    return lookup(zone_name)
