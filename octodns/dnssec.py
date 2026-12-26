#
# Looks up a zone's DS records at its parent
#

from logging import getLogger

import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver

from .idna import idna_decode

log = getLogger('Dnssec')


class DsLookupError(dns.exception.DNSException):
    '''
    A DS lookup got an answer that can't be trusted to show whether the
    zone's parent has DS records for it.
    '''

    msg = 'The DS lookup answer can\'t be trusted'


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


METHODS = {'resolver': resolver_parent_ds}


def parent_ds(zone_name, method='resolver'):
    '''
    Look up the DS records for a zone at its parent with a live DNS query.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str
    :param method: How to look them up, ``resolver`` uses the system's
                   recursive resolver, see :func:`resolver_parent_ds`.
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
        'parent_ds: zone=%s, method=%s, making a live DNS query for its DS records as a safety check before DNSSEC signing stops',
        idna_decode(zone_name),
        method,
    )
    return lookup(zone_name)
