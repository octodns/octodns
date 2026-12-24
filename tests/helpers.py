#
#
#

from contextlib import contextmanager
from importlib.util import find_spec
from logging import getLogger
from shutil import rmtree
from tempfile import mkdtemp
from unittest import skipUnless
from unittest.mock import patch

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset

from octodns.processor.base import BaseProcessor
from octodns.provider.base import BaseProvider, DnssecOperation
from octodns.provider.yaml import YamlProvider
from octodns.record import Record
from octodns.record.validator import RecordValidator, ValueValidator
from octodns.secret.base import BaseSecrets
from octodns.zone import Zone
from octodns.zone.validator import ValidationReason, ZoneValidator

# A signed zone, signed.tests., generated once with a throwaway script using
# dnspython 2.9.2 and cryptography: two new ECDSA P-256 (algorithm 13) keys
# made with dns.dnssec.make_dnskey, a KSK (flags 257) and a ZSK (256), and
# dns.dnssec.sign signing the DNSKEY RRset with each of them and the SOA RRset
# below with the ZSK, all with the TTL 3600, inception 2026-01-01 00:00 and
# expiration 2026-01-31 00:00 UTC. The private keys were thrown away. Pass a
# time in between as the checks' now so tests don't age.
KSK_TEXT = (
    '257 3 13 jBG87dYueqkMwk/UP9ELGx5KCm4K3l5T '
    'VKCF6Uv/y4MMl/xRWfiJelKGGC5/96fx lKJpK11hjBWdlNciEc9Gcg=='
)
ZSK_TEXT = (
    '256 3 13 uHiS+2QQ8ttkUZGQGkazEpAX9+hWhh0w '
    'm801UVFaVP0NEI8+8P5t8B7pqyqEm/oM RPCWmgL2Njio7hZLjDVbTg=='
)
SIGNED_SOA = (
    'ns1.signed.tests. hostmaster.signed.tests. 1 7200 900 1209600 3600'
)
DNSKEY_RRSIG_KSK = (
    'DNSKEY 13 2 3600 20260131000000 20260101000000 64661 signed.tests. '
    '2pu75Kf9UKwnQCtVpbqs5O/vaYTC5Ggj Yb77hbg4Z92QgYARvGZ1d7jn7g88/nTB '
    '9Q/7MJXaMn0tv8DUgbe40g=='
)
DNSKEY_RRSIG_ZSK = (
    'DNSKEY 13 2 3600 20260131000000 20260101000000 56390 signed.tests. '
    'veLN3t/h0h2SQc3NdM7TepLI+xnoaeu7 0GKRz2BeKDPbWzxFWyhA9z3rzihICI0P '
    'UkOaQpx+OXeU1KdVGNU3oQ=='
)
SOA_RRSIG_ZSK = (
    'SOA 13 2 3600 20260131000000 20260101000000 56390 signed.tests. '
    'XYjGHIp2BXPmgQgqUrXP1z9Vt3TefkXX IchsN17EDdZwanXHXPpE2jBUrKY4PFot '
    'tGp7EwcQio4AHLw9pHVBPg=='
)


def ds_no_answer(zone_name, soa_owner=None, nxdomain=False):
    '''
    The NoAnswer dnspython raises for a DS query that found no records, with
    a real response like a recursive resolver's: NOERROR and an SOA in the
    authority section. ``soa_owner`` defaults to the zone's parent, the
    parent side of the delegation. Pass False for a response without an SOA.
    With ``nxdomain`` it's the NXDOMAIN raised for a name that doesn't exist,
    with the same authority section.
    '''
    query = dns.message.make_query(zone_name, 'DS')
    response = dns.message.make_response(query, recursion_available=True)
    if nxdomain:
        response.set_rcode(dns.rcode.NXDOMAIN)
    if soa_owner is None:
        soa_owner = dns.name.from_text(zone_name).parent().to_text()
    if soa_owner is not False:
        response.authority.append(
            dns.rrset.from_text(
                soa_owner,
                900,
                'IN',
                'SOA',
                'ns.example. hostmaster.example. 1 7200 900 1209600 86400',
            )
        )
    if nxdomain:
        qname = dns.name.from_text(zone_name)
        return dns.resolver.NXDOMAIN(
            qnames=[qname], responses={qname: response}
        )
    return dns.resolver.NoAnswer(response=response)


def resolve_no_ds(qname, rdtype):
    '''
    A dns.resolver.resolve side_effect, the parent has no DS for any zone.
    '''
    raise ds_no_answer(qname)


def rrset(owner, rdtype, *values, ttl=3600):
    return dns.rrset.from_text(owner, ttl, 'IN', rdtype, *values)


def dns_referral(cut, nameservers, glue=None):
    '''
    The parts of a referral to ``cut``'s ``nameservers``, a list of names,
    for :class:`FakeAuthoritativeServers`. ``glue`` maps a nameserver's name
    to its addresses.
    '''
    additional = []
    for name, addresses in (glue or {}).items():
        v4 = [a for a in addresses if ':' not in a]
        v6 = [a for a in addresses if ':' in a]
        if v4:
            additional.append(rrset(name, 'A', *v4))
        if v6:
            additional.append(rrset(name, 'AAAA', *v6))
    return {
        'authority': [rrset(cut, 'NS', *nameservers)],
        'additional': additional,
    }


def dns_soa(owner):
    return rrset(
        owner,
        'SOA',
        'ns.example. hostmaster.example. 1 7200 900 1209600 86400',
        ttl=900,
    )


class FakeAuthoritativeServers(object):
    '''
    Stands in for ``dns.query.udp`` and ``dns.query.tcp``, answering each
    query with a real ``dns.message`` response built for it.

    ``replies`` maps ``(address, qname, rdtype)`` to the reply: an exception
    to raise, or a dict of the response's parts, any of ``rcode`` (default
    NOERROR), ``aa`` (default False), ``tc`` (default False, True only
    truncates the UDP response, TCP gets it all), ``tcp_error`` (an
    exception the TCP retry raises), ``answer``, ``authority`` and
    ``additional``, lists of rrsets. A query without a reply times out.
    Each query is recorded in ``asked`` as ``(protocol, address, qname,
    rdtype)`` and the messages themselves in ``queries``.
    '''

    def __init__(self, replies):
        self.replies = {
            (address, qname.lower(), rdtype): reply
            for (address, qname, rdtype), reply in replies.items()
        }
        self.asked = []
        self.queries = []

    def _reply(self, protocol, query, where):
        question = query.question[0]
        qname = question.name.to_text().lower()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        self.asked.append((protocol, where, qname, rdtype))
        self.queries.append(query)
        reply = self.replies.get((where, qname, rdtype))
        if reply is None:
            raise dns.exception.Timeout(timeout=3)
        if isinstance(reply, BaseException):
            raise reply
        if protocol == 'udp' and reply.get('tc'):
            raise dns.message.Truncated()
        if protocol == 'tcp' and reply.get('tcp_error'):
            raise reply['tcp_error']
        response = dns.message.make_response(query)
        response.set_rcode(reply.get('rcode', dns.rcode.NOERROR))
        if reply.get('aa'):
            response.flags |= dns.flags.AA
        for section in ('answer', 'authority', 'additional'):
            getattr(response, section).extend(reply.get(section, []))
        # through the wire format, as dns.query returns it
        return dns.message.from_wire(response.to_wire())

    def udp(self, query, where, timeout=None, raise_on_truncation=False):
        assert raise_on_truncation
        return self._reply('udp', query, where)

    def tcp(self, query, where, timeout=None):
        return self._reply('tcp', query, where)

    @contextmanager
    def patch(self):
        with (
            patch('dns.query.udp', side_effect=self.udp),
            patch('dns.query.tcp', side_effect=self.tcp),
        ):
            yield self


def zone_server_replies(
    address,
    zone_name,
    ns=(),
    soa=True,
    soa_rrsigs=(),
    dnskeys=(),
    dnskey_rrsigs=(),
    **kwargs,
):
    '''
    The replies, for :class:`FakeAuthoritativeServers`, of one of a zone's
    nameservers at ``address`` to the SOA, DNSKEY and NS queries about the
    zone: authoritative answers with the given records and signatures, RDATA
    text. ``soa`` is True for a made up SOA, or its RDATA text, or False for
    none. ``kwargs`` are added to every reply, e.g. ``aa=False``.
    '''

    def reply(*rrsets):
        return {
            'aa': True,
            'answer': [r for r in rrsets if r is not None],
            **kwargs,
        }

    def maybe(rdtype, values):
        return rrset(zone_name, rdtype, *values) if values else None

    if soa is True:
        soa_rrset = dns_soa(zone_name)
    else:
        soa_rrset = maybe('SOA', [soa] if soa else [])
    return {
        (address, zone_name, 'SOA'): reply(
            soa_rrset, maybe('RRSIG', soa_rrsigs)
        ),
        (address, zone_name, 'DNSKEY'): reply(
            maybe('DNSKEY', dnskeys), maybe('RRSIG', dnskey_rrsigs)
        ),
        (address, zone_name, 'NS'): reply(maybe('NS', ns)),
    }


def fake_resolve(answers):
    '''
    A dns.resolver.resolve side_effect answering from ``answers``, a dict of
    ``(qname, rdtype)`` to a list of RDATA text, or an exception to raise. A
    question without an answer gets NXDOMAIN. The rdtype may be given as text
    or a dns.rdatatype.
    '''

    def resolve(qname, rdtype):
        qname = str(qname).lower()
        rdtype = dns.rdatatype.to_text(dns.rdatatype.RdataType.make(rdtype))
        answer = answers.get((qname, rdtype))
        if answer is None:
            raise dns.resolver.NXDOMAIN(qnames=[dns.name.from_text(qname)])
        if isinstance(answer, BaseException):
            raise answer
        return list(rrset(qname, rdtype, *answer))

    return resolve


@contextmanager
def zone_validators_snapshot():
    reg = Zone.validators
    configured_snap = reg.configured
    active_snap = dict(reg.active)
    avail_snap = dict(reg.available)
    try:
        yield
    finally:
        reg.configured = configured_snap
        reg.active.clear()
        reg.active.update(active_snap)
        reg.available.clear()
        reg.available.update(avail_snap)


@contextmanager
def validators_snapshot():
    reg = Record.validators
    configured_snap = reg.configured
    active_record_snap = {k: dict(v) for k, v in reg.active_record.items()}
    active_value_snap = {k: dict(v) for k, v in reg.active_value.items()}
    avail_record_snap = {k: dict(v) for k, v in reg.available_record.items()}
    avail_value_snap = {k: dict(v) for k, v in reg.available_value.items()}
    try:
        yield
    finally:
        reg.configured = configured_snap
        reg.active_record.clear()
        reg.active_record.update(active_record_snap)
        reg.active_value.clear()
        reg.active_value.update(active_value_snap)
        reg.available_record.clear()
        reg.available_record.update(avail_record_snap)
        reg.available_value.clear()
        reg.available_value.update(avail_value_snap)


class SimpleSource(object):
    def __init__(self, id='test'):
        pass


class SimpleProvider(object):
    SUPPORTS_GEO = False
    SUPPORTS_DYNAMIC = False
    SUPPORTS = set(('A',))
    id = 'test'

    def __init__(self, id='test'):
        pass

    def populate(self, zone, source=False, lenient=False):
        pass

    def supports(self, record):
        return True

    def __repr__(self):
        return self.__class__.__name__


class GeoProvider(object):
    SUPPORTS_GEO = True
    SUPPORTS_DYNAMIC = False
    SUPPORTS = set(('A', 'AAAA', 'TXT'))
    id = 'test'

    def __init__(self, id='test'):
        pass

    def populate(self, zone, source=False, lenient=False):
        pass

    def supports(self, record):
        return True

    def __repr__(self):
        return self.__class__.__name__


class DynamicProvider(object):
    SUPPORTS_GEO = False
    SUPPORTS_DYNAMIC = True
    SUPPORTS = set(('A', 'AAAA', 'TXT'))
    id = 'test'

    def __init__(self, id='test'):
        pass

    def populate(self, zone, source=False, lenient=False):
        pass

    def supports(self, record):
        return True

    def __repr__(self):
        return self.__class__.__name__


class NoSshFpProvider(SimpleProvider):
    def supports(self, record):
        return record._type != 'SSHFP'


class TemporaryDirectory(object):
    def __init__(self, delete_on_exit=True):
        self.delete_on_exit = delete_on_exit

    def __enter__(self):
        self.dirname = mkdtemp()
        return self

    def __exit__(self, *args, **kwargs):
        if self.delete_on_exit:
            rmtree(self.dirname)
        else:
            raise Exception(self.dirname)


class WantsConfigProcessor(BaseProcessor):
    def __init__(self, name, some_config):
        super().__init__(name)


class PlannableProvider(BaseProvider):
    log = getLogger('PlannableProvider')

    SUPPORTS_GEO = False
    SUPPORTS_DYNAMIC = False
    SUPPORTS = set(('A', 'AAAA', 'TXT'))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

    def populate(self, zone, source=False, target=False, lenient=False):
        pass

    def supports(self, record):
        return True

    def __repr__(self):
        return self.__class__.__name__


class DnssecProvider(PlannableProvider):
    log = getLogger('DnssecProvider')

    SUPPORTS_DNSSEC = True

    def __init__(self, *args, dnssec_state=None, dnssec_keys=None, **kwargs):
        super().__init__(*args, **kwargs)
        # zone name -> observed state dict as returned by _dnssec_state,
        # missing means unsigned
        self.dnssec_state = {
            k: dict(v) for k, v in (dnssec_state or {}).items()
        }
        self.dnssec_state_calls = []
        # zone name -> list of key dicts as returned by _dnssec_keys, missing
        # means no keys
        self.dnssec_keys_data = dict(dnssec_keys or {})
        # DS values returned by _dnssec_log_ds on the last enable
        self.dnssec_logged_ds = None
        # (zone name, operation) in the order they were applied
        self.dnssec_applied = []

    def _dnssec_state(self, zone):
        self.dnssec_state_calls.append(zone.name)
        return dict(self.dnssec_state.get(zone.name, {'signing': False}))

    def _dnssec_keys(self, zone):
        return self.dnssec_keys_data.get(zone.name, [])

    def _apply(self, plan):
        dnssec = (plan.meta or {}).get('dnssec')
        if not dnssec:
            return
        name = plan.desired.name
        state = self.dnssec_state.setdefault(name, {'signing': False})
        for operation in dnssec['operations']:
            self.dnssec_applied.append((name, operation))
            if operation == DnssecOperation.ENABLE:
                state['signing'] = True
                state.pop('ds_withdrawal_requested', None)
                self.dnssec_logged_ds = self._dnssec_log_ds(plan.desired)
            elif operation == DnssecOperation.WITHDRAW_DS:
                state['ds_withdrawal_requested'] = True
            else:
                state['signing'] = False
                state.pop('ds_withdrawal_requested', None)


class DnssecStopSigningProvider(DnssecProvider):
    '''
    Plans its own disable, stopping signing straight away without the
    default's hold while the parent has a DS.
    '''

    def _dnssec_operations(self, zone, state, enabled):
        return [DnssecOperation.STOP_SIGNING]


class TestYamlProvider(YamlProvider):
    pass


class TestBaseProcessor(BaseProcessor):
    pass


class CountingProcessor(BaseProcessor):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.count = 0

    def process_source_zone(self, zone, sources, lenient=False):
        self.count += len(zone.records)
        return zone


class TestRecordValidator(RecordValidator):
    def __init__(self, id, min_ttl=None, **kwargs):
        super().__init__(id, **kwargs)
        self.min_ttl = min_ttl

    def validate(self, record_cls, name, fqdn, data):
        if self.min_ttl and data.get('ttl', 0) < self.min_ttl:
            return [f'ttl must be at least {self.min_ttl}']
        return []


class TestValueValidator(ValueValidator):
    def __init__(self, id, **kwargs):
        super().__init__(id, **kwargs)

    def validate(self, value_cls, data, _type):
        return []


class NotAValidator:
    def __init__(self, id):
        self.id = id


class TestZoneValidator(ZoneValidator):
    def __init__(self, id, require_mx=False, **kwargs):
        super().__init__(id, **kwargs)
        self.require_mx = require_mx

    def validate(self, zone):
        if self.require_mx:
            mx_records = zone.get('', type='MX')
            if not mx_records:
                return [
                    ValidationReason(
                        'zone apex is missing an MX record',
                        [],
                        validator_id=self.id,
                    )
                ]
        return []


class NotAZoneValidator:
    def __init__(self, id):
        self.id = id


class DummySecrets(BaseSecrets):
    def __init__(self, name, prefix):
        super().__init__(name)
        self.log.info('__init__: name=%s, prefix=%s', name, prefix)
        self.prefix = prefix

    def fetch(self, name, source):
        return f'{self.prefix}{name}'


# Checking signatures needs the optional cryptography package, see
# dnspython[dnssec]. It isn't in the test extra, so the tests that need real
# signature validation are skipped without it. Looking for it doesn't import
# it.
needs_cryptography = skipUnless(
    find_spec('cryptography') is not None,
    'needs the optional cryptography package',
)
