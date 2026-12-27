#
#
#

import socket
from contextlib import contextmanager
from functools import wraps
from logging import getLogger
from shutil import rmtree
from tempfile import mkdtemp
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

# The tests run under pytest-socket's --disable-socket, which swaps a guard in
# for socket.socket during each test. This is captured at import, before any
# test runs, so it's the real class.
_real_socket = socket.socket
_real_socketpair = socket.socketpair


def _socketpair(*args, **kwargs):
    # socket.socketpair looks socket.socket up when it's called, the real
    # class is only in place for the duration of that call
    with patch('socket.socket', _real_socket):
        return _real_socketpair(*args, **kwargs)


def socketpair_only(func):
    '''
    Test decorator that allows ``socket.socketpair()`` and nothing else.

    asyncio's event loop creates a socket pair to wake itself up, so anything
    that runs one fails under ``--disable-socket``. The two ends of a pair are
    connected to each other and can't reach the network. Everything else stays
    blocked for the decorated test: creating a socket of any family,
    ``socket.getaddrinfo``, and ``socket.gethostbyname``.

    Use this rather than pytest-socket's markers and fixtures for enabling
    sockets or allowing hosts, which open up far more. ``script/lint`` rejects
    those.
    '''

    @wraps(func)
    def wrapper(*args, **kwargs):
        with patch('socket.socketpair', _socketpair):
            return func(*args, **kwargs)

    return wrapper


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
    truncates the UDP response, TCP gets it all), ``answer``, ``authority``
    and ``additional``, lists of rrsets. A query without a reply times out.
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
