#
#
#

from logging import getLogger
from typing import List, Optional

import dns.resolver
from dns.resolver import Answer

from octodns.record.base import Record

from .base import BaseProcessor, ProcessorException


class SpfValueException(ProcessorException):
    pass


class SpfDnsLookupException(ProcessorException):
    pass


class SpfDnsLookupProcessor(BaseProcessor):
    '''
    Validate that SPF values in TXT records are valid.

    Example usage::

      processors:
        spf:
          class: octodns.processor.spf.SpfDnsLookupProcessor

      zones:
        example.com.:
          sources:
            - config
          processors:
            - spf
          targets:
            - route53

    The validation can be skipped for specific records by setting the lenient
    flag, e.g.::

      _spf:
        octodns:
          lenient: true
        ttl: 86400
        type: TXT
        value: v=spf1 ptr ~all
    '''

    log = getLogger('SpfDnsLookupProcessor')

    def __init__(self, name, **kwargs):
        self.log.debug(f"SpfDnsLookupProcessor: {name}")
        super().__init__(name, **kwargs)

    def _get_spf_from_txt_values(
        self, record: Record, values: List[str]
    ) -> Optional[str]:
        self.log.debug(
            f"_get_spf_from_txt_values: record={record.fqdn} values={values}"
        )

        # SPF values begin with the version, which is case-insensitive
        # and may stand alone with no mechanisms after it, but must be a
        # whole term so that e.g. 'v=spf10' does not count,
        # https://datatracker.ietf.org/doc/html/rfc7208#section-4.5
        spf = [
            value
            for value in values
            if value[:6].lower() == 'v=spf1'
            and (len(value) == 6 or value[6] in ' \t')
        ]

        # No SPF values in the TXT record
        if len(spf) == 0:
            return None

        # More than one SPF value resolves as "permerror", https://datatracker.ietf.org/doc/html/rfc7208#section-4.5
        if len(spf) > 1:
            raise SpfValueException(
                f"{record.fqdn} has more than one SPF value in the TXT record"
            )

        return spf[0]

    def _process_answer(self, answer: Answer) -> List[str]:
        values = []

        for value in answer:
            text_value = value.to_text()
            processed_value = text_value[1:-1].replace('" "', '')
            values.append(processed_value)

        return values

    def _check_dns_lookups(
        self, record: Record, values: List[str], lookups: int = 0
    ) -> int:
        self.log.debug(
            f"_check_dns_lookups: record={record.fqdn} values={values} lookups={lookups}"
        )

        spf = self._get_spf_from_txt_values(record, values)

        if spf is None:
            return lookups

        # Mechanism and modifier names are case-insensitive, https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.1
        terms = spf[len('v=spf1') :].lower().split()
        has_all = any(term.lstrip('+-~?') == 'all' for term in terms)

        for term in terms:
            # Qualifiers don't change what a mechanism costs, https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.1
            if term.startswith(('+', '-', '~', '?')):
                term = term[1:]

            if term.startswith('ptr'):
                raise SpfValueException(
                    f"{record.fqdn} uses the deprecated ptr mechanism"
                )

            # A redirect is ignored when there's an all mechanism, https://datatracker.ietf.org/doc/html/rfc7208#section-5.1
            if has_all and term.startswith('redirect='):
                continue

            # These terms cost one DNS lookup each
            if term != 'all' and term.startswith(
                ('a', 'mx', 'exists:', 'redirect', 'include:')
            ):
                lookups += 1
                if lookups > 10:
                    raise SpfDnsLookupException(
                        f"{record.fqdn} exceeds the 10 DNS lookup limit in the SPF record"
                    )

            # An include or redirect can result in further lookups after resolving the DNS record
            if term.startswith(('include:', 'redirect=')):
                domain = term.removeprefix('include:').removeprefix('redirect=')
                # Macros are expanded for each message, so there's nothing to
                # resolve, https://datatracker.ietf.org/doc/html/rfc7208#section-7
                if '%' in domain:
                    continue
                answer = dns.resolver.resolve(domain, 'TXT')
                answer_values = self._process_answer(answer)
                lookups = self._check_dns_lookups(
                    record, answer_values, lookups
                )

        return lookups

    def process_source_zone(self, zone, sources, lenient=False):
        for record in zone.records:
            if record._type != 'TXT':
                continue

            if record.lenient:
                continue

            self._check_dns_lookups(record, record.values, 0)

        return zone
