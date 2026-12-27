#
#
#

from unittest import TestCase

from octodns.record.https import HttpsValue


class TestRecordHttps(TestCase):

    def test_svcparams_round_trip(self):
        # details are covered in test_octodns_record_svcb.py
        params = {
            'alpn': ['h2', r'f\oo,bar'],
            'dohpath': '/q{;dns}',
            'ohttp': None,
            'key667': 'hello world',
        }
        value = HttpsValue(
            {'svcpriority': 1, 'targetname': '.', 'svcparams': params}
        )
        rdata = value.to_rdata_text()
        self.assertEqual(
            r'1 . alpn="h2,f\\\\oo\\,bar" dohpath="/q{;dns}" ohttp '
            'key667="hello world"',
            rdata,
        )
        self.assertEqual(
            {'svcpriority': 1, 'targetname': '.', 'svcparams': params},
            HttpsValue.from_rdata_text(rdata),
        )

    def test_svcparams_canonical_keys(self):
        # details are covered in test_octodns_record_svcb.py
        def value(svcparams):
            return HttpsValue(
                {'svcpriority': 1, 'targetname': '.', 'svcparams': svcparams}
            )

        generic = value({'key1': '\x02h2\x02h3', 'key7': '/q{?dns}'})
        self.assertEqual(
            generic, value({'alpn': ['h2', 'h3'], 'dohpath': '/q{?dns}'})
        )
        rdata = '1 . alpn=h2,h3 dohpath=/q{?dns}'
        self.assertEqual(rdata, generic.to_rdata_text())
        self.assertEqual(
            generic.svcparams,
            HttpsValue.from_rdata_text(r'1 . key1=\002h2\002h3 key7=/q{?dns}')[
                'svcparams'
            ],
        )
