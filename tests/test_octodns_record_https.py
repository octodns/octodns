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
            'key7': '/q{;dns}',
            'key8': None,
            'key667': 'hello world',
        }
        value = HttpsValue(
            {'svcpriority': 1, 'targetname': '.', 'svcparams': params}
        )
        rdata = value.to_rdata_text()
        self.assertEqual(
            r'1 . alpn="h2,f\\\\oo\\,bar" key7="/q{;dns}" key8 '
            'key667="hello world"',
            rdata,
        )
        self.assertEqual(
            {'svcpriority': 1, 'targetname': '.', 'svcparams': params},
            HttpsValue.from_rdata_text(rdata),
        )
