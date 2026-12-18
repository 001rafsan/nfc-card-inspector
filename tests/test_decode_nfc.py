import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import decode_nfc


class TestDecodeNfc(unittest.TestCase):
    def test_uid_7byte_nxp(self):
        res = decode_nfc.decode_uid("04A1B2C3D4E5F6")
        self.assertEqual(res["bytes"], 7)
        self.assertEqual(res["manufacturer"], "NXP Semiconductors")
        self.assertIn("4B_big_endian_dec", res["printed_number_candidates"])
        self.assertIn("FC=", res["printed_number_candidates"]["wiegand26_be_last3B"])

    def test_uid_4byte_random(self):
        res = decode_nfc.decode_uid("08112233")
        self.assertEqual(res["bytes"], 4)
        self.assertTrue(res.get("is_random_uid"))

    def test_uid_8byte_iso15693(self):
        res = decode_nfc.decode_uid("E004010011223344")
        self.assertEqual(res["bytes"], 8)
        self.assertIn("15693", res.get("standard_hint", ""))
        self.assertEqual(res["manufacturer"], "NXP Semiconductors")

    def test_atqa_sak_canonical_and_reversed(self):
        res1 = decode_nfc.decode_atqa_sak("0044", "00", None)
        res2 = decode_nfc.decode_atqa_sak("4400", "00", None)
        self.assertEqual(res1["forum_type"], "NFC Forum Type 2")
        self.assertEqual(res2["forum_type"], "NFC Forum Type 2")
        self.assertIn("byte-reversed", res2["atqa_orientation"])

    def test_atqa_sak_desfire(self):
        res = decode_nfc.decode_atqa_sak("0344", "20", None)
        self.assertEqual(res["forum_type"], "NFC Forum Type 4")
        self.assertTrue(any("DESFire" in c for c in res["candidates"]))

    def test_get_version_ntag_and_ultralight(self):
        self.assertIn("NTAG213", decode_nfc.decode_get_version("0004040201000F03")["identified_chip"])
        self.assertIn("NTAG215", decode_nfc.decode_get_version("0004040201001103")["identified_chip"])
        self.assertIn("NTAG216", decode_nfc.decode_get_version("0004040201001303")["identified_chip"])
        self.assertIn("Ultralight EV1", decode_nfc.decode_get_version("0004030101000E03")["identified_chip"])

    def test_ndef_uri_and_text(self):
        uri_rec = decode_nfc.decode_ndef("D1010B55046769746875622E636F6D")
        self.assertEqual(len(uri_rec), 1)
        self.assertEqual(uri_rec[0]["decoded"], "https://github.com")

        txt_rec = decode_nfc.decode_ndef("D101085402656E48656C6C6F")
        self.assertEqual(len(txt_rec), 1)
        self.assertEqual(txt_rec[0]["decoded"], "[en] Hello")

    def test_extract_from_log(self):
        sample = """
        UID: 04:A1:B2:C3:D4:E5:F6
        ATQA: 0x0044
        SAK: 0x00
        Version: 00 04 04 02 01 00 11 03
        """
        ext = decode_nfc.extract_from_log(sample)
        self.assertEqual(ext["uid"], "04A1B2C3D4E5F6")
        self.assertEqual(ext["atqa"], "0044")
        self.assertEqual(ext["sak"], "00")
        self.assertEqual(ext["version"], "0004040201001103")


if __name__ == "__main__":
    unittest.main()
