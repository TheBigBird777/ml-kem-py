import hashlib
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import mlkem  # noqa: E402
import acvp  # noqa: E402


class TestNistVectors(unittest.TestCase):
    """Offline subset of the NIST ACVP vectors (tests/vectors.json)."""

    def test_vectors(self):
        with open(os.path.join(HERE, "vectors.json")) as f:
            cases = json.load(f)["cases"]
        self.assertEqual(len(cases), 90)
        for c in cases:
            p = mlkem.PARAMS[c["set"]]
            with self.subTest(set=c["set"], fn=c["fn"], tcId=c["tcId"]):
                if c["fn"] == "keyGen":
                    ek, dk = p.keygen_internal(bytes.fromhex(c["d"]), bytes.fromhex(c["z"]))
                    self.assertEqual(hashlib.sha256(ek).hexdigest(), c["ek_sha256"])
                    self.assertEqual(hashlib.sha256(dk).hexdigest(), c["dk_sha256"])
                else:
                    self.assertTrue(acvp.check_case(p, c["fn"], c))

    @unittest.skipUnless(os.environ.get("ACVP_DIR"), "set ACVP_DIR to run all 240 NIST ACVP cases")
    def test_full_acvp(self):
        self.assertTrue(acvp.run(os.environ["ACVP_DIR"]))


class TestApi(unittest.TestCase):
    def test_roundtrip_all_sets(self):
        for p in mlkem.PARAMS.values():
            ek, dk = p.keygen()
            self.assertEqual((len(ek), len(dk)), (p.ek_len, p.dk_len))
            key, c = p.encaps(ek)
            self.assertEqual(len(c), p.ct_len)
            self.assertEqual(p.decaps(dk, c), key)

    def test_tampered_ciphertext_gives_different_key(self):
        p = mlkem.ML_KEM_768
        ek, dk = p.keygen()
        key, c = p.encaps(ek)
        bad = bytes([c[0] ^ 1]) + c[1:]
        self.assertNotEqual(p.decaps(dk, bad), key)  # implicit rejection, no exception

    def test_input_checks(self):
        p = mlkem.ML_KEM_512
        ek, dk = p.keygen()
        _, c = p.encaps(ek)
        with self.assertRaises(ValueError):
            p.encaps(ek[:-1])
        with self.assertRaises(ValueError):
            p.encaps(b"\xff\xff" + ek[2:])  # coefficient 4095 >= q fails the modulus check
        with self.assertRaises(ValueError):
            p.decaps(dk, c[:-1])
        with self.assertRaises(ValueError):
            bad_h = bytes(x ^ 0xFF for x in dk[-64:-32])
            p.decaps(dk[:-64] + bad_h + dk[-32:], c)  # wrong H(ek) fails the hash check
        with self.assertRaises(ValueError):
            p.keygen_internal(bytes(31), bytes(32))

    def test_ntt_roundtrip(self):
        f = list(range(256))
        self.assertEqual(mlkem._intt(mlkem._ntt(f)), f)


if __name__ == "__main__":
    unittest.main()
