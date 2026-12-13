import unittest

from celltx.mnemonic import MnemonicError, generate, keypair, normalize


class TestMnemonic(unittest.TestCase):
    def test_bip39_vector_words(self):
        # BIP-39 test vector: 16 zero bytes -> "abandon" x11 + "about"
        self.assertEqual(generate(bytes(16)), " ".join(["abandon"] * 11 + ["about"]))
        self.assertEqual(generate(b"\x7f" * 16).split()[-1], "yellow")

    def test_same_words_same_keys(self):
        p = generate()
        self.assertEqual(keypair(p).address, keypair("  " + p.upper() + " ").address)
        self.assertNotEqual(keypair(p).address, keypair(generate()).address)

    def test_typos_are_caught(self):
        w = generate().split()
        with self.assertRaises(MnemonicError):
            normalize(" ".join(w[:11]))
        with self.assertRaises(MnemonicError):
            normalize(" ".join(w[:11] + ["notaword"]))
        swapped = w[:]
        swapped[0], swapped[1] = swapped[1], swapped[0]
        if swapped != w:
            caught = 0
            for i in range(30):
                w2 = generate().split()
                s2 = w2[:]; s2[3], s2[7] = s2[7], s2[3]
                try:
                    normalize(" ".join(s2))
                except MnemonicError:
                    caught += 1
            self.assertGreater(caught, 20, "swapped words usually fail the checksum")

    def test_signs_and_verifies(self):
        from celltx.crypto import verify
        kp = keypair(generate())
        self.assertTrue(verify(kp.pubkey, b"hi", kp.sign(b"hi")))


if __name__ == "__main__":
    unittest.main()
