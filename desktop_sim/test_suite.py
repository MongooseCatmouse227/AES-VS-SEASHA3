"""Correctness, cross-implementation, and output-randomness smoke tests."""

from __future__ import annotations

import hashlib
import unittest

from core.key_schedule import _keccak_state_stream, aes_key_schedule, seasha3_key_schedule
from core.modes import SEASHA3_CBC, SEASHA3_ECB
from core.sbox_aes import SBoxAESBlockCipher, SBOX
from core.tbox_aes import TBoxAESBlockCipher


class CipherTests(unittest.TestCase):
    def test_aes_sbox_and_nist_block_vector(self) -> None:
        self.assertEqual(SBOX[0], 0x63)
        self.assertEqual(SBOX[0x53], 0xED)
        keys = aes_key_schedule(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
        cipher = SBoxAESBlockCipher(keys)
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        ciphertext = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(cipher.encrypt_block(plaintext), ciphertext)
        self.assertEqual(cipher.decrypt_block(ciphertext), plaintext)
        tbox = TBoxAESBlockCipher(keys)
        self.assertEqual(tbox.encrypt_block(plaintext), ciphertext)
        self.assertEqual(tbox.decrypt_block(ciphertext), plaintext)

    def test_keccak_absorption_matches_sha3_256_digest_prefix(self) -> None:
        message = b"SEASHA3 schedule validation"
        stream = _keccak_state_stream(message, 32)
        self.assertEqual(stream, hashlib.sha3_256(message).digest())

    def test_sbox_tbox_crosscheck_and_roundtrips_all_key_sizes(self) -> None:
        payload = bytes((index * 37 + 11) & 0xFF for index in range(83))
        for key_size in (16, 24, 32):
            with self.subTest(key_size=key_size):
                subkeys = seasha3_key_schedule(bytes(range(key_size)))
                sbox = SBoxAESBlockCipher(subkeys)
                tbox = TBoxAESBlockCipher(subkeys)
                block = bytes(range(16))
                self.assertEqual(sbox.encrypt_block(block), tbox.encrypt_block(block))
                self.assertEqual(sbox.decrypt_block(block), tbox.decrypt_block(block))
                for cipher_type in (SBoxAESBlockCipher, TBoxAESBlockCipher):
                    ecb = SEASHA3_ECB(cipher_type(subkeys))
                    cbc = SEASHA3_CBC(cipher_type(subkeys), iv_source=lambda n: bytes(range(n)))
                    self.assertEqual(ecb.decrypt(ecb.encrypt(payload)), payload)
                    self.assertEqual(cbc.decrypt(cbc.encrypt(payload)), payload)

    def test_seasha3_schedule_shapes_and_determinism(self) -> None:
        for size, expected_round_keys in ((16, 11), (24, 13), (32, 15)):
            key = bytes(range(size))
            keys = seasha3_key_schedule(key)
            self.assertEqual(len(keys), expected_round_keys)
            self.assertTrue(all(len(round_key) == 16 for round_key in keys))
            self.assertEqual(keys, seasha3_key_schedule(key))

    def test_pkcs7_validation_and_mode_input_validation(self) -> None:
        cipher = SBoxAESBlockCipher(seasha3_key_schedule(bytes(16)))
        ecb = SEASHA3_ECB(cipher)
        cbc = SEASHA3_CBC(cipher, iv_source=lambda n: bytes(n))
        with self.assertRaises(ValueError):
            ecb.decrypt(b"\x00" * 16)
        with self.assertRaises(ValueError):
            cbc.decrypt(b"\x00" * 16)
        with self.assertRaises(ValueError):
            cipher.encrypt_block(b"short")

    def test_ciphertext_bit_randomness_smoke_check(self) -> None:
        cipher = SBoxAESBlockCipher(seasha3_key_schedule(bytes(range(16))))
        output = b"".join(cipher.encrypt_block(i.to_bytes(16, "big")) for i in range(256))
        bits = [((byte >> bit) & 1) for byte in output for bit in range(8)]
        ones = sum(bits)
        transitions = sum(bits[index] != bits[index - 1] for index in range(1, len(bits)))
        self.assertGreater(ones / len(bits), 0.40)
        self.assertLess(ones / len(bits), 0.60)
        self.assertGreater(transitions / (len(bits) - 1), 0.45)
        self.assertLess(transitions / (len(bits) - 1), 0.55)


if __name__ == "__main__":
    unittest.main()
