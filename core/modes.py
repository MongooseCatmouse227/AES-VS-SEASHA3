"""PKCS#7-padded ECB and IV-prefixed CBC block modes."""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Protocol


class BlockCipher(Protocol):
    block_size: int

    def encrypt_block(self, block: bytes) -> bytes: ...

    def decrypt_block(self, block: bytes) -> bytes: ...


def _pad(data: bytes, block_size: int) -> bytes:
    padding = block_size - (len(data) % block_size)
    return data + bytes([padding]) * padding


def _unpad(data: bytes, block_size: int) -> bytes:
    if not data or len(data) % block_size:
        raise ValueError("padded plaintext must contain complete blocks")
    padding = data[-1]
    if padding < 1 or padding > block_size or data[-padding:] != bytes([padding]) * padding:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-padding]


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


class SEASHA3_ECB:
    """Electronic Codebook baseline with PKCS#7 padding."""

    def __init__(self, cipher: BlockCipher) -> None:
        self.cipher = cipher
        self.block_size = cipher.block_size

    def encrypt(self, plaintext: bytes) -> bytes:
        padded = _pad(plaintext, self.block_size)
        return b"".join(
            self.cipher.encrypt_block(padded[offset:offset + self.block_size])
            for offset in range(0, len(padded), self.block_size)
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        if not ciphertext or len(ciphertext) % self.block_size:
            raise ValueError("ECB ciphertext must contain complete blocks")
        plaintext = b"".join(
            self.cipher.decrypt_block(ciphertext[offset:offset + self.block_size])
            for offset in range(0, len(ciphertext), self.block_size)
        )
        return _unpad(plaintext, self.block_size)


class SEASHA3_CBC:
    """CBC mode; output format is the 16-byte IV followed by ciphertext."""

    def __init__(self, cipher: BlockCipher, iv_source: Callable[[int], bytes] = os.urandom) -> None:
        self.cipher = cipher
        self.block_size = cipher.block_size
        self._iv_source = iv_source

    def encrypt(self, plaintext: bytes) -> bytes:
        iv = self._iv_source(self.block_size)
        if len(iv) != self.block_size:
            raise ValueError("IV source must return exactly one block")
        padded = _pad(plaintext, self.block_size)
        previous = iv
        encrypted = bytearray()
        for offset in range(0, len(padded), self.block_size):
            block = _xor(padded[offset:offset + self.block_size], previous)
            previous = self.cipher.encrypt_block(block)
            encrypted.extend(previous)
        return iv + bytes(encrypted)

    def decrypt(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) < 2 * self.block_size or len(ciphertext) % self.block_size:
            raise ValueError("CBC input must contain an IV and at least one complete block")
        previous = ciphertext[:self.block_size]
        plaintext = bytearray()
        for offset in range(self.block_size, len(ciphertext), self.block_size):
            block = ciphertext[offset:offset + self.block_size]
            plaintext.extend(_xor(self.cipher.decrypt_block(block), previous))
            previous = block
        return _unpad(bytes(plaintext), self.block_size)
