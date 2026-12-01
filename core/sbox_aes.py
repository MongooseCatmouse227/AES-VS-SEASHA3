"""Byte-oriented AES block cipher using explicit round transformations."""

from __future__ import annotations

from collections.abc import Sequence


def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = ((a << 1) ^ (0x11B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return result


def _gf_pow(value: int, exponent: int) -> int:
    result = 1
    while exponent:
        if exponent & 1:
            result = _gf_mul(result, value)
        value = _gf_mul(value, value)
        exponent >>= 1
    return result


def _rot_byte(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (8 - shift))) & 0xFF


def _make_sboxes() -> tuple[tuple[int, ...], tuple[int, ...]]:
    forward = []
    for value in range(256):
        inverse = 0 if value == 0 else _gf_pow(value, 254)
        forward.append(
            inverse ^ _rot_byte(inverse, 1) ^ _rot_byte(inverse, 2)
            ^ _rot_byte(inverse, 3) ^ _rot_byte(inverse, 4) ^ 0x63
        )
    reverse = [0] * 256
    for value, mapped in enumerate(forward):
        reverse[mapped] = value
    return tuple(forward), tuple(reverse)


SBOX, INV_SBOX = _make_sboxes()


def _add_round_key(state: list[int], key: bytes) -> None:
    for index, value in enumerate(key):
        state[index] ^= value


def _sub_bytes(state: list[int], table: Sequence[int]) -> None:
    for index, value in enumerate(state):
        state[index] = table[value]


def _shift_rows(state: list[int]) -> None:
    for row in range(1, 4):
        values = [state[4 * column + row] for column in range(4)]
        values = values[row:] + values[:row]
        for column, value in enumerate(values):
            state[4 * column + row] = value


def _inv_shift_rows(state: list[int]) -> None:
    for row in range(1, 4):
        values = [state[4 * column + row] for column in range(4)]
        values = values[-row:] + values[:-row]
        for column, value in enumerate(values):
            state[4 * column + row] = value


def _mix_columns(state: list[int]) -> None:
    for column in range(4):
        offset = 4 * column
        a0, a1, a2, a3 = state[offset:offset + 4]
        state[offset] = _gf_mul(a0, 2) ^ _gf_mul(a1, 3) ^ a2 ^ a3
        state[offset + 1] = a0 ^ _gf_mul(a1, 2) ^ _gf_mul(a2, 3) ^ a3
        state[offset + 2] = a0 ^ a1 ^ _gf_mul(a2, 2) ^ _gf_mul(a3, 3)
        state[offset + 3] = _gf_mul(a0, 3) ^ a1 ^ a2 ^ _gf_mul(a3, 2)


def _inv_mix_columns(state: list[int]) -> None:
    for column in range(4):
        offset = 4 * column
        a0, a1, a2, a3 = state[offset:offset + 4]
        state[offset] = _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9)
        state[offset + 1] = _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13)
        state[offset + 2] = _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11)
        state[offset + 3] = _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14)


class SBoxAESBlockCipher:
    """AES state transformations driven by 128-bit round subkeys."""

    block_size = 16

    def __init__(self, round_keys: Sequence[bytes]) -> None:
        if len(round_keys) not in (11, 13, 15) or any(len(key) != 16 for key in round_keys):
            raise ValueError("round_keys must contain 11, 13, or 15 16-byte subkeys")
        self.round_keys = tuple(bytes(key) for key in round_keys)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_size:
            raise ValueError("AES block must be exactly 16 bytes")
        state = list(block)
        _add_round_key(state, self.round_keys[0])
        for key in self.round_keys[1:-1]:
            _sub_bytes(state, SBOX)
            _shift_rows(state)
            _mix_columns(state)
            _add_round_key(state, key)
        _sub_bytes(state, SBOX)
        _shift_rows(state)
        _add_round_key(state, self.round_keys[-1])
        return bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_size:
            raise ValueError("AES block must be exactly 16 bytes")
        state = list(block)
        _add_round_key(state, self.round_keys[-1])
        for key in reversed(self.round_keys[1:-1]):
            _inv_shift_rows(state)
            _sub_bytes(state, INV_SBOX)
            _add_round_key(state, key)
            _inv_mix_columns(state)
        _inv_shift_rows(state)
        _sub_bytes(state, INV_SBOX)
        _add_round_key(state, self.round_keys[0])
        return bytes(state)
