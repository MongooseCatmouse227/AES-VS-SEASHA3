"""AES block cipher using 32-bit forward and inverse T-table lookups."""

from __future__ import annotations

from collections.abc import Sequence

from .sbox_aes import INV_SBOX, SBOX, _gf_mul


def _pack_column(values: tuple[int, int, int, int]) -> int:
    return (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]


def _make_tables(
    sbox: Sequence[int], matrix: tuple[tuple[int, int, int, int], ...]
) -> tuple[tuple[int, ...], ...]:
    tables = []
    for row in range(4):
        table = []
        for value in range(256):
            mixed = tuple(
                _gf_mul(sbox[value], matrix[output_row][row])
                for output_row in range(4)
            )
            table.append(_pack_column(mixed))
        tables.append(tuple(table))
    return tuple(tables)


FORWARD_TABLES = _make_tables(SBOX, (
    (2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2),
))
INVERSE_TABLES = _make_tables(INV_SBOX, (
    (14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14),
))


def _words(key: bytes) -> tuple[int, int, int, int]:
    return tuple(int.from_bytes(key[offset:offset + 4], "big") for offset in range(0, 16, 4))


def _word_bytes(words: Sequence[int]) -> bytes:
    return b"".join(word.to_bytes(4, "big") for word in words)


def _inv_mix_word(word: int) -> int:
    values = tuple((word >> shift) & 0xFF for shift in (24, 16, 8, 0))
    a0, a1, a2, a3 = values
    return _pack_column((
        _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9),
        _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13),
        _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11),
        _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14),
    ))


def _sub_word(word: int, table: Sequence[int]) -> int:
    return _pack_column(tuple(table[(word >> shift) & 0xFF] for shift in (24, 16, 8, 0)))


class TBoxAESBlockCipher:
    """AES encryption/decryption using four 256-entry tables per direction."""

    block_size = 16

    def __init__(self, round_keys: Sequence[bytes]) -> None:
        if len(round_keys) not in (11, 13, 15) or any(len(key) != 16 for key in round_keys):
            raise ValueError("round_keys must contain 11, 13, or 15 16-byte subkeys")
        self.round_keys = tuple(bytes(key) for key in round_keys)
        self._round_words = tuple(_words(key) for key in self.round_keys)
        self._inverse_round_words = tuple(
            tuple(_inv_mix_word(word) for word in round_key)
            for round_key in self._round_words
        )

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_size:
            raise ValueError("AES block must be exactly 16 bytes")
        state = [word ^ key for word, key in zip(_words(block), self._round_words[0])]
        for round_key in self._round_words[1:-1]:
            a, b, c, d = state
            state = [
                FORWARD_TABLES[0][(a >> 24) & 0xFF]
                ^ FORWARD_TABLES[1][(b >> 16) & 0xFF]
                ^ FORWARD_TABLES[2][(c >> 8) & 0xFF]
                ^ FORWARD_TABLES[3][d & 0xFF] ^ round_key[0],
                FORWARD_TABLES[0][(b >> 24) & 0xFF]
                ^ FORWARD_TABLES[1][(c >> 16) & 0xFF]
                ^ FORWARD_TABLES[2][(d >> 8) & 0xFF]
                ^ FORWARD_TABLES[3][a & 0xFF] ^ round_key[1],
                FORWARD_TABLES[0][(c >> 24) & 0xFF]
                ^ FORWARD_TABLES[1][(d >> 16) & 0xFF]
                ^ FORWARD_TABLES[2][(a >> 8) & 0xFF]
                ^ FORWARD_TABLES[3][b & 0xFF] ^ round_key[2],
                FORWARD_TABLES[0][(d >> 24) & 0xFF]
                ^ FORWARD_TABLES[1][(a >> 16) & 0xFF]
                ^ FORWARD_TABLES[2][(b >> 8) & 0xFF]
                ^ FORWARD_TABLES[3][c & 0xFF] ^ round_key[3],
            ]
        state = [
            _sub_word(
                ((state[column] >> 24) & 0xFF) << 24
                | ((state[(column + 1) % 4] >> 16) & 0xFF) << 16
                | ((state[(column + 2) % 4] >> 8) & 0xFF) << 8
                | (state[(column + 3) % 4] & 0xFF),
                SBOX,
            ) ^ self._round_words[-1][column]
            for column in range(4)
        ]
        return _word_bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != self.block_size:
            raise ValueError("AES block must be exactly 16 bytes")
        state = [word ^ key for word, key in zip(_words(block), self._round_words[-1])]
        for round_index in range(len(self._round_words) - 2, 0, -1):
            key = self._inverse_round_words[round_index]
            a, b, c, d = state
            state = [
                INVERSE_TABLES[0][(a >> 24) & 0xFF]
                ^ INVERSE_TABLES[1][(d >> 16) & 0xFF]
                ^ INVERSE_TABLES[2][(c >> 8) & 0xFF]
                ^ INVERSE_TABLES[3][b & 0xFF] ^ key[0],
                INVERSE_TABLES[0][(b >> 24) & 0xFF]
                ^ INVERSE_TABLES[1][(a >> 16) & 0xFF]
                ^ INVERSE_TABLES[2][(d >> 8) & 0xFF]
                ^ INVERSE_TABLES[3][c & 0xFF] ^ key[1],
                INVERSE_TABLES[0][(c >> 24) & 0xFF]
                ^ INVERSE_TABLES[1][(b >> 16) & 0xFF]
                ^ INVERSE_TABLES[2][(a >> 8) & 0xFF]
                ^ INVERSE_TABLES[3][d & 0xFF] ^ key[2],
                INVERSE_TABLES[0][(d >> 24) & 0xFF]
                ^ INVERSE_TABLES[1][(c >> 16) & 0xFF]
                ^ INVERSE_TABLES[2][(b >> 8) & 0xFF]
                ^ INVERSE_TABLES[3][a & 0xFF] ^ key[3],
            ]

        final = []
        for column in range(4):
            word = (
                ((state[column] >> 24) & 0xFF) << 24
                | ((state[(column - 1) % 4] >> 16) & 0xFF) << 16
                | ((state[(column - 2) % 4] >> 8) & 0xFF) << 8
                | (state[(column - 3) % 4] & 0xFF)
            )
            final.append(_sub_word(word, INV_SBOX) ^ self._round_words[0][column])
        return _word_bytes(final)
