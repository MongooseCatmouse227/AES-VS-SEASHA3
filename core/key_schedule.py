"""AES key expansion and the paper-specific Keccak state-squeeze schedule.

The SEASHA3 schedule below follows the supplied specification: SHA-3 padding
is used to absorb the master key, then complete 1600-bit Keccak-f states are
serialized as Y0, Y1, ... and sliced into consecutive 128-bit round keys.
This is not the standard SHA-3 digest interface, which exposes only the
sponge rate bits.
"""

from __future__ import annotations

from collections.abc import Iterable

_MASK64 = (1 << 64) - 1
_ROTATION = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)


def _keccak_f1600(state: list[int]) -> None:
    """Apply the 24-round Keccak-f[1600] permutation in place."""
    for round_constant in _ROUND_CONSTANTS:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for y in range(5):
            for x in range(5):
                state[x + 5 * y] ^= d[x]

        b = [0] * 25
        for y in range(5):
            for x in range(5):
                b[y % 5 + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    state[x + 5 * y], _ROTATION[x][y]
                )
        for y in range(5):
            for x in range(5):
                state[x + 5 * y] = (
                    b[x + 5 * y]
                    ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
                ) & _MASK64
        state[0] ^= round_constant


def _rotl64(value: int, shift: int) -> int:
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _serialize_state(state: Iterable[int]) -> bytes:
    return b"".join(lane.to_bytes(8, "little") for lane in state)


def _keccak_state_stream(master_key: bytes, output_bytes: int) -> bytes:
    """Return full-state snapshots from an SHA3-256-padded Keccak sponge."""
    if not master_key:
        raise ValueError("master_key must not be empty")

    rate_bytes = 136  # SHA3-256 rate
    padded = bytearray(master_key)
    padded.append(0x06)  # SHA-3 domain separation suffix
    padded.extend(b"\x00" * ((rate_bytes - (len(padded) % rate_bytes)) % rate_bytes))
    padded[-1] ^= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), rate_bytes):
        block = padded[offset:offset + rate_bytes]
        for index, value in enumerate(block):
            state[index // 8] ^= value << (8 * (index % 8))
        _keccak_f1600(state)

    output = bytearray()
    while len(output) < output_bytes:
        output.extend(_serialize_state(state))
        if len(output) < output_bytes:
            _keccak_f1600(state)
    return bytes(output[:output_bytes])


def _aes_sbox_byte(value: int) -> int:
    """Compute one AES S-box value using inversion in GF(2^8)."""
    inverse = 0 if value == 0 else _gf_pow(value, 254)
    result = inverse
    for shift in range(1, 5):
        result ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
    return result ^ 0x63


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


def aes_key_schedule(master_key: bytes) -> tuple[bytes, ...]:
    """Expand a 128-, 192-, or 256-bit AES key into 128-bit round keys."""
    if len(master_key) not in (16, 24, 32):
        raise ValueError("AES master key must be 16, 24, or 32 bytes")

    nk = len(master_key) // 4
    rounds = nk + 6
    words = [list(master_key[i:i + 4]) for i in range(0, len(master_key), 4)]
    rcon = 1
    for index in range(nk, 4 * (rounds + 1)):
        temp = words[index - 1][:]
        if index % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [_aes_sbox_byte(byte) for byte in temp]
            temp[0] ^= rcon
            rcon = _gf_mul(rcon, 2)
        elif nk > 6 and index % nk == 4:
            temp = [_aes_sbox_byte(byte) for byte in temp]
        words.append([a ^ b for a, b in zip(words[index - nk], temp)])

    return tuple(bytes(sum(words[i:i + 4], [])) for i in range(0, len(words), 4))


def seasha3_key_schedule(master_key: bytes) -> tuple[bytes, ...]:
    """Derive AES-width round keys from consecutive Keccak state bytes."""
    if len(master_key) not in (16, 24, 32):
        raise ValueError("SEASHA3 master key must be 16, 24, or 32 bytes")
    rounds = {16: 10, 24: 12, 32: 14}[len(master_key)]
    stream = _keccak_state_stream(master_key, 16 * (rounds + 1))
    return tuple(stream[offset:offset + 16] for offset in range(0, len(stream), 16))
