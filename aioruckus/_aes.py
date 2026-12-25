"""AES-ECB decryption, using ``cryptography`` when present and pure Python otherwise.

``cryptography`` publishes no wheels for Windows on ARM64, so ``pyproject.toml``
leaves it out of the dependencies there and the functions below fall back to a
table-driven pure-Python AES. Ruckus only AES-encrypts small things (obfuscated
``x-password`` values and CommScope-format backup files of around a megabyte),
and the fallback decrypts at roughly 0.7 MB/s, so the slowdown is tolerable.
Everywhere ``cryptography`` is installed it is used as before.
"""
from __future__ import annotations

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # pragma: no cover - exercised by forcing the fallback in tests
    Cipher = None  # type: ignore[assignment,misc]


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    """Decrypt ``data`` with AES-ECB under ``key`` (16, 24 or 32 bytes).

    No unpadding is done; see :func:`pkcs7_unpad`.
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    if len(data) % 16:
        raise ValueError("AES-ECB ciphertext must be a multiple of 16 bytes")
    if Cipher is not None:
        decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return decryptor.update(data) + decryptor.finalize()
    return _pure_python_decrypt(key, data)


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """Strip PKCS#7 padding, raising ``ValueError`` if it is malformed."""
    if not data or len(data) % block_size:
        raise ValueError("Invalid padding bytes.")
    pad = data[-1]
    if not 1 <= pad <= block_size or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("Invalid padding bytes.")
    return data[:-pad]


# ---------------------------------------------------------------------------
# Pure-Python AES (decrypt only), FIPS-197 with the usual T-table formulation
# ---------------------------------------------------------------------------

def _xtime(value: int) -> int:
    """Multiply by x in GF(2^8)."""
    value <<= 1
    return (value ^ 0x1B) & 0xFF if value & 0x100 else value


def _gf_mul(a: int, b: int) -> int:
    """Multiply in GF(2^8)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _build_tables() -> tuple[list[int], list[int], list[list[int]]]:
    """Return the S-box, inverse S-box and the four inverse-round T-tables.

    ``TD[j][b]`` is InvMixColumns applied to a column holding InvSubBytes(b)
    in row ``j``, so one inverse round is four table lookups per column.
    """
    sbox = [0] * 256
    inv_sbox = [0] * 256
    # Walk GF(2^8)* with generator 3: p runs through the powers, q the inverses
    p = q = 1
    while True:
        p = p ^ _xtime(p)                       # p *= 3
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09                           # q /= 3
        affine = q ^ (q << 1) ^ (q << 2) ^ (q << 3) ^ (q << 4)
        sbox[p] = (affine ^ (affine >> 8) ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    for i, value in enumerate(sbox):
        inv_sbox[value] = i

    td = [[0] * 256 for _ in range(4)]
    for i in range(256):
        s = inv_sbox[i]
        word = (
            (_gf_mul(s, 14) << 24) | (_gf_mul(s, 9) << 16)
            | (_gf_mul(s, 13) << 8) | _gf_mul(s, 11)
        )
        for j in range(4):
            td[j][i] = ((word >> (8 * j)) | (word << (32 - 8 * j))) & 0xFFFFFFFF
    return sbox, inv_sbox, td


SBOX, INV_SBOX, (TD0, TD1, TD2, TD3) = _build_tables()
RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _sub_word(word: int) -> int:
    return (
        (SBOX[word >> 24] << 24) | (SBOX[(word >> 16) & 255] << 16)
        | (SBOX[(word >> 8) & 255] << 8) | SBOX[word & 255]
    )


def _inv_mix_word(word: int) -> int:
    # The S-box baked into the T-tables is undone by feeding them SBOX[byte]
    return (
        TD0[SBOX[word >> 24]] ^ TD1[SBOX[(word >> 16) & 255]]
        ^ TD2[SBOX[(word >> 8) & 255]] ^ TD3[SBOX[word & 255]]
    )


def _decrypt_round_keys(key: bytes) -> tuple[list[list[int]], int]:
    """Expand ``key`` into the round keys for the equivalent inverse cipher."""
    nk = len(key) // 4
    rounds = nk + 6
    words = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(nk)]
    for i in range(nk, 4 * (rounds + 1)):
        temp = words[i - 1]
        if i % nk == 0:
            temp = _sub_word(((temp << 8) | (temp >> 24)) & 0xFFFFFFFF) ^ (RCON[i // nk - 1] << 24)
        elif nk > 6 and i % nk == 4:
            temp = _sub_word(temp)
        words.append(words[i - nk] ^ temp)
    round_keys = [words[4 * r:4 * r + 4] for r in range(rounds + 1)][::-1]
    for r in range(1, rounds):
        round_keys[r] = [_inv_mix_word(word) for word in round_keys[r]]
    return round_keys, rounds


def _pure_python_decrypt(key: bytes, data: bytes) -> bytes:
    """AES-ECB decrypt without ``cryptography``; see :func:`aes_ecb_decrypt`."""
    round_keys, rounds = _decrypt_round_keys(key)
    first, last = round_keys[0], round_keys[rounds]
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        s0 = int.from_bytes(data[off:off + 4], "big") ^ first[0]
        s1 = int.from_bytes(data[off + 4:off + 8], "big") ^ first[1]
        s2 = int.from_bytes(data[off + 8:off + 12], "big") ^ first[2]
        s3 = int.from_bytes(data[off + 12:off + 16], "big") ^ first[3]
        for r in range(1, rounds):
            k = round_keys[r]
            t0 = TD0[s0 >> 24] ^ TD1[(s3 >> 16) & 255] ^ TD2[(s2 >> 8) & 255] ^ TD3[s1 & 255] ^ k[0]
            t1 = TD0[s1 >> 24] ^ TD1[(s0 >> 16) & 255] ^ TD2[(s3 >> 8) & 255] ^ TD3[s2 & 255] ^ k[1]
            t2 = TD0[s2 >> 24] ^ TD1[(s1 >> 16) & 255] ^ TD2[(s0 >> 8) & 255] ^ TD3[s3 & 255] ^ k[2]
            t3 = TD0[s3 >> 24] ^ TD1[(s2 >> 16) & 255] ^ TD2[(s1 >> 8) & 255] ^ TD3[s0 & 255] ^ k[3]
            s0, s1, s2, s3 = t0, t1, t2, t3
        # final round: InvShiftRows + InvSubBytes + AddRoundKey, one column at a time
        columns = ((s0, s3, s2, s1), (s1, s0, s3, s2), (s2, s1, s0, s3), (s3, s2, s1, s0))
        for c, (a, b, cc, d) in enumerate(columns):
            k = last[c]
            pos = off + 4 * c
            out[pos] = INV_SBOX[a >> 24] ^ (k >> 24)
            out[pos + 1] = INV_SBOX[(b >> 16) & 255] ^ ((k >> 16) & 255)
            out[pos + 2] = INV_SBOX[(cc >> 8) & 255] ^ ((k >> 8) & 255)
            out[pos + 3] = INV_SBOX[d & 255] ^ (k & 255)
    return bytes(out)
