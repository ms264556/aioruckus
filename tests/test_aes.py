"""AES-ECB decryption gives the same answer with and without ``cryptography``.

``cryptography`` has no wheels for Windows on ARM64, so aioruckus does not
depend on it there and falls back to a pure-Python AES. These tests pin the
fallback to ``cryptography``'s output and check both call sites use it.
"""

from __future__ import annotations

import base64
import os

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from aioruckus import _aes
from aioruckus._aes import aes_ecb_decrypt, pkcs7_unpad
from aioruckus.utility import _decrypt_value

PASSWORD_KEY = b"Svdlvt`Jefoujgz`QXE`ALFZ"


def _encrypt(key: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def _pkcs7_pad(data: bytes) -> bytes:
    pad = 16 - len(data) % 16
    return data + bytes([pad]) * pad


@pytest.fixture
def without_cryptography(monkeypatch):
    """Make ``aes_ecb_decrypt`` take the pure-Python path."""
    monkeypatch.setattr(_aes, "Cipher", None)


@pytest.mark.parametrize("key_len", [16, 24, 32])
@pytest.mark.parametrize("size", [16, 48, 4096])
def test_pure_python_matches_cryptography(key_len, size):
    key = os.urandom(key_len)
    plaintext = os.urandom(size)
    assert _aes._pure_python_decrypt(key, _encrypt(key, plaintext)) == plaintext


def test_known_answer_fips197():
    """FIPS-197 appendix C.1 vector, AES-128."""
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ciphertext = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    expected = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert _aes._pure_python_decrypt(key, ciphertext) == expected
    assert aes_ecb_decrypt(key, ciphertext) == expected


def test_aes_ecb_decrypt_uses_fallback_without_cryptography(without_cryptography, monkeypatch):
    key = os.urandom(16)
    plaintext = os.urandom(64)
    calls = []
    pure = _aes._pure_python_decrypt

    def _spy(*args):
        calls.append(args)
        return pure(*args)

    monkeypatch.setattr(_aes, "_pure_python_decrypt", _spy)
    assert aes_ecb_decrypt(key, _encrypt(key, plaintext)) == plaintext
    assert len(calls) == 1


@pytest.mark.parametrize("use_fallback", [False, True])
def test_aes_ecb_decrypt_rejects_bad_inputs(use_fallback, monkeypatch):
    if use_fallback:
        monkeypatch.setattr(_aes, "Cipher", None)
    with pytest.raises(ValueError):
        aes_ecb_decrypt(b"short", b"\0" * 16)
    with pytest.raises(ValueError):
        aes_ecb_decrypt(b"\0" * 16, b"\0" * 17)


def test_pkcs7_unpad():
    assert pkcs7_unpad(_pkcs7_pad(b"hello")) == b"hello"
    assert pkcs7_unpad(_pkcs7_pad(b"x" * 16)) == b"x" * 16
    for bad in (b"", b"\0" * 16, b"a" * 15 + b"\x11", b"a" * 14 + b"\x01\x02", b"a" * 7):
        with pytest.raises(ValueError):
            pkcs7_unpad(bad)


@pytest.mark.parametrize("use_fallback", [False, True])
def test_decrypt_value_aes_password(use_fallback, monkeypatch):
    """An AES-obfuscated ``x-password`` decrypts the same either way."""
    if use_fallback:
        monkeypatch.setattr(_aes, "Cipher", None)
    token = base64.b64encode(_encrypt(PASSWORD_KEY, _pkcs7_pad(b"s3cret-passw0rd"))).decode()

    assert _decrypt_value("x-password", token) == "s3cret-passw0rd"
    # the Caesar-shift fallback for everything else is untouched
    assert _decrypt_value("x-psk", "nz!qbtt") == "my pass"
