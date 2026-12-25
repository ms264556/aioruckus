
"""Utility functions shared by all APIs"""

from __future__ import annotations

import asyncio
import base64
import binascii
import datetime
import random
import re
import ssl
import sys
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Iterable
from typing import TypeVar

if sys.version_info >= (3, 10):
    from contextlib import aclosing  # pylint: disable=unused-import  # re-exported for callers
else:
    class aclosing:  # pylint: disable=invalid-name
        """Backport of :func:`contextlib.aclosing` for Python 3.9.

        Ensures an async generator is closed on leaving the block, so a
        ``break`` out of ``async for`` cancels its background work right away
        rather than whenever the generator is garbage collected.
        """
        def __init__(self, thing):
            self.thing = thing

        async def __aenter__(self):
            return self.thing

        async def __aexit__(self, *exc_info):
            await self.thing.aclose()

import aiohttp
from yarl import URL

from ._aes import aes_ecb_decrypt, pkcs7_unpad
from .const import (
    ERROR_CONNECT_NOPARSE,
    ERROR_GUEST_PASS_KEY_INVALID,
    ERROR_INVALID_MAC,
    ERROR_PASSPHRASE_JS,
    ERROR_PASSPHRASE_LEN,
)

T = TypeVar("T")

# How many pages the sessions' ``iter_*`` methods keep downloading ahead of the consumer.
DEFAULT_PREFETCH = 4


def get_host_url(host_str: str) -> URL:
    """Normalize the host input to a URL."""
    if "://" not in host_str:
        host_str = f"https://{host_str}"
    parsed_url = URL(host_str)
    if not parsed_url.host:
        raise ConnectionError(ERROR_CONNECT_NOPARSE)
    return parsed_url

def cast_timeout(timeout: aiohttp.ClientTimeout | int | None) -> aiohttp.ClientTimeout | None:
    """Cast an int timeout to a ClientTimeout, passing others through."""
    return aiohttp.ClientTimeout(total=timeout) if isinstance(timeout, int) else timeout

async def iter_windowed(awaitables: Iterable[Awaitable[T]], window: int) -> AsyncIterator[T]:
    """Yield the results of ``awaitables`` in order, running up to ``window`` of them at a time.

    ``awaitables`` is consumed lazily, so a generator expression of request
    coroutines only creates each coroutine as it is scheduled. Closing the
    iterator early cancels whatever is still in flight; wrap it in
    :func:`aclosing` so that happens as soon as the consumer stops.
    """
    source = iter(awaitables)
    pending: deque[asyncio.Task[T]] = deque()

    def _start_next() -> None:
        for awaitable in source:
            pending.append(asyncio.ensure_future(awaitable))
            return

    try:
        for _ in range(max(1, window)):
            _start_next()
        while pending:
            result = await pending[0]
            pending.popleft()
            _start_next()  # refill the window before handing the result over
            yield result
    finally:
        if pending:
            for task in pending:
                task.cancel()
            # Wait for the cancellations so no request is left half-finished,
            # and retrieve any failure so asyncio doesn't log it as unretrieved.
            await asyncio.gather(*pending, return_exceptions=True)

def create_legacy_client_session() -> aiohttp.ClientSession:
    """Create a ClientSession compatible with old Ruckus controllers.

    Uses a permissive SSL context (no hostname/chain verification, default
    ciphers), allows cookies on IP address URLs, and a short keepalive.
    """
    # create SSLContext which ignores certificate errors and allows old ciphers
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE
    ssl_context.set_ciphers("DEFAULT")
    # create ClientSession using our SSLContext, allowing cookies on IP address URLs,
    # with a short keepalive for compatibility with old Unleashed versions
    return aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=10),
        cookie_jar=aiohttp.CookieJar(unsafe=True),
        connector=aiohttp.TCPConnector(keepalive_timeout=5, ssl=ssl_context),
    )

def remove_nones(data: dict) -> dict:
    """Remove keys with values of None"""
    return {key: value for key, value in data.items() if value is not None}

def __normalize_mac_nocase(mac: str) -> str:
    """Normalize MAC address format"""
    if mac and re.fullmatch(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", mac):
        return mac.replace('-', ':')
    elif mac and re.fullmatch(r"[0-9a-fA-F]{12}", mac):
        return ':'.join(mac[i:i+2] for i in range(0, 12, 2))
    raise ValueError(ERROR_INVALID_MAC)

def normalize_mac_lower(mac: str) -> str:
    """Normalize MAC address format and casing"""
    return __normalize_mac_nocase(mac).lower()

def normalize_mac_upper(mac: str) -> str:
    """Normalize MAC address format and casing"""
    return __normalize_mac_nocase(mac).upper()

def ruckus_timestamp(time_part: bool = True, random_part: bool = True) -> str:
    """Return a Ruckus-style AJAX updater timestamp.

    Args:
        time_part: include the current epoch milliseconds.
        random_part: append a 4-digit random suffix.
    """
    return f"{int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000) if time_part else ''}{('.' if time_part and random_part else '')}{int(9000 * random.random()) + 1000 if random_part else ''}"

def validate_passphrase(passphrase: str) -> str:
    """Validate passphrase against ZoneDirector/Unleashed rules"""
    if passphrase and re.search(r"<.*>", string=passphrase):
        raise ValueError(ERROR_PASSPHRASE_JS)
    if passphrase and re.fullmatch(r"[!-~][ -~]{6,61}[!-~]|[0-9a-fA-F]{64}", passphrase):
        return passphrase
    raise ValueError(ERROR_PASSPHRASE_LEN)

def validate_guest_key(key: str) -> str:
    """Validate a guest pass key against ZoneDirector/Unleashed rules"""
    if key and re.fullmatch(r'[^ #&+"\',<>]{2,16}', key):
        return key
    raise ValueError(ERROR_GUEST_PASS_KEY_INVALID)

def _process_ruckus_xml(
    path, key, value, redact_secrets: bool | str = False, decrypt_secrets: bool = True
):
    """xmltodict postprocessor: decrypt passphrases and normalize values.

    Secrets are handled in two steps, because the prefixed attribute and the
    plaintext under the bare name are *siblings* within the same element, while
    xmltodict hands the postprocessor one key at a time:

    1. Each ``x-`` key is decrypted (or passed through, see
       ``decrypt_secrets``) but **keeps its prefix**, so the prefixed keys are
       still identifiable once the element's dict is complete.
    2. When an element is finished, its ``x-`` children are enumerated and
       resolved together with their unprefixed twins. This is the only point
       at which both are visible, so it is where they must be handled as a pair.

    ``redact_secrets`` selects the outcome of step 2:

    * ``False`` (the default) moves the value to the unprefixed name, so
      callers see ``psk`` rather than ``x-psk``.
    * ``True`` removes both names, so no key of either spelling survives.
    * a string replaces the unprefixed value with that placeholder, e.g.
      ``"[redacted]"``, keeping the field in place without revealing it.

    ``decrypt_secrets`` says whether the values are obfuscated on the wire.
    A controller asked to ``DECRYPT_X`` returns them already in the clear, so
    they must not be decrypted again; a backup file holds the obfuscated form.
    """
    # --- step 1: decrypt in place, keeping the prefixed name ---
    if key.startswith("x-"):
        if value and decrypt_secrets:
            return key, _decrypt_value(key, value)
        return key, value

    # --- step 2: the element is complete, resolve its x- children ---
    if isinstance(value, dict):
        for prefixed in [k for k in value if isinstance(k, str) and k.startswith("x-")]:
            name = prefixed[2:]
            plaintext = value.pop(prefixed, None)
            if redact_secrets is True:
                # remove the bare name too: it holds the same secret, so
                # dropping only the prefixed key would leave it in the result
                value.pop(name, None)
            elif isinstance(redact_secrets, str):
                value[name] = redact_secrets
            else:
                value[name] = plaintext

    if key == "apstamgr-stat" and not value:
        # return an empty array rather than None, for ease of use
        return key, []
    if (
        (key == "accept" or key == "deny") and not value and
        path and len(path) > 0 and path[-1][0] == "acl"
    ):
        return key, []
    if (
        key == "status" and
        value and value.isnumeric() and
        path and len(path) > 0 and path[-1][0] == "client"
    ):
        # client status is numeric code for active, and name for inactive.
        # show name for everything
        description = (
            "Authorized" if value == "1" else
            "Authenticating" if value == "2" else
            "PSK Expired" if value == "3" else
            "Authorized(Deny)" if value == "4" else
            "Authorized(Permit)" if value == "5" else
            "Unauthorized"
        )
        return key, description
    return key, value

def _decrypt_value(key: str, encrypted_string: str) -> str:
    """Decrypt an obfuscated Ruckus value, falling back to the Caesar shift.

    ``x-key`` is the exception among the ``x-`` prefixed values: it is the
    guest passcode a user types in, stored in the clear, so it is returned
    verbatim rather than shifted.
    """
    if key == "x-key":
        return encrypted_string
    if key == "x-password" and len(encrypted_string) >= 16 and len(encrypted_string) % 4 == 0 and all(c.isalnum() or c in '/+=' for c in encrypted_string):
        try:
            encrypted_bytes = base64.b64decode(encrypted_string, validate=True)
            if len(encrypted_bytes) in (16, 32, 48):
                padded_bytes = aes_ecb_decrypt(b'Svdlvt`Jefoujgz`QXE`ALFZ', encrypted_bytes)
                return pkcs7_unpad(padded_bytes).decode('utf-8')
        except binascii.Error:
            pass
    return ''.join(chr(ord(letter) - 1) for letter in encrypted_string)