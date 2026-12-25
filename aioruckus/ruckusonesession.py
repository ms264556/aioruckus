from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncIterator
from math import ceil
from typing import Any

if sys.version_info >= (3, 11):
    from typing import Self
else:
    from typing_extensions import Self

import aiohttp
from yarl import URL

from .const import (
    ERROR_CONNECT_EOF,
    ERROR_CONNECT_TIMEOUT,
    ERROR_LOGIN_INCORRECT,
    ERROR_NO_SESSION,
    ERROR_POST_BADRESULT,
    ERROR_POST_REDIRECTED,
)
from .exceptions import AuthenticationError, AuthorizationError, BusinessRuleError
from .utility import *


class RuckusOneSession:
    """HTTPS session for the Ruckus One cloud API."""

    host: str
    username: str
    password: str
    __client: aiohttp.ClientSession
    __base_url: URL | None = None
    __tenant_id: str | None = None
    __bearer_token: str | None = None

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        websession: aiohttp.ClientSession | None = None
    ) -> None:
        """Initialize the session with connection parameters.

        Args:
            host: Ruckus One hostname (e.g. ``ruckus.cloud``).
            username: OAuth2 client id.
            password: OAuth2 client secret.
            websession: optional aiohttp client session; one is created
                (and closed on logout) if not provided.
        """
        self.host = host
        self.username = username
        self.password = password
        self.__client = websession or create_legacy_client_session()
        self.__auto_cleanup_websession = not websession

    async def __aenter__(self) -> Self:
        """Login and return this session for use as an async context manager."""
        await self.login()
        return self

    async def __aexit__(self, *exc: object) -> None:
        """Close the session when leaving the async context manager."""
        await self.close()

    async def login(self) -> RuckusOneSession:
        """Create Ruckus One session."""
        try:
            parsed_url = get_host_url(self.host)
            assert parsed_url.host is not None

            api_netloc = "api.ruckus.cloud"
            if parsed_url.host.endswith("eu.ruckus.cloud"):
                api_netloc = "api.eu.ruckus.cloud"
            elif parsed_url.host.endswith("asia.ruckus.cloud"):
                api_netloc = "api.asia.ruckus.cloud"
            self.__base_url = URL.build(scheme=parsed_url.scheme or "https", host=api_netloc)
            self.__tenant_id = parsed_url.path.strip('/')[0:32]

            async with self.__client.post(
                self.__base_url / "oauth2/token" / self.__tenant_id,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                data={"grant_type": "client_credentials", "client_id": self.username, "client_secret": self.password},
                # Ruckus One is a cloud service and can be sluggish, so allow more
                # than the local controllers' 3s login budget before giving up
                timeout=aiohttp.ClientTimeout(total=20),
                allow_redirects=False
            ) as oauth2:
                if oauth2.status != 200:
                    raise AuthenticationError(ERROR_LOGIN_INCORRECT)
                oauth_info = await oauth2.json()
                self.__bearer_token = f"Bearer {oauth_info['access_token']}"
                return self
        except KeyError as kerr:
            raise ConnectionError(ERROR_CONNECT_EOF) from kerr
        except IndexError as ierr:
            raise ConnectionError(ERROR_CONNECT_EOF) from ierr
        except aiohttp.ContentTypeError as cterr:
            raise ConnectionError(ERROR_CONNECT_EOF) from cterr
        except aiohttp.ClientConnectorError as cerr:
            raise ConnectionError(ERROR_CONNECT_EOF) from cerr
        except asyncio.exceptions.TimeoutError as terr:
            raise ConnectionError(ERROR_CONNECT_TIMEOUT) from terr

    async def close(self) -> None:
        """Logout of Ruckus One and close websession"""
        if self.__auto_cleanup_websession:
            await self.__client.close()

    async def get(self, cmd: str, params: dict | None = None, timeout: aiohttp.ClientTimeout | int | None = None) -> Any:
        """Perform a GET request against the Ruckus One API."""
        return await self._request("get", cmd, uri_params=params, timeout=timeout)

    async def post(self, cmd: str, json: dict | None = None, timeout: aiohttp.ClientTimeout | int | None = None) -> Any:
        """Perform a POST request against the Ruckus One API."""
        return await self._request("post", cmd, json=json, timeout=timeout)

    async def put(self, cmd: str, json: dict | None = None,timeout: aiohttp.ClientTimeout | int | None = None, fire_and_forget: bool = False) -> Any:
        """Perform a PUT request against the Ruckus One API."""
        return await self._request("put", cmd, json=json, timeout=timeout, fire_and_forget=fire_and_forget)

    async def patch(self, cmd: str, json: dict | None = None, timeout: aiohttp.ClientTimeout | int | None = None, fire_and_forget: bool = False) -> Any:
        """Perform a PATCH request against the Ruckus One API."""
        return await self._request("patch", cmd, json=json, timeout=timeout, fire_and_forget=fire_and_forget)

    async def delete(self, cmd: str, json: dict | None = None, timeout: aiohttp.ClientTimeout | int | None = None, fire_and_forget: bool = False) -> Any:
        """Perform a DELETE request against the Ruckus One API."""
        return await self._request("delete", cmd, json=json, timeout=timeout, fire_and_forget=fire_and_forget)

    async def query(
        self,
        cmd: str,
        params: dict | None = None,
        page_size: int = 100,
        pages_limit: int = 100,
        timeout: aiohttp.ClientTimeout | int | None = None,
        prefetch: int | None = None,
    ) -> list:
        """POST a query, following pagination until all pages are collected.

        This is :meth:`iter_query` drained into a list. Once the first page
        has revealed the total, every remaining page is requested at once;
        pass ``prefetch`` to bound how many are in flight instead.
        """
        return [
            item async for item in self.iter_query(
                cmd, params, page_size, pages_limit, timeout, prefetch or pages_limit
            )
        ]

    async def iter_query(
        self,
        cmd: str,
        params: dict | None = None,
        page_size: int = 100,
        pages_limit: int = 100,
        timeout: aiohttp.ClientTimeout | int | None = None,
        prefetch: int = DEFAULT_PREFETCH,
    ) -> AsyncIterator[Any]:
        """POST a query and yield its results one at a time, paging as the consumer advances.

        The first page is fetched up front. After that, up to ``prefetch``
        further pages download in the background while the consumer works
        through the current one, so at most ``prefetch + 1`` pages are ever
        held in memory. Stopping early cancels any pages still in flight;
        iterate inside ``async with aclosing(...)`` (re-exported from
        :mod:`aioruckus.utility` for Python 3.9) so that happens on ``break``
        rather than at garbage collection.
        """
        query = params or {}

        first_page = await self.post(cmd, {**query, "page": 1, "pageSize": page_size}, timeout)
        results: list[Any] = first_page.get("data", [])
        for item in results:
            yield item
        if not results:
            return
        page_count = min(pages_limit, ceil(first_page["totalCount"] / page_size))
        if page_count < 2:
            return
        pages = (
            # _request() rather than post(), so we can turn off retries
            self._request("post",
                cmd,
                json={**query, "page": page_num, "pageSize": page_size},
                timeout=timeout,
                retrying=True,
            )
            for page_num in range(2, page_count + 1)
        )
        # Leaving the loop early doesn't close the inner iterator by itself;
        # aclosing() does, so prefetched pages are cancelled promptly.
        async with aclosing(iter_windowed(pages, prefetch)) as windowed:
            async for page in windowed:
                for item in page["data"]:
                    yield item

    async def _request(
        self,
        method: str,
        cmd: str,
        uri_params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        timeout: aiohttp.ClientTimeout | int | None = None,
        fire_and_forget: bool = False,
        retrying: bool = False,
    ) -> Any:
        """Send an authenticated request, re-logging in once if the token has expired.

        ``timeout`` overrides the websession's own timeout for this request. A
        ``None`` timeout means "don't override" — the ClientSession timeout is
        used instead; it is deliberately omitted from the aiohttp call, since
        passing ``None`` there would mean "no timeout". Login and activity
        polling intentionally ignore this and use short fixed timeouts, so that
        an unreachable controller fails fast.
        """
        if not self.__base_url or not self.__bearer_token:
            raise RuntimeError(ERROR_NO_SESSION)

        kwargs: dict[str, Any] = {
            "headers": {"Authorization": self.__bearer_token},
            "allow_redirects": False,
        }
        request_timeout = cast_timeout(timeout)
        if request_timeout is not None:
            kwargs["timeout"] = request_timeout
        if uri_params:
            kwargs["params"] = uri_params
        if json is not None:
            kwargs["json"] = json or {}

        client_method = getattr(self.__client, method)
        async with client_method(self.__base_url / cmd, **kwargs) as response:
            if response.status == 401:
                if retrying:
                    # Already tried logging in again - give up
                    raise AuthorizationError(ERROR_POST_REDIRECTED)
                await self.login()
                return await self._request(method, cmd, uri_params, json, timeout, fire_and_forget, retrying=True)
            return await self._parse_response(response, fire_and_forget)
    
    async def _parse_response(self, response: aiohttp.ClientResponse, fire_and_forget: bool = False) -> Any:
        """Parse an API response, polling async activities and raising on errors."""
        assert self.__base_url and self.__bearer_token
        if response.status == 200:
            return await response.json() if response.content_type.endswith("json") else None
        elif response.status == 202 and not fire_and_forget:
            request_id = (await response.json())["requestId"]
            for i in range(4):
                await asyncio.sleep(i)
                async with self.__client.get(
                    self.__base_url / f"activities/{request_id}",
                    headers={"Authorization": self.__bearer_token},
                    timeout=cast_timeout(3),
                    allow_redirects=False
                ) as activity_update:
                    activity_json = await activity_update.json()
                    activity_status = activity_json.get("status")
                    if activity_status == "SUCCESS":
                        return
                    if activity_status == "FAIL":
                        raise RuntimeError(activity_json.get("error", ERROR_POST_BADRESULT))
            raise RuntimeError(ERROR_CONNECT_TIMEOUT)
        elif response.status == 201:
            # 201 Created bodies carry the created resource (e.g. the guest
            # user), which the async workflow may not show in a list yet
            return await response.json() if response.content_type.endswith("json") else None
        elif response.status in (202, 204):
            return None
        elif response.status == 403:
            raise AuthorizationError(ERROR_POST_REDIRECTED)
        elif response.status == 400:
            response_json = await response.json()
            raise BusinessRuleError(f"{response_json['error']}: {response_json['path']}")
        try:
            response_json = await response.json()
            response_error = response_json["errors"][0]
        except (KeyError, ValueError):
            raise RuntimeError(response.status)
        message = response_error.get("message", "")
        reason = response_error.get("reason")
        detail = f"{message}: {reason}" if reason else message
        raise BusinessRuleError(detail or str(response.status))

