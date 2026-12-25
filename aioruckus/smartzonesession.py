from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from math import ceil
from typing import Any, cast

import aiohttp

from .const import (
    ERROR_CONNECT_EOF,
    ERROR_CONNECT_TIMEOUT,
    ERROR_NO_SESSION,
    ERROR_POST_REDIRECTED,
)
from .exceptions import AuthenticationError, AuthorizationError, BusinessRuleError
from .smartzonetyping import PermissionCategoriesDict, SessionDict
from .utility import *


class SmartZoneSession:
    """HTTPS session for the SmartZone REST API."""

    host: str
    username: str
    password: str
    session_info: SessionDict | None = None
    __client: aiohttp.ClientSession
    __base_url: URL | None = None
    __service_ticket: str | None = None

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        websession: aiohttp.ClientSession | None = None
    ) -> None:
        """Initialize the session with connection parameters.

        Args:
            host: hostname or IP address of the SmartZone controller.
            username: controller login username.
            password: controller login password.
            websession: optional aiohttp client session; one is created
                (and closed on logout) if not provided.
        """
        self.host = host
        self.username = username
        self.password = password
        self.__client = websession or create_legacy_client_session()
        self.__auto_cleanup_websession = not websession

    async def __aenter__(self) -> SmartZoneSession:
        """Login and return this session for use as an async context manager."""
        await self.login()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        """Close the session when leaving the async context manager."""
        await self.close()

    async def login(self) -> SmartZoneSession:
        """Create SmartZone session."""
        try:
            target_url = get_host_url(self.host)
            assert target_url.host is not None

            base_url = URL.build(scheme="https", host=target_url.host, port=8443, path="/wsg/api/public")
            async with self.__client.get(
                base_url / "apiInfo", timeout=aiohttp.ClientTimeout(total=3), allow_redirects=False
            ) as api_info:
                if api_info.status != 200:
                    raise ConnectionError(ERROR_CONNECT_EOF)
                api_versions = await api_info.json()
                supported_versions = api_versions.get('apiSupportVersions')
                if not isinstance(supported_versions, list) or not supported_versions:
                    raise ConnectionError("SmartZone controller did not return a list of supported API versions.")
                latest_version = supported_versions[-1]
                if not isinstance(latest_version, str):
                    raise ConnectionError(f"SmartZone controller returned an invalid API version format: {latest_version!r}.")

                self.__base_url = base_url / latest_version
                self.__client.headers["Content-Type"] = "application/json;charset=UTF-8"

                async with self.__client.post(
                    self.__base_url / "serviceTicket",
                    json={
                        "username": self.username,
                        "password": self.password
                    },
                    timeout=aiohttp.ClientTimeout(total=3),
                    allow_redirects=False
                ) as service_ticket:
                    ticket_info = await service_ticket.json()
                    if service_ticket.status != 200:
                        error_code = ticket_info["errorCode"]
                        if 200 <= error_code < 300:
                            raise AuthenticationError(ticket_info["errorType"])
                        raise ConnectionError(ticket_info["errorType"])
                    self.__service_ticket = ticket_info["serviceTicket"]
                    assert self.__service_ticket
                    controller_version = ticket_info["controllerVersion"]

                async with self.__client.get(
                    self.__base_url / "userGroups/currentUser/permissionCategories",
                    params={"serviceTicket": self.__service_ticket},
                    allow_redirects=False
                ) as user_permissions:
                    permission_categories = cast(PermissionCategoriesDict, await user_permissions.json())

                async with self.__client.get(
                    self.__base_url / "session",
                    params={"serviceTicket": self.__service_ticket},
                    allow_redirects=False
                ) as logon_session:
                    session_info = await logon_session.json()
                    session_info["apiVersion"] = latest_version
                    session_info["controllerVersion"] = controller_version
                    session_info["permissionCategories"] = permission_categories
                    if session_info['domainId'] != "8b2081d5-9662-40d9-a3db-2a3cf4dde3f7" and "@" in self.username:
                        session_info["partnerDomain"] = self.username.rsplit("@", 1)[1]

                if any(d.get("resource") == "CLUSTER_CATEGORY" for d in permission_categories["list"]):
                    cp_id = session_info["cpId"]
                    async with self.__client.get(
                        self.__base_url / "controlPlanes",
                        params={"serviceTicket": self.__service_ticket},
                        allow_redirects=False
                    ) as control_planes:
                        planes = await control_planes.json()
                        plane = next((p for p in planes["list"] if p["id"] == cp_id), None)
                        if plane:
                            session_info["cpName"] = plane["name"]
                            session_info["cpSerialNumber"] = plane["serialNumber"]

                self.session_info = cast(SessionDict, session_info)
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
        """Logout of SmartZone and close websession"""
        if self.__client:
            try:
                if self.__base_url and self.__service_ticket:
                    await self.__client.delete(
                        self.__base_url / "serviceTicket",
                        params={"serviceTicket": self.__service_ticket},
                        timeout=cast_timeout(3),
                        allow_redirects=False
                    )
            finally:
                if self.__auto_cleanup_websession:
                    await self.__client.close()

    async def get(self, cmd: str, params: dict | None = None, timeout: aiohttp.ClientTimeout | int | None = None) -> Any:
        """Perform a GET request against the SmartZone API."""
        return await self._request("get", cmd, uri_params=params, timeout=timeout)

    async def post(self, cmd: str, params: dict | None = None, timeout: aiohttp.ClientTimeout | int | None = None) -> Any:
        """Perform a POST request against the SmartZone API."""
        return await self._request("post", cmd, json=params or {}, timeout=timeout)

    async def put(self, cmd: str, params: dict | None = None, timeout: aiohttp.ClientTimeout | int | None = None) -> Any:
        """Perform a PUT request against the SmartZone API."""
        return await self._request("put", cmd, json=params or {}, timeout=timeout)

    async def patch(self, cmd: str, params: dict | None = None, timeout: aiohttp.ClientTimeout | int | None = None) -> Any:
        """Perform a PATCH request against the SmartZone API."""
        return await self._request("patch", cmd, json=params or {}, timeout=timeout)

    async def delete(self, cmd: str, params: dict | None = None, timeout: aiohttp.ClientTimeout | int | None = None) -> Any:
        """Perform a DELETE request against the SmartZone API."""
        return await self._request("delete", cmd, json=params or {}, timeout=timeout)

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

        first_page = await self.post(cmd, {**query, "page": 1, "limit": page_size}, timeout)
        results: list[Any] = first_page.get("list", [])
        for item in results:
            yield item
        if not results or not first_page.get("hasMore"):
            return
        page_count = min(pages_limit, ceil(first_page["totalCount"] / page_size))
        if page_count < 2:
            return
        pages = (
            # _request() rather than post(), so we can turn off retries
            self._request("post",
                cmd,
                json={**query, "page": page_num, "limit": page_size},
                timeout=timeout,
                retrying=True,
            )
            for page_num in range(2, page_count + 1)
        )
        # Leaving the loop early doesn't close the inner iterator by itself;
        # aclosing() does, so prefetched pages are cancelled promptly.
        async with aclosing(iter_windowed(pages, prefetch)) as windowed:
            async for page in windowed:
                for item in page["list"]:
                    yield item

    async def _request(
        self,
        method: str,
        cmd: str,
        uri_params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        timeout: aiohttp.ClientTimeout | None = None,
        retrying: bool = False,
    ) -> Any:
        """Send an authenticated request, re-logging in once if the ticket has expired.

        ``timeout`` overrides the websession's own timeout for this request. A
        ``None`` timeout means "don't override" — the ClientSession timeout is
        used instead; it is deliberately omitted from the aiohttp call, since
        passing ``None`` there would mean "no timeout". Login, logout and
        activity polling intentionally ignore this and use short fixed
        timeouts, so that an unreachable controller fails fast.
        """
        if not self.__base_url or not self.__service_ticket:
            raise RuntimeError(ERROR_NO_SESSION)

        params = {"serviceTicket": self.__service_ticket}
        if uri_params:
            params |= uri_params

        kwargs: dict[str, Any] = {
            "params": params,
            "allow_redirects": False,
        }
        request_timeout = cast_timeout(timeout)
        if request_timeout is not None:
            kwargs["timeout"] = request_timeout
        if json is not None:
            kwargs["json"] = json

        client_method = getattr(self.__client, method)
        async with client_method(self.__base_url / cmd, **kwargs) as response:
            if response.status == 401:
                if retrying:
                    raise AuthorizationError(ERROR_POST_REDIRECTED)
                await self.login()
                return await self._request(method, cmd, uri_params, json, timeout, True)
            return await self._parse_response(response)

    @staticmethod
    async def _parse_response(response: aiohttp.ClientResponse) -> Any:
        """Parse an API response, raising on error statuses."""
        if response.status == 200:
            return await response.json() if response.content_type == "application/json" else None
        elif response.status in (201, 202, 204):
            return None
        elif response.status == 403:
            raise AuthorizationError(ERROR_POST_REDIRECTED)
        try:
            response_json = await response.json()
            error_code = response_json["errorCode"]
        except:
            raise RuntimeError(response.status)
        raise BusinessRuleError(response_json["message"] if error_code == 0 else f"{response_json['errorType']}: {response_json['message']}")

