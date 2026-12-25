"""Paged queries share one mechanism on every controller type.

Each session offers an ``iter_*`` method that yields a record at a time while
later pages download in the background, and a list-returning method that is
simply that iterator drained. SmartZone and Ruckus One know the page count
after the first page, so they keep a window of pages in flight; Unleashed and
ZoneDirector address each page by how many elements came before it, so they
fetch exactly one page ahead.
"""

from __future__ import annotations

import asyncio
import json
import re
import xml.etree.ElementTree as ET

import pytest

from aioruckus.smartzonesession import SmartZoneSession
from aioruckus.utility import aclosing, iter_windowed

from .mock_aiohttp import CallbackResult

pytestmark = pytest.mark.asyncio

SZ_QUERY = re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/query/client\?")
R1_QUERY = re.compile(r"^https://api\.(?:eu\.|asia\.)ruckus\.cloud/venues/aps/query")
ZD_CMDSTAT = re.compile(r"^https?://[^/]+/admin(?:10)?/_cmdstat\.jsp")


@pytest.fixture
def recorded_requests(aiohttp_context, monkeypatch):
    """Record the kwargs of every request the mock serves."""
    calls = []
    match = aiohttp_context.match

    def _record(method, url, **kwargs):
        calls.append(kwargs)
        return match(method, url, **kwargs)

    monkeypatch.setattr(aiohttp_context, "match", _record)
    return calls


def _json_pages(list_key: str, total: int, page_size: int):
    """Serve ``total`` numbered items split into pages of ``page_size``."""
    def _respond(url, **kwargs):
        page = kwargs["json"]["page"]
        start = (page - 1) * page_size
        items = [{"n": n} for n in range(start, min(start + page_size, total))]
        return CallbackResult(
            body=json.dumps({
                list_key: items,
                "hasMore": start + page_size < total,
                "totalCount": total,
            }),
            headers={"Content-Type": "application/json"},
        )
    return _respond


# ---------------------------------------------------------------------------
# iter_windowed
# ---------------------------------------------------------------------------

async def test_iter_windowed_preserves_order_and_bounds_concurrency():
    """Results come back in submission order, with at most ``window`` running."""
    running = 0
    peak = 0
    created = 0

    async def job(n: int, delay: float) -> int:
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(delay)
        running -= 1
        return n

    def jobs():
        nonlocal created
        # later jobs finish sooner, so ordering is only right if it's enforced
        for n, delay in enumerate([0.03, 0.02, 0.01, 0.0, 0.0]):
            created += 1
            yield job(n, delay)

    results = []
    async for result in iter_windowed(jobs(), window=2):
        results.append(result)
        assert created <= len(results) + 2, "coroutines were created ahead of the window"

    assert results == [0, 1, 2, 3, 4]
    assert peak == 2


async def _no_tasks_left() -> bool:
    """True when nothing but the current task is still running."""
    return not [task for task in asyncio.all_tasks() if task is not asyncio.current_task()]


async def test_iter_windowed_cancels_pending_on_close():
    """Closing the iterator early cancels the jobs still in flight."""
    started = []
    cancelled = []

    async def job(n: int) -> int:
        started.append(n)
        if n == 0:
            return n
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(n)
            raise
        return n

    windowed = iter_windowed((job(n) for n in range(5)), window=3)
    assert await windowed.__anext__() == 0
    await windowed.aclose()

    # jobs 1 and 2 were running and got cancelled; job 3 had been scheduled to
    # refill the window but was cancelled before it ever ran; job 4 was never created
    assert sorted(started) == [0, 1, 2]
    assert sorted(cancelled) == [1, 2]
    assert await _no_tasks_left()


async def test_aclosing_closes_generator_on_break():
    """``aclosing`` (stdlib or the 3.9 backport) runs the generator's cleanup on exit."""
    closed = False

    async def numbers():
        nonlocal closed
        try:
            for n in range(5):
                yield n
        finally:
            closed = True

    async with aclosing(numbers()) as gen:
        async for n in gen:
            if n == 1:
                break
            assert not closed
    assert closed


# ---------------------------------------------------------------------------
# SmartZone
# ---------------------------------------------------------------------------

async def test_smartzone_iter_query_yields_every_page_in_order(
    create_sz_session, aiohttp_context, recorded_requests
):
    aiohttp_context.post(SZ_QUERY, callback=_json_pages("list", total=250, page_size=100))

    async with create_sz_session() as session:
        sz = session.api._SmartZoneAjaxApi__session
        recorded_requests.clear()

        streamed = [item["n"] async for item in sz.iter_query("query/client")]
        assert streamed == list(range(250))
        assert [call["json"]["page"] for call in recorded_requests] == [1, 2, 3]

        assert await sz.query("query/client") == [{"n": n} for n in range(250)]


def _fake_smartzone(pages: int, page_size: int, *, gate: asyncio.Event | None = None):
    """A SmartZoneSession whose ``_request`` serves pages without a network.

    Returns the session plus a log of which pages were in flight at once and
    which were cancelled. Pages beyond the first two block on ``gate`` when one
    is given.
    """
    session = SmartZoneSession("host", "user", "pass", websession=object())  # type: ignore[arg-type]
    in_flight: list[int] = []
    log = {"peak": 0, "cancelled": []}

    async def _request(method, cmd, uri_params=None, json=None, timeout=None, retrying=False):
        page = json["page"]
        in_flight.append(page)
        log["peak"] = max(log["peak"], len(in_flight))
        try:
            if gate is not None and page > 2:
                await gate.wait()
            else:
                await asyncio.sleep(0.01)
        except asyncio.CancelledError:
            log["cancelled"].append(page)
            raise
        finally:
            in_flight.remove(page)
        start = (page - 1) * page_size
        return {
            "list": [f"p{page}-{i}" for i in range(start, start + page_size)],
            "hasMore": page < pages,
            "totalCount": pages * page_size,
        }

    session._request = _request  # type: ignore[method-assign]
    return session, log


async def test_smartzone_iter_query_keeps_prefetch_pages_in_flight():
    """After page one, only ``prefetch`` pages download at a time."""
    session, log = _fake_smartzone(pages=8, page_size=2)

    streamed = [item async for item in session.iter_query("query/client", page_size=2, prefetch=3)]

    assert len(streamed) == 16
    assert streamed[:3] == ["p1-0", "p1-1", "p2-2"]
    assert log["peak"] == 3


async def test_smartzone_query_requests_all_remaining_pages_at_once():
    """The list form keeps its old behaviour: every later page in parallel."""
    session, log = _fake_smartzone(pages=8, page_size=2)

    results = await session.query("query/client", page_size=2)

    assert len(results) == 16
    assert log["peak"] == 7


async def test_smartzone_iter_query_cancels_prefetched_pages_on_close():
    """Stopping early cancels the pages that were downloading ahead."""
    session, log = _fake_smartzone(pages=10, page_size=2, gate=asyncio.Event())

    async with aclosing(session.iter_query("query/client", page_size=2, prefetch=3)) as items:
        async for item in items:
            if item == "p2-2":
                break

    # pages 3 and 4 were downloading and got cancelled; page 5 had just been
    # scheduled to refill the window and was cancelled before it started
    assert sorted(log["cancelled"]) == [3, 4]
    assert await _no_tasks_left()


# ---------------------------------------------------------------------------
# Ruckus One
# ---------------------------------------------------------------------------

async def test_ruckusone_iter_query_yields_every_page_in_order(
    create_r1_session, aiohttp_context, recorded_requests
):
    aiohttp_context.post(R1_QUERY, callback=_json_pages("data", total=250, page_size=100))

    async with create_r1_session() as session:
        r1 = session.api._RuckusOneAjaxApi__session
        recorded_requests.clear()

        streamed = [item["n"] async for item in r1.iter_query("venues/aps/query")]
        assert streamed == list(range(250))
        assert [call["json"]["page"] for call in recorded_requests] == [1, 2, 3]
        assert all(call["json"]["pageSize"] == 100 for call in recorded_requests)

        assert await r1.query("venues/aps/query") == [{"n": n} for n in range(250)]


# ---------------------------------------------------------------------------
# Unleashed / ZoneDirector
# ---------------------------------------------------------------------------

def _piecewise_pages(total: int):
    """Serve ``total`` numbered xevents, honouring the pieceStat start/number."""
    starts: list[tuple[int, int]] = []

    def _respond(url, **kwargs):
        root = ET.fromstring(kwargs["data"])
        piece = root.find("pieceStat")
        if piece is None:
            return CallbackResult(body="\n")
        start = int(piece.get("start"))
        number = int(piece.get("number"))
        starts.append((start, number))
        end = min(start + number, total)
        events = "".join(f'<xevent name="ev-{n}" />' for n in range(start, end))
        done = "true" if end >= total else "false"
        return CallbackResult(
            body='<?xml version="1.0" encoding="utf-8"?><!DOCTYPE ajax-response>'
                 '<ajax-response><response type="object" id="eventd.1.2">'
                 f'<response done="{done}">{events}</response>'
                 '</response></ajax-response>\n'
        )
    return _respond, starts


async def test_unleashed_iter_query_pages_until_done(
    create_ajax_session, aiohttp_context
):
    """The session's ``iter_query`` and the API's ``cmdstat_piecewise`` agree."""
    respond, starts = _piecewise_pages(total=7)

    async with create_ajax_session() as session:
        aiohttp_context.post(ZD_CMDSTAT, callback=respond)
        zd = session.api._RuckusAjaxApi__session

        streamed = [
            event["name"] async for event in zd.iter_query("eventd", "xevent", page_size=3)
        ]
        assert streamed == [f"ev-{n}" for n in range(7)]
        assert starts == [(0, 3), (3, 3), (6, 3)]

        starts.clear()
        assert await session.api.cmdstat_piecewise("eventd", "xevent", page_size=3) == [
            {"name": f"ev-{n}"} for n in range(7)
        ]
        assert starts == [(0, 3), (3, 3), (6, 3)]


async def test_unleashed_iter_cmdstat_piecewise_stops_at_limit(
    create_ajax_session, aiohttp_context
):
    """The last page only asks for what the limit still allows."""
    respond, starts = _piecewise_pages(total=100)

    async with create_ajax_session() as session:
        aiohttp_context.post(ZD_CMDSTAT, callback=respond)

        streamed = [
            event["name"]
            async for event in session.api.iter_cmdstat_piecewise(
                "eventd", "xevent", limit=5, page_size=3
            )
        ]
        assert streamed == [f"ev-{n}" for n in range(5)]
        assert starts == [(0, 3), (3, 2)]


async def test_unleashed_iter_cmdstat_piecewise_fetches_next_page_in_background(
    create_ajax_session, aiohttp_context
):
    """The following page is requested before the consumer sees the current one."""
    respond, starts = _piecewise_pages(total=6)

    async with create_ajax_session() as session:
        aiohttp_context.post(ZD_CMDSTAT, callback=respond)

        iterator = session.api.iter_cmdstat_piecewise("eventd", "xevent", page_size=3)
        first = await iterator.__anext__()
        assert first == {"name": "ev-0"}
        for _ in range(3):
            await asyncio.sleep(0)  # let the prefetch task run
        assert starts == [(0, 3), (3, 3)]
        await iterator.aclose()
