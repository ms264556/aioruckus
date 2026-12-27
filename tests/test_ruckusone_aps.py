"""Ruckus One AP queries, and the commands which look an AP up by MAC."""

import json
import re

import pytest

from .mock_aiohttp import CallbackResult

pytestmark = pytest.mark.asyncio

R1_BASE = r"^https://api\.(?:eu\.|asia\.)ruckus\.cloud"
R1_AP_QUERY = re.compile(rf"{R1_BASE}/venues/aps/query$")
R1_AP = rf"{R1_BASE}/venues/venue-1/aps/302139502811"


@pytest.fixture
def commands(aiohttp_context):
    """Serve the LED and system command calls, recording their JSON bodies."""
    calls = []

    def _record(url, **kwargs):
        calls.append(kwargs["json"])
        return CallbackResult(status=202)

    aiohttp_context.put(re.compile(rf"{R1_AP}/ledSettings$"), callback=_record)
    aiohttp_context.patch(re.compile(rf"{R1_AP}/systemCommands$"), callback=_record)
    return calls


async def test_aps_are_sorted(create_r1_session, aiohttp_context):
    """Unsorted pages repeat some APs and miss others."""
    queries = []

    def _record(url, **kwargs):
        queries.append(kwargs["json"])
        return CallbackResult(
            body=json.dumps({"data": [], "totalCount": 0}),
            headers={"Content-Type": "application/json"},
        )

    aiohttp_context.post(R1_AP_QUERY, callback=_record)
    async with create_r1_session() as session:
        assert await session.api.get_aps() == []

    assert [(q["sortField"], q["sortOrder"]) for q in queries] == [("macAddress", "ASC")]


async def test_hide_ap_leds(create_r1_session, commands):
    """The MAC may be given in any case."""
    async with create_r1_session() as session:
        await session.api.do_hide_ap_leds("8c:7a:15:3e:21:d0")

    assert commands == [{"ledEnabled": False, "useVenueSettings": False}]


async def test_restart_ap(create_r1_session, commands):
    async with create_r1_session() as session:
        await session.api.do_restart_ap("8c:7a:15:3e:21:d0")

    assert commands == [{"type": "REBOOT"}]


async def test_restart_ap_ignores_incomplete_aps(
    create_r1_session, aiohttp_context, commands
):
    """An AP which has never connected must not block restarting another."""
    aiohttp_context.post(
        R1_AP_QUERY,
        payload={
            "data": [
                {"serialNumber": "999999999999", "venueId": "venue-1"},
                {"macAddress": "8C:7A:15:3E:21:D0", "serialNumber": "302139502811", "venueId": "venue-1"},
            ],
            "totalCount": 2,
        },
    )
    async with create_r1_session() as session:
        await session.api.do_restart_ap("8c:7a:15:3e:21:d0")

    assert commands == [{"type": "REBOOT"}]


async def test_restart_unknown_ap_does_nothing(create_r1_session, commands):
    async with create_r1_session() as session:
        await session.api.do_restart_ap("00:00:00:00:00:00")

    assert not commands
