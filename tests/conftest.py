import re
from asyncio.exceptions import TimeoutError
from typing import Any, cast

import pytest
from aiohttp.client_exceptions import ClientConnectorError

from aioruckus.ajaxsession import AjaxSession

try:
    from .mock_aiohttp import AioResponsesMock, CallbackResult
except ImportError:
    from mock_aiohttp import AioResponsesMock, CallbackResult


@pytest.fixture(autouse=True)
def aiohttp_context():
    with AioResponsesMock() as m:
        # Unleashed and ZoneDirector
        m.get(
            re.compile(r"^https?://192\.168\.0\.2/?$"),
            status=302,
            headers={"Location": "https://my.controller/admin/login.jsp"},
            repeat=True,
        )
        m.get(
            re.compile(r"^https?://192\.168\.0\.1/?$"),
            exception=TimeoutError(),
            repeat=True,
        )
        m.get(
            re.compile(r"^https?://127\.0\.0\.1/?$"),
            exception=ClientConnectorError(cast(Any, None), OSError()),
            repeat=True,
        )
        m.get(
            re.compile(r"^https?://active\.cluster\.node/?$"),
            status=302,
            headers={"Location": "https://active.cluster.node/admin10/login.jsp"},
            repeat=True,
        )
        m.get(
            re.compile(r"^https?://standby\.cluster\.node/?$"),
            status=302,
            headers={"Location": "https://standby.cluster.node/admin10/login.jsp"},
            repeat=True,
        )
        m.get(
            re.compile(
                r"^https?://[^/]+/admin(?:10)?/login\.jsp\?ok=.*&password=.*&username=.*"
            ),
            status=200,
            repeat=True,
        )
        m.get(
            re.compile(
                r"https://[^/]+/admin(?:10)?/login\.jsp\?ok=Log(?:\+|%20)In&password=sp-admin&username=super",
            ),
            status=302,
            headers={"HTTP_X_CSRF_TOKEN": "dummy_token"},
            repeat=True,
        )
        m.get(
            re.compile(
                r"https://[^/]+/admin(?:10)?/login\.jsp\?logout=1"
            ),
            status=302,
            repeat=True
        )
        m.post(
            re.compile(r"^https://api\.(?:eu\.|asia\.)ruckus\.cloud/oauth2/token/[a-fA-F0-9]{32}$"),
            status=302,
            repeat=True,
        )
        m.post(
            re.compile(r"^https://api\.(?:eu\.|asia\.)ruckus\.cloud/oauth2/token/5dd1000334cc2a01fcf28a740a6c95cf$"),
            payload={'access_token': 'dummy_bearer_token', 'token_type': 'Bearer', 'expires_in': 7199},
            repeat=True,
        )
        m.post(
            re.compile(r"^https://api\.elsewhere\.ruckus\.cloud/oauth2/token/[a-fA-F0-9]{32}$"),
            exception=ClientConnectorError(cast(Any, None), OSError()),
            repeat=True,
        )
        m.post(
            re.compile(r"^https://api\.(?:eu\.|asia\.)ruckus\.cloud/venues/aps/query$"),
            payload={
                'data': [
                    {'macAddress': '8c:7a:15:3e:21:d0', 'serialNumber': '302139502811', 'name': 'AnR650', 'model': 'R650', 'firmwareVersion': '6.2.4.103.259'},
                    {'macAddress': '80:03:84:3f:88:d0', 'serialNumber': '502039500072', 'name': 'My Second R650', 'model': 'R650', 'firmwareVersion': '6.2.4.103.259'}
                ],
                'totalCount': 2
            },
            repeat=True,
        )
        m.post(
            re.compile(r"^https://api\.(?:eu\.|asia\.)ruckus\.cloud/venues/aps/clients/query$"),
            payload={
                'data': [
                    {'macAddress': 'F0:1D:AB:AD:D0:0D', 'hostname': 'MySmartPhone', 'apInformation': {'macAddress': '8C:7A:15:3E:21:D0'}, 'networkInformation': {'ssid': 'MyWiFi', 'vlan': 1}, 'ipAddress': '192.168.0.23'},
                    {'macAddress': '0A:23:AB:AD:D0:0D', 'hostname': '', 'apInformation': {'macAddress': '80:03:84:3F:88:D0'}, 'ipAddress': '192.168.0.24'}
                ],
                'totalCount': 2
            },
            repeat=True,
        )
        m.get(
            re.compile(r"^https://api\.(?:eu\.|asia\.)ruckus\.cloud/tenants/self$"),
            payload={'name': 'dummy_tenant', 'entitlementId': 'ee8771514cca2a7a'},
            repeat=True,
        )
        # Ruckus One AP list (GET venues/aps is used by get_ap_stats)
        m.get(
            re.compile(r"^https://api\.(?:eu\.|asia\.)ruckus\.cloud/venues/aps$"),
            payload=[
                {'macAddress': '8c:7a:15:3e:21:d0', 'serialNumber': '302139502811', 'name': 'AnR650', 'firmware': '6.2.4.103.259'},
                {'macAddress': '80:03:84:3f:88:d0', 'serialNumber': '502039500072', 'name': 'My Second R650', 'firmware': '6.2.4.103.259'},
            ],
            repeat=True,
        )
        m.post(
            re.compile(r"^https://api\.(?:eu\.|asia\.)ruckus\.cloud/wifiNetworks/query$"),
            payload={
                'data': [
                    {'id': 'wlan-1', 'name': 'MyWiFi', 'ssid': 'MyWiFi'},
                ],
                'totalCount': 1,
            },
            repeat=True,
        )
        # SmartZone login flow
        m.get(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/apiInfo$"),
            payload={'apiSupportVersions': ['v9_0']},
            repeat=True,
        )
        m.post(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/serviceTicket$"),
            payload={'serviceTicket': 'dummy_ticket', 'controllerVersion': '5.2.1.0.123'},
            repeat=True,
        )
        m.get(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/userGroups/currentUser/permissionCategories"),
            payload={'list': [{'resource': 'AP_CATEGORY', 'access': 'FULL_ACCESS'}]},
            repeat=True,
        )
        m.get(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/session"),
            payload={'domainId': 'some-domain', 'cpId': 'cp-1', 'name': 'my-sz'},
            repeat=True,
        )
        # SmartZone logout on close()
        m.delete(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/serviceTicket"),
            status=204,
            repeat=True,
        )
        # SmartZone queries (query() POSTs with page/limit in the body)
        m.post(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/query/ap"),
            payload={
                'list': [{'apMac': '8c:7a:15:3e:21:d0', 'deviceName': 'AnR650', 'firmwareVersion': '5.2.1.0.123', 'serial': '302139502811'}],
                'hasMore': False,
                'totalCount': 1,
            },
            repeat=True,
        )
        m.post(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/query/client"),
            payload={
                'list': [{'clientMac': 'f0:1d:ab:ad:d0:0d', 'ipAddress': '192.168.0.23', 'apMac': '8c:7a:15:3e:21:d0', 'hostname': 'MySmartPhone'}],
                'hasMore': False,
                'totalCount': 1,
            },
            repeat=True,
        )
        m.post(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/query/historicalclient"),
            payload={
                'list': [{'clientMac': 'f0:1d:ab:ad:d0:0d', 'ipAddress': '192.168.0.23', 'apMac': '8c:7a:15:3e:21:d0', 'hostname': 'MySmartPhone'}],
                'hasMore': False,
                'totalCount': 1,
            },
            repeat=True,
        )
        m.post(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/query/wlan"),
            payload={
                'list': [{'wlanId': 'wlan-1', 'name': 'MyWiFi'}],
                'hasMore': False,
                'totalCount': 1,
            },
            repeat=True,
        )
        m.post(
            re.compile(r"^https://192\.168\.0\.3:8443/wsg/api/public/v9_0/blockClient/query"),
            payload={
                'list': [{'mac': 'f0:1d:ab:ad:d0:0d', 'zones': [{'id': 'z1', 'zoneId': 'z1'}]}],
                'hasMore': False,
                'totalCount': 1,
            },
            repeat=True,
        )
        yield m


@pytest.fixture
def create_r1_session():
    def _create_r1_session():
        return AjaxSession.async_create("https://asia.ruckus.cloud/5dd1000334cc2a01fcf28a740a6c95cf/t/dashboard", "0206ee8771514cca2a7a2f2d144c80f0", "ce97e150e2362f1b07d6c4f6a32934d2")

    return _create_r1_session


@pytest.fixture
def create_sz_session():
    def _create_sz_session():
        return AjaxSession.async_create("192.168.0.3:8443", "admin", "sp-admin")

    return _create_sz_session


@pytest.fixture
def create_ajax_session(aiohttp_context):
    def _create_ajax_session():
        aiohttp_context.post(
            re.compile(r"^https?://[^/]+/admin(?:10)?/_(?:conf|cmdstat).jsp"),
            callback=unleashed_callback_factory(0),
        )
        return AjaxSession.async_create("192.168.0.2", "super", "sp-admin")

    return _create_ajax_session

def unleashed_callback_factory(child_count):
    def _callback(url, **kwargs):
        data: str = kwargs["data"]
        if data == "<ajax-request action='getconf' DECRYPT_X='true' updater='ap-list.0.5' comp='ap-list'/>":
            _aps = [
                '<ap mac="8c:7a:15:3e:21:d0" devname="AnR650" model="r650" serial="302139502811" version="200.14.6.1"></ap>',
                '<ap mac="80:03:84:3f:88:d0" devname="My Second R650" model="r650" serial="502039500072" version="200.14.6.1"></ap>',
            ]
            content = f"<ap-list>{''.join(_aps[:child_count])}</ap-list>"
        elif data == "<ajax-request action='getconf' DECRYPT_X='true' updater='system.0.5' comp='system'/>":
            content = (
                '<system><identity name="Ruckus-Unleashed" />'
                '<sysinfo version="200.14.6.1 build 203" serial="212339000715" />'
                '<unleashed-network unleashed-network-token="un2123390007151720757648426" />'
                "</system>"
            )
        elif data == "<ajax-request action='getstat' comp='system'><sysinfo/></ajax-request>":
            content = '<response><sysinfo version="200.14.6.1 build 203" serial="212339000715" /></response>'
        elif data.startswith("<ajax-request action='getstat' comp='system'>"):
            _sysinfos = [
                '<sysinfo version="200.14.6.1 build 203" serial="212339000715" />',
                '<identity name="Ruckus-Unleashed" />',
                '<unleashed-network unleashed-network-token="un2123390007151720757648426" />',
            ]
            content = f"<response>{''.join(_sysinfos)}</response>"
        elif data == "<ajax-request action='getstat' comp='stamgr' enable-gzip='0'><client LEVEL='1' /></ajax-request>":
            _clients = [
                '<client mac="f0:1d:ab:ad:d0:0d" ap="8c:7a:15:3e:21:d0" ip="192.168.0.23" hostname="MySmartPhone" />',
                '<client mac="0a:23:ab:ad:d0:0d" ap="80:03:84:3f:88:d0" ip="192.168.0.24" hostname="LaptopComputer" />',
            ]
            content = f"<apstamgr-stat>{''.join(_clients[:child_count])}</apstamgr-stat>"
        elif data.startswith("<ajax-request action='getstat' updater='system.") and "<time/>" in data:
            # Timestamp query used by _get_timestamp_at_controller (Level 3 stats)
            content = '<response><time by-ntp="true" time="1000000000" /></response>'
        elif data == "<ajax-request action='getstat' comp='stamgr' enable-gzip='0'><client LEVEL='2' /></ajax-request>":
            _clients_l2 = [
                '<client mac="f0:1d:ab:ad:d0:0d" ap="8c:7a:15:3e:21:d0" ip="192.168.0.23" hostname="MySmartPhone" avg-rssi="-50" total-rx-bytes="1234" />',
            ]
            content = f"<apstamgr-stat>{''.join(_clients_l2[:child_count])}</apstamgr-stat>"
        elif data.startswith("<ajax-request action='getstat' comp='stamgr' enable-gzip='0'><client INTERVAL-STATS='yes'"):
            _clients_l3 = [
                '<client mac="f0:1d:ab:ad:d0:0d" ap="8c:7a:15:3e:21:d0" ip="192.168.0.23" hostname="MySmartPhone">'
                '<interval-stats><stats time="100" tx-bytes="1" rx-bytes="2" /></interval-stats></client>',
            ]
            content = f"<apstamgr-stat>{''.join(_clients_l3[:child_count])}</apstamgr-stat>"
        elif data == "<ajax-request action='getstat' comp='stamgr' enable-gzip='0'><ap LEVEL='1' /></ajax-request>":
            _aps = [
                '<ap mac="8c:7a:15:3e:21:d0" devname="AnR650" model="r650" serial="302139502811" version="200.14.6.1" />',
            ]
            content = f"<apstamgr-stat>{''.join(_aps[:child_count])}</apstamgr-stat>"
        elif data == "<ajax-request action='getstat' comp='stamgr' enable-gzip='0'><ap LEVEL='2' /></ajax-request>":
            _aps_l2 = [
                '<ap mac="8c:7a:15:3e:21:d0" devname="AnR650" model="r650" serial="302139502811">'
                '<vap><vap-item if-name="wlan0" /></vap></ap>',
            ]
            content = f"<apstamgr-stat>{''.join(_aps_l2[:child_count])}</apstamgr-stat>"
        elif data.startswith("<ajax-request action='getstat' comp='stamgr' enable-gzip='0'><ap INTERVAL-STATS='yes'"):
            _aps_l3 = [
                '<ap mac="8c:7a:15:3e:21:d0" devname="AnR650" model="r650" serial="302139502811">'
                '<interval-stats><stats time="100" tx-bytes="1" /></interval-stats></ap>',
            ]
            content = f"<apstamgr-stat>{''.join(_aps_l3[:child_count])}</apstamgr-stat>"
        elif "<vap INTERVAL-STATS='no' LEVEL='1' />" in data:
            _vaps = [
                '<vap bssid="8c:7a:15:3e:21:d8" ssid="MyWiFi" ap="8c:7a:15:3e:21:d0" '
                'radio-type="ng" vap-up="1" />',
            ]
            content = f"<apstamgr-stat>{''.join(_vaps[:child_count])}</apstamgr-stat>"
        elif data == '<ajax-request action="getstat" comp="cluster"/>' and "cluster" in url.host:
            if "standby" in url.host:
                content = '<response><xmsg to-state="1" peer-state="0" ip="192.168.0.5" peer-ip="192.168.0.6" mgmt-ip="192.168.0.7" /></response>'
            else:
                content = '<response><xmsg to-state="0" peer-state="1" ip="192.168.0.5" peer-ip="192.168.0.6" mgmt-ip="192.168.0.7" /></response>'
        elif data.startswith("<ajax-request action='docmd' xcmd='get-syslog'"):
            # docmd get-syslog: xmsg carries the log in `res`
            content = '<xmsg type="0" msg="" res="Aug 15 03:59:49 RuckusAP syslogd: restart" />'
        elif data.startswith("<ajax-request action='docmd' xcmd='block'") or data.startswith("<ajax-request action='docmd' xcmd='block-client'"):
            # docmd block: xmsg type "-1" means the client must be re-blocked
            # via the block-client command; type "0" means success
            content = '<xmsg type="-1" msg="hv" lmsg="~hv~" />'
        elif data.startswith("<ajax-request action='getconf'") and data.endswith(" comp='mesh-list'/>"):
            content = '<mesh-list><mesh id="1" name="Mesh-Backbone" x-psk="" /></mesh-list>'
        elif data.startswith("<ajax-request action='updobj'") or data.startswith("<ajax-request action='delobj'"):
            # Failed conf mutation: the controller replies with an xmsg whose
            # lmsg carries the error; _do_conf raises it as ValueError.
            content = '<xmsg type="-1" msg="bad" lmsg="Command failed" />'
        else:
            return CallbackResult(body="\n")
        return CallbackResult(
            body=f'<?xml version="1.0" encoding="utf-8"?><!DOCTYPE ajax-response><ajax-response><response type="object">{content}</response></ajax-response>\n'
        )

    return _callback


@pytest.fixture
def set_ajax_results(aiohttp_context):
    def _handle_conf(child_count):
        aiohttp_context.post(
            re.compile(r"^https?://[^/]+/admin(?:10)?/_(?:conf|cmdstat).jsp"),
            callback=unleashed_callback_factory(child_count),
        )

    return _handle_conf


@pytest.fixture
def record_ajax_requests(aiohttp_context):
    """Serve the usual mock responses, recording the kwargs of each request.

    Returns the list the kwargs are appended to, so a test can assert on what
    the API layer actually handed to aiohttp.
    """
    def _record(child_count=1):
        calls: list[dict] = []
        respond = unleashed_callback_factory(child_count)

        def _recording_callback(url, **kwargs):
            calls.append(kwargs)
            return respond(url, **kwargs)

        aiohttp_context.post(
            re.compile(r"^https?://[^/]+/admin(?:10)?/_(?:conf|cmdstat).jsp"),
            callback=_recording_callback,
        )
        return calls

    return _record

def cmdstat_callback(url, **kwargs):
    return CallbackResult(body="\n", status=200)
