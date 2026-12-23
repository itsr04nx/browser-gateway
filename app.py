"""browser-gateway: Slim FastAPI entrypoint mounting modular gateway/ routers."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from gateway import state
from gateway.config import SHARE_SECRET, log
from gateway.db import init_db
from gateway.dns_server import DnsHandler, DnsUdpProtocol, start_dns_tcp
from gateway.identity import sync_lldap_groups
from gateway.routes_access import router as access_router
from gateway.routes_admin import policy_warmup, reconcile_loop, router as admin_router
from gateway.routes_authz import router as authz_router
from gateway.routes_docs import router as docs_router
from gateway.routes_oauth import router as oauth_router
from gateway.routes_portal import router as portal_router
from gateway.routes_whoami import router as whoami_router
from gateway.sessions import reaper


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    if not SHARE_SECRET:
        log.error("SHARE_SECRET is not set: MyApps secure mode and sharing will not work")
    sync_lldap_groups()
    state.http = httpx.AsyncClient(verify=False, timeout=httpx.Timeout(10.0, connect=5.0))
    reaper_task = asyncio.create_task(reaper())
    asyncio.create_task(policy_warmup())
    reconcile_task = asyncio.create_task(reconcile_loop())

    dns_handler = DnsHandler()
    loop = asyncio.get_running_loop()
    dns_udp_transport, _ = await loop.create_datagram_endpoint(
        lambda: DnsUdpProtocol(dns_handler),
        local_addr=("0.0.0.0", 53),
    )
    dns_tcp_server = await start_dns_tcp(dns_handler, "0.0.0.0", 53)
    log.info("In-House DNS Server listening on 0.0.0.0:53 (UDP & TCP)")

    try:
        yield
    finally:
        reaper_task.cancel()
        dns_udp_transport.close()
        dns_tcp_server.close()
        await dns_tcp_server.wait_closed()
        if state.http is not None:
            await state.http.aclose()


# NOTE: docs_url/redoc_url are disabled so FastAPI's built-in Swagger UI
# never shadows the Markdown docs browser at /docs.
app = FastAPI(
    title="browser-gateway",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)

for _r in (
    portal_router,
    access_router,
    admin_router,
    authz_router,
    docs_router,
    oauth_router,
    whoami_router,
):
    app.include_router(_r)
