"""In-House DNS server (UDP & TCP port 53) for firm-wide gotos and internal names."""
from __future__ import annotations

from typing import Optional
import asyncio
import dns.rrset

from .config import EXTRA_HOSTS, GATEWAY_IP, NGINX_IP, log
from .db import query

def resolve_internal_ip(qname: str) -> Optional[str]:
    qname = qname.strip().lower()
    if qname == "browser-gateway":
        return GATEWAY_IP
    if qname in EXTRA_HOSTS:
        return EXTRA_HOSTS[qname]
    if qname == "rohan.run.place" or qname.endswith(".rohan.run.place"):
        return NGINX_IP
    try:
        row = query("SELECT keyword FROM gotos WHERE keyword = ?", (qname,))
        if row:
            return NGINX_IP
    except Exception:
        pass
    return None


class DnsHandler:
    def __init__(self):
        self.upstream_servers = ["172.30.0.5", "1.1.1.1"]

    async def handle_query_bytes(self, data: bytes) -> bytes:
        try:
            req = dns.message.from_wire(data)
        except Exception:
            return b""

        resp = await self.handle_query_msg(req)
        return resp.to_wire() if resp else b""

    async def handle_query_msg(self, req: dns.message.Message) -> Optional[dns.message.Message]:
        if not req.question:
            return dns.message.make_response(req)

        q = req.question[0]
        qname = q.name.to_text().rstrip(".").lower()
        qtype = q.rdtype

        target_ip = resolve_internal_ip(qname)
        if target_ip:
            resp = dns.message.make_response(req)
            if qtype in (dns.rdatatype.A, dns.rdatatype.ANY):
                rrset = dns.rrset.from_text(q.name, 60, dns.rdataclass.IN, dns.rdatatype.A, target_ip)
                resp.answer.append(rrset)
            elif qtype == dns.rdatatype.AAAA:
                pass
            return resp

        for upstream in self.upstream_servers:
            try:
                upstream_resp = await asyncio.to_thread(dns.query.udp, req, upstream, timeout=2.0)
                return upstream_resp
            except Exception:
                continue

        resp = dns.message.make_response(req)
        resp.set_rcode(dns.rcode.SERVFAIL)
        return resp


class DnsUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, dns_handler: DnsHandler):
        self.dns_handler = dns_handler
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple):
        asyncio.create_task(self._process(data, addr))

    async def _process(self, data: bytes, addr: tuple):
        try:
            resp_wire = await self.dns_handler.handle_query_bytes(data)
            if resp_wire and self.transport and not self.transport.is_closing():
                self.transport.sendto(resp_wire, addr)
        except Exception as exc:
            log.debug("DNS UDP processing error: %s", exc)


async def start_dns_tcp(dns_handler: DnsHandler, host: str = "0.0.0.0", port: int = 53):
    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            while True:
                length_bytes = await reader.readexactly(2)
                length = int.from_bytes(length_bytes, byteorder="big")
                data = await reader.readexactly(length)
                resp_bytes = await dns_handler.handle_query_bytes(data)
                writer.write(len(resp_bytes).to_bytes(2, byteorder="big") + resp_bytes)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except Exception as exc:
            log.debug("DNS TCP error: %s", exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handle_client, host, port)
    return server
