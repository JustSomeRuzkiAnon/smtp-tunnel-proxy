#!/usr/bin/env python3
"""
SMTP Tunnel Server - Fast Binary Mode

Version: 1.3.0

Protocol:
1. SMTP handshake (EHLO, STARTTLS, AUTH) - looks like real SMTP
2. After AUTH success, switch to binary streaming mode
3. Full-duplex binary protocol - no more SMTP overhead

Features:
- Multi-user with per-user secrets
- Per-user IP whitelist
- Per-user logging (optional)
"""

import asyncio
import ssl
import logging
import argparse
import struct
import os
import socket
import time
from typing import Dict, Optional
from dataclasses import dataclass

from common import (
    TunnelCrypto, load_config, load_users, ServerConfig, UserConfig, IPWhitelist
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('smtp-tunnel-server')


# ============================================================================
# Binary Protocol (used after SMTP handshake)
# ============================================================================

# Frame types
FRAME_DATA = 0x01
FRAME_CONNECT = 0x02
FRAME_CONNECT_OK = 0x03
FRAME_CONNECT_FAIL = 0x04
FRAME_CLOSE = 0x05
FRAME_UDP_ASSOC = 0x06  # client->server: this channel_id is a UDP association
FRAME_UDP = 0x07        # both ways: one datagram; payload = atyp+addr+port+data

# SOCKS-style address atyp values used inside FRAME_UDP payloads
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

UDP_ASSOC_IDLE_TIMEOUT = 60  # seconds


def encode_udp_addr(ip: str, port: int) -> bytes:
    """Build atyp+addr+port for a numeric IPv4/IPv6 source address."""
    if ":" in ip:
        return bytes([ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, ip) \
            + struct.pack(">H", port)
    return bytes([ATYP_IPV4]) + socket.inet_aton(ip) + struct.pack(">H", port)

def make_frame(frame_type: int, channel_id: int, payload: bytes = b'') -> bytes:
    """Create a binary frame: type(1) + channel(2) + length(2) + payload"""
    return struct.pack('>BHH', frame_type, channel_id, len(payload)) + payload

def parse_frame_header(data: bytes):
    """Parse frame header, returns (type, channel_id, payload_len) or None"""
    if len(data) < 5:
        return None
    frame_type, channel_id, payload_len = struct.unpack('>BHH', data[:5])
    return frame_type, channel_id, payload_len

FRAME_HEADER_SIZE = 5

# A CONNECT to this name means "resolve using YOUR own DNS", so the client
# never has to hard-code a public resolver. We dial the server's configured
# nameservers over TCP and relay the DNS-over-TCP exchange verbatim.
DNS_SENTINEL = "_dns.tunnel"


def system_resolvers():
    """Nameservers from /etc/resolv.conf, in order, de-duplicated."""
    found = []
    try:
        with open("/etc/resolv.conf", "r") as f:
            for line in f:
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] not in found:
                        found.append(parts[1])
    except Exception:
        pass
    return found


# ============================================================================
# Channel - A tunneled TCP connection
# ============================================================================

@dataclass
class Channel:
    channel_id: int
    host: str
    port: int
    reader: Optional[asyncio.StreamReader] = None
    writer: Optional[asyncio.StreamWriter] = None
    connected: bool = False
    # Client->destination pump (head-of-line fix): incoming frames are queued
    # and drained by a per-channel task, so one stalled destination can never
    # park the shared session read loop.
    out_queue: Optional[asyncio.Queue] = None
    pump_task: Optional[asyncio.Task] = None


class UdpServerProtocol(asyncio.DatagramProtocol):
    """Receives replies from real destinations and relays them to the client."""

    def __init__(self, assoc: "UdpServerAssoc"):
        self.assoc = assoc

    def datagram_received(self, data: bytes, addr):
        self.assoc.last_activity = time.monotonic()
        ip, port = addr[0], addr[1]
        try:
            header = encode_udp_addr(ip, port)
        except Exception:
            return
        payload = header + data
        if len(payload) > 65535:
            return
        asyncio.ensure_future(
            self.assoc.session._send_frame(FRAME_UDP, self.assoc.channel_id,
                                           payload)
        )


class UdpServerAssoc:
    """
    One UDP association for a channel. Holds a per-family unconnected UDP socket
    so a single association can talk to many destinations; the reply's source
    address is preserved and sent back verbatim (natural NAT return path).
    """

    def __init__(self, session: "TunnelSession", channel_id: int):
        self.session = session
        self.channel_id = channel_id
        self.transports: Dict[int, asyncio.DatagramTransport] = {}
        self.last_activity = time.monotonic()

    async def sendto(self, family: int, data: bytes, addr):
        tr = self.transports.get(family)
        if tr is None:
            loop = asyncio.get_event_loop()
            local = ("0.0.0.0", 0) if family == socket.AF_INET else ("::", 0)
            tr, _ = await loop.create_datagram_endpoint(
                lambda: UdpServerProtocol(self),
                local_addr=local, family=family,
            )
            self.transports[family] = tr
        tr.sendto(data, addr)
        self.last_activity = time.monotonic()

    def close(self):
        for tr in self.transports.values():
            try:
                tr.close()
            except Exception:
                pass
        self.transports.clear()


# ============================================================================
# Tunnel Session
# ============================================================================

class TunnelSession:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        config: ServerConfig,
        ssl_context: ssl.SSLContext,
        users: Dict[str, UserConfig]
    ):
        self.reader = reader
        self.writer = writer
        self.config = config
        self.ssl_context = ssl_context
        self.users = users
        self.authenticated = False
        self.binary_mode = False
        self.channels: Dict[int, Channel] = {}
        self.udp_assoc: Dict[int, UdpServerAssoc] = {}
        self._udp_reaper: Optional[asyncio.Task] = None
        self.write_lock = asyncio.Lock()

        # User info (set after authentication)
        self.username: Optional[str] = None
        self.user_config: Optional[UserConfig] = None

        peer = writer.get_extra_info('peername')
        self.client_ip = peer[0] if peer else "unknown"
        self.peer_str = f"{peer[0]}:{peer[1]}" if peer else "unknown"

    def _log(self, level: int, msg: str):
        """Log message with optional user info."""
        if self.user_config and not self.user_config.logging:
            return  # Logging disabled for this user

        if self.username:
            logger.log(level, f"[{self.username}] {msg}")
        else:
            logger.log(level, msg)

    async def run(self):
        """Main session handler."""
        logger.info(f"Connection from {self.peer_str}")

        try:
            # Phase 1: SMTP handshake
            if not await self._smtp_handshake():
                return

            self._log(logging.INFO, f"Authenticated, entering binary mode: {self.peer_str}")

            # Phase 2: Binary streaming mode
            await self._binary_mode()

        except asyncio.CancelledError:
            pass
        except Exception as e:
            self._log(logging.ERROR, f"Session error: {e}")
        finally:
            await self._cleanup()
            self._log(logging.INFO, f"Session ended: {self.peer_str}")

    async def _smtp_handshake(self) -> bool:
        """Do SMTP handshake - this is what DPI sees."""
        try:
            # Send greeting
            await self._send_line(f"220 {self.config.hostname} ESMTP Postfix (Ubuntu)")

            # Wait for EHLO
            line = await self._read_line()
            if not line or not line.upper().startswith(('EHLO', 'HELO')):
                return False

            # Send capabilities
            await self._send_line(f"250-{self.config.hostname}")
            await self._send_line("250-STARTTLS")
            await self._send_line("250-AUTH PLAIN LOGIN")
            await self._send_line("250 8BITMIME")

            # Wait for STARTTLS
            line = await self._read_line()
            if not line or line.upper() != 'STARTTLS':
                return False

            await self._send_line("220 2.0.0 Ready to start TLS")

            # Upgrade to TLS
            await self._upgrade_tls()

            # Wait for EHLO again
            line = await self._read_line()
            if not line or not line.upper().startswith(('EHLO', 'HELO')):
                return False

            await self._send_line(f"250-{self.config.hostname}")
            await self._send_line("250-AUTH PLAIN LOGIN")
            await self._send_line("250 8BITMIME")

            # Wait for AUTH
            line = await self._read_line()
            if not line or not line.upper().startswith('AUTH'):
                return False

            parts = line.split(' ', 2)
            if len(parts) < 3:
                await self._send_line("535 5.7.8 Authentication failed")
                return False

            token = parts[2]

            # Multi-user authentication
            valid, username = TunnelCrypto.verify_auth_token_multi_user(token, self.users)

            if not valid or not username:
                logger.warning(f"Authentication failed from {self.peer_str}")
                await self._send_line("535 5.7.8 Authentication failed")
                return False

            # Get user config
            self.username = username
            self.user_config = self.users.get(username)

            # Check per-user IP whitelist
            if self.user_config and self.user_config.whitelist:
                user_whitelist = IPWhitelist(self.user_config.whitelist)
                if not user_whitelist.is_allowed(self.client_ip):
                    logger.warning(f"User {username} not allowed from IP {self.client_ip}")
                    await self._send_line("535 5.7.8 Authentication failed")
                    return False

            await self._send_line("235 2.7.0 Authentication successful")
            self.authenticated = True

            # Signal binary mode - client sends special marker
            line = await self._read_line()
            if line == "BINARY":
                await self._send_line("299 Binary mode activated")
                self.binary_mode = True
                return True

            return False

        except Exception as e:
            logger.error(f"Handshake error: {e}")
            return False

    async def _upgrade_tls(self):
        """Upgrade connection to TLS."""
        transport = self.writer.transport
        protocol = self.writer._protocol
        loop = asyncio.get_event_loop()

        new_transport = await loop.start_tls(
            transport, protocol, self.ssl_context, server_side=True
        )

        self.writer._transport = new_transport
        self.reader._transport = new_transport
        logger.debug(f"TLS established: {self.peer_str}")

    async def _send_line(self, line: str):
        """Send SMTP line."""
        self.writer.write(f"{line}\r\n".encode())
        await self.writer.drain()

    async def _read_line(self) -> Optional[str]:
        """Read SMTP line."""
        try:
            data = await asyncio.wait_for(self.reader.readline(), timeout=60.0)
            if not data:
                return None
            return data.decode('utf-8', errors='replace').strip()
        except:
            return None

    async def _binary_mode(self):
        """Handle binary streaming mode - this is FAST."""
        buffer = b''

        while True:
            # Read data
            try:
                chunk = await asyncio.wait_for(self.reader.read(65536), timeout=60.0)
                if not chunk:
                    self._log(logging.DEBUG, "Connection closed by client")
                    break
                buffer += chunk
            except asyncio.TimeoutError:
                # Check if connection is still alive
                if self.writer.is_closing():
                    break
                continue
            except (ConnectionResetError, BrokenPipeError, OSError) as e:
                self._log(logging.DEBUG, f"Connection error: {e}")
                break

            # Process complete frames
            while len(buffer) >= FRAME_HEADER_SIZE:
                header = parse_frame_header(buffer)
                if not header:
                    break

                frame_type, channel_id, payload_len = header
                total_len = FRAME_HEADER_SIZE + payload_len

                if len(buffer) < total_len:
                    break

                payload = buffer[FRAME_HEADER_SIZE:total_len]
                buffer = buffer[total_len:]

                await self._handle_frame(frame_type, channel_id, payload)

    async def _handle_frame(self, frame_type: int, channel_id: int, payload: bytes):
        """Handle a binary frame."""
        if frame_type == FRAME_CONNECT:
            await self._handle_connect(channel_id, payload)
        elif frame_type == FRAME_DATA:
            await self._handle_data(channel_id, payload)
        elif frame_type == FRAME_CLOSE:
            await self._handle_close(channel_id)
        elif frame_type == FRAME_UDP_ASSOC:
            await self._handle_udp_assoc(channel_id)
        elif frame_type == FRAME_UDP:
            await self._handle_udp(channel_id, payload)

    async def _handle_connect(self, channel_id: int, payload: bytes):
        """Handle CONNECT request."""
        try:
            # Parse: host_len(1) + host + port(2)
            host_len = payload[0]
            host = payload[1:1+host_len].decode('utf-8')
            port = struct.unpack('>H', payload[1+host_len:3+host_len])[0]
        except Exception as e:
            logger.error(f"Handle connect error: {e}")
            await self._send_frame(FRAME_CONNECT_FAIL, channel_id)
            return

        logger.info(f"CONNECT ch={channel_id} -> {host}:{port}")

        # Duplicate id (the client reused it after a lost/stale CLOSE): close
        # the old channel first, otherwise its reader task keeps sending DATA
        # with this id and two connections get interleaved on the client.
        old = self.channels.get(channel_id)
        if old:
            logger.warning(
                f"CONNECT ch={channel_id}: duplicate id, closing stale channel"
            )
            await self._close_channel(old)

        # Register BEFORE connecting, so a CLOSE that races the connect (the
        # client's connect timeout is shorter than ours) is honored instead of
        # leaking a live destination connection on success.
        channel = Channel(channel_id=channel_id, host=host, port=port)
        self.channels[channel_id] = channel

        try:
            if host == DNS_SENTINEL:
                # Client asked us to resolve. Dial our own nameservers over TCP
                # and let the DNS-over-TCP bytes flow through this channel.
                reader = writer = None
                last_err = "no nameservers configured"
                for ns in system_resolvers():
                    try:
                        reader, writer = await asyncio.wait_for(
                            asyncio.open_connection(ns, 53), timeout=5.0
                        )
                        break
                    except Exception as e:
                        last_err = f"{ns}: {e}"
                        reader = writer = None
                if writer is None:
                    raise OSError(f"server DNS unavailable ({last_err})")
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port),
                    timeout=30.0
                )
        except Exception as e:
            logger.error(f"Connect failed: {e}")
            if self.channels.get(channel_id) is channel:
                self.channels.pop(channel_id, None)
            await self._send_frame(FRAME_CONNECT_FAIL, channel_id, str(e).encode()[:100])
            return

        # Closed by the client while we were connecting: drop the result.
        if self.channels.get(channel_id) is not channel:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return

        channel.reader = reader
        channel.writer = writer
        channel.connected = True
        # Start reading from destination
        asyncio.create_task(self._channel_reader(channel))
        # And draining client->destination frames off the session loop
        channel.out_queue = asyncio.Queue(maxsize=128)
        channel.pump_task = asyncio.create_task(self._dest_pump(channel))

        # Send success
        await self._send_frame(FRAME_CONNECT_OK, channel_id)
        logger.info(f"CONNECTED ch={channel_id}")

    async def _dest_pump(self, channel: Channel):
        """
        Drain client->destination frames queued by _handle_data. Runs as its
        own task so a stalled destination only parks this pump — never the
        shared session read loop.
        """
        cid = channel.channel_id
        broken = False
        try:
            while True:
                data = await channel.out_queue.get()
                channel.writer.write(data)
                await channel.writer.drain()
        except asyncio.CancelledError:
            return  # _close_channel owns the rest
        except Exception:
            broken = True
        channel.connected = False
        self.channels.pop(cid, None)
        if channel.writer:
            try:
                channel.writer.close()
                await channel.writer.wait_closed()
            except Exception:
                pass
        if broken:
            await self._send_frame(FRAME_CLOSE, cid)

    async def _handle_data(self, channel_id: int, payload: bytes):
        """Forward data to destination (via the channel pump)."""
        channel = self.channels.get(channel_id)
        if channel and channel.connected and channel.out_queue is not None:
            try:
                channel.out_queue.put_nowait(payload)
            except asyncio.QueueFull:
                # Destination hopelessly stalled: kill this channel instead of
                # freezing the whole session (head-of-line block).
                await self._send_frame(FRAME_CLOSE, channel_id)
                await self._close_channel(channel)

    async def _handle_close(self, channel_id: int):
        """Close channel."""
        channel = self.channels.get(channel_id)
        if channel:
            await self._close_channel(channel)
        assoc = self.udp_assoc.pop(channel_id, None)
        if assoc:
            assoc.close()

    async def _handle_udp_assoc(self, channel_id: int):
        """Register a UDP association for this channel."""
        if channel_id not in self.udp_assoc:
            self.udp_assoc[channel_id] = UdpServerAssoc(self, channel_id)
            logger.info(f"UDP ASSOC ch={channel_id}")
            if self._udp_reaper is None:
                self._udp_reaper = asyncio.create_task(self._reap_udp())

    async def _handle_udp(self, channel_id: int, payload: bytes):
        """Send one datagram from the client out to its destination."""
        assoc = self.udp_assoc.get(channel_id)
        if not assoc or len(payload) < 4:
            return
        atyp = payload[0]
        idx = 1
        try:
            if atyp == ATYP_IPV4:
                ip = socket.inet_ntoa(payload[idx:idx + 4]); idx += 4
                family = socket.AF_INET
            elif atyp == ATYP_IPV6:
                ip = socket.inet_ntop(socket.AF_INET6, payload[idx:idx + 16])
                idx += 16
                family = socket.AF_INET6
            elif atyp == ATYP_DOMAIN:
                ln = payload[idx]; idx += 1
                host = payload[idx:idx + ln].decode(); idx += ln
                port = struct.unpack(">H", payload[idx:idx + 2])[0]; idx += 2
                data = payload[idx:]
                loop = asyncio.get_event_loop()
                infos = await loop.getaddrinfo(host, port,
                                               type=socket.SOCK_DGRAM)
                if not infos:
                    return
                family = infos[0][0]
                sockaddr = infos[0][4]
                await assoc.sendto(family, data, sockaddr)
                return
            else:
                return
            port = struct.unpack(">H", payload[idx:idx + 2])[0]; idx += 2
        except Exception:
            return
        data = payload[idx:]
        try:
            await assoc.sendto(family, data, (ip, port))
        except Exception as e:
            logger.debug(f"UDP sendto failed ch={channel_id}: {e}")

    async def _reap_udp(self):
        """Drop UDP associations idle longer than the timeout."""
        try:
            while True:
                await asyncio.sleep(15)
                now = time.monotonic()
                stale = [cid for cid, a in self.udp_assoc.items()
                         if now - a.last_activity > UDP_ASSOC_IDLE_TIMEOUT]
                for cid in stale:
                    assoc = self.udp_assoc.pop(cid, None)
                    if assoc:
                        assoc.close()
                        logger.debug(f"UDP assoc ch={cid} idle-closed")
        except asyncio.CancelledError:
            pass

    async def _channel_reader(self, channel: Channel):
        """Read from destination and send to client."""
        try:
            while channel.connected:
                data = await asyncio.wait_for(
                    channel.reader.read(32768),
                    timeout=300.0
                )
                if not data:
                    break

                await self._send_frame(FRAME_DATA, channel.channel_id, data)

        except asyncio.TimeoutError:
            pass
        except Exception as e:
            logger.debug(f"Channel reader error: {e}")
        finally:
            if channel.connected:
                await self._send_frame(FRAME_CLOSE, channel.channel_id)
                await self._close_channel(channel)

    async def _send_frame(self, frame_type: int, channel_id: int, payload: bytes = b''):
        """Send binary frame to client."""
        if self.writer.is_closing():
            return
        try:
            async with self.write_lock:
                frame = make_frame(frame_type, channel_id, payload)
                self.writer.write(frame)
                await self.writer.drain()
        except (ConnectionResetError, BrokenPipeError, OSError):
            pass

    async def _close_channel(self, channel: Channel):
        """
        Close a channel and drop it from the session. The identity check makes
        this safe to call twice and for channels still mid-connect (no writer
        yet); the pump, if running, is cancelled first so it doesn't write
        into a closing socket.
        """
        if self.channels.get(channel.channel_id) is not channel:
            return
        channel.connected = False
        self.channels.pop(channel.channel_id, None)
        pump = channel.pump_task
        if pump is not None and not pump.done():
            pump.cancel()
            try:
                await pump
            except BaseException:
                pass
        if channel.writer:
            try:
                channel.writer.close()
                await channel.writer.wait_closed()
            except Exception:
                pass

    async def _cleanup(self):
        """Cleanup session."""
        if self._udp_reaper:
            self._udp_reaper.cancel()
            self._udp_reaper = None
        for assoc in list(self.udp_assoc.values()):
            assoc.close()
        self.udp_assoc.clear()
        for channel in list(self.channels.values()):
            await self._close_channel(channel)
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass


# ============================================================================
# Server
# ============================================================================

class TunnelServer:
    def __init__(self, config: ServerConfig, users: Dict[str, UserConfig], users_file: str):
        self.config = config
        self.users = users
        self.users_file = users_file
        self.users_mtime = self._get_users_mtime()
        self.ssl_context = self._create_ssl_context()

    def _create_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.config.cert_file, self.config.key_file)
        return ctx

    def _get_users_mtime(self) -> float:
        try:
            return os.path.getmtime(self.users_file)
        except OSError:
            return 0

    def _reload_users_if_changed(self):
        """Pick up users added/removed via smtp-tunnel-adduser/-deluser
        without requiring a service restart."""
        mtime = self._get_users_mtime()
        if mtime == self.users_mtime:
            return
        try:
            self.users = load_users(self.users_file)
            self.users_mtime = mtime
            logger.info(f"Users file changed, reloaded ({len(self.users)} users)")
        except Exception as e:
            logger.error(f"Failed to reload users file: {e}")

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self._reload_users_if_changed()
        session = TunnelSession(reader, writer, self.config, self.ssl_context, self.users)
        await session.run()

    async def start(self):
        server = await asyncio.start_server(
            self.handle_client,
            self.config.host,
            self.config.port
        )
        addr = server.sockets[0].getsockname()
        logger.info(f"SMTP Tunnel Server on {addr[0]}:{addr[1]}")
        logger.info(f"Hostname: {self.config.hostname}")
        logger.info(f"Users loaded: {len(self.users)}")

        async with server:
            await server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description='SMTP Tunnel Server')
    parser.add_argument('--config', '-c', default='config.yaml')
    parser.add_argument('--users', '-u', default=None, help='Users file (default: from config or users.yaml)')
    parser.add_argument('--debug', '-d', action='store_true')
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    try:
        config_data = load_config(args.config)
    except FileNotFoundError:
        config_data = {}

    server_conf = config_data.get('server', {})

    config = ServerConfig(
        host=server_conf.get('host', '0.0.0.0'),
        port=server_conf.get('port', 587),
        hostname=server_conf.get('hostname', 'mail.example.com'),
        cert_file=server_conf.get('cert_file', 'server.crt'),
        key_file=server_conf.get('key_file', 'server.key'),
        users_file=server_conf.get('users_file', 'users.yaml'),
        log_users=server_conf.get('log_users', True),
    )

    # Load users file (command line override or from config)
    users_file = args.users or config.users_file
    users = load_users(users_file)

    if not users:
        logger.error(f"No users configured! Please create {users_file}")
        logger.error("Use smtp-tunnel-adduser to add users")
        return 1

    if not os.path.exists(config.cert_file):
        logger.error(f"Certificate not found: {config.cert_file}")
        return 1

    server = TunnelServer(config, users, users_file)

    try:
        asyncio.run(server.start())
    except KeyboardInterrupt:
        logger.info("Server stopped")

    return 0


if __name__ == '__main__':
    exit(main())