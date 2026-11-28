import asyncio
import math
import os
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import yaml
from PySide6.QtCore import (
    QEasingCurve,
    QEvent,
    QEventLoop,
    QParallelAnimationGroup,
    QPoint,
    QPropertyAnimation,
    QRectF,
    Qt,
    QTimer,
    Signal,
)
from PySide6.QtGui import (
    QAction,
    QBrush,
    QColor,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from common import ClientConfig, TunnelCrypto, decode_connection_string, load_config
from proxy_modes import (
    TunManager,
    build_router,
    is_admin,
    relaunch_as_admin,
    split_engine_path,
)
from split_tunnel import SplitRule, SplitSettings

# Directory the app was launched from — the anchor for files that ship next to
# the executable (ca.crt, config.yaml), as opposed to the working directory,
# which a shortcut or the autostart entry can set to anything.
APP_DIR = os.path.dirname(os.path.abspath(sys.argv[0]))


def resolve_config_path(path: str) -> str:
    """
    Anchor config.yaml the same way resolve_ca_cert anchors the CA bundle.

    The config is normally the bare name "config.yaml" beside the executable,
    so resolving it against the CWD breaks the moment the app is started from
    a shortcut, from the autostart entry or after the folder is moved — and
    the failure is silent: _engine_loop falls back to the "localhost":587
    defaults instead of the configured server.

    A config already present in the CWD keeps winning, preserving the previous
    behaviour; otherwise the copy next to the executable is used, which is also
    where a missing config gets created.
    """
    if os.path.isabs(path):
        return path
    if os.path.exists(path):
        return os.path.abspath(path)
    return os.path.join(APP_DIR, path)


def resolve_ca_cert(path: Optional[str]) -> Optional[str]:
    """
    Locate the tunnel CA bundle regardless of the process's working directory.

    `ca_cert` in config.yaml is normally the bare name "ca.crt", and resolving
    it against the CWD breaks as soon as the app is started from a shortcut,
    from the autostart entry or from any other folder. A miss is not loud —
    _upgrade_tls silently falls back to an unverified connection — so look in
    every place the file legitimately ships in:

      1. as written (CWD-relative), preserving the previous behaviour,
      2. next to the executable / script, so a user-supplied CA wins,
      3. inside the PyInstaller bundle (sys._MEIPASS), where the spec puts it.

    Returns an absolute path, or None if the CA could not be found.
    """
    if not path:
        return None
    if os.path.isabs(path):
        return path if os.path.exists(path) else None

    candidates = [path, os.path.join(APP_DIR, path)]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, path))

    for candidate in candidates:
        if os.path.exists(candidate):
            return os.path.abspath(candidate)
    return None


# ============================================================================
# Binary Protocol Constants
# ============================================================================
FRAME_DATA = 0x01
FRAME_CONNECT = 0x02
FRAME_CONNECT_OK = 0x03
FRAME_CONNECT_FAIL = 0x04
FRAME_CLOSE = 0x05
FRAME_UDP_ASSOC = 0x06  # client->server: this channel_id is a UDP association
FRAME_UDP = 0x07        # both ways: one datagram; payload = atyp+addr+port+data
FRAME_HEADER_SIZE = 5

# Drop UDP/443 (QUIC) datagrams at the relay — silently, without failing the
# association — so the browser's QUIC handshake times out and it falls back to
# HTTP/2-over-TCP. Closing the control connection here used to surface an
# immediate UDP failure -> ERR_QUIC_PROTOCOL_ERROR with no fallback.
# Independent of the OS firewall (which may be disabled).
# See UdpAssociation.on_client_datagram.
BLOCK_QUIC_UDP = True


def make_frame(frame_type: int, channel_id: int, payload: bytes = b"") -> bytes:
    return struct.pack(">BHH", frame_type, channel_id, len(payload)) + payload


def make_connect_payload(host: str, port: int) -> bytes:
    host_bytes = host.encode("utf-8")
    return (
        struct.pack(">B", len(host_bytes))
        + host_bytes
        + struct.pack(">H", port)
    )


# ============================================================================
# SOCKS5 Data Structures
# ============================================================================
class SOCKS5:
    VERSION = 0x05
    AUTH_NONE = 0x00
    CMD_CONNECT = 0x01
    CMD_UDP_ASSOCIATE = 0x03
    ATYP_IPV4 = 0x01
    ATYP_DOMAIN = 0x03
    ATYP_IPV6 = 0x04
    REP_SUCCESS = 0x00
    REP_FAILURE = 0x01


@dataclass
class Channel:
    channel_id: int
    reader: Optional[asyncio.StreamReader] = None
    writer: Optional[asyncio.StreamWriter] = None
    host: str = ""
    port: int = 0
    connected: bool = False
    attached: bool = False            # local (browser) writer is wired up
    closed_pending: bool = False      # remote CLOSE arrived before attach
    inbound_buffer: bytearray = field(default_factory=bytearray)
    # Inbound pump (head-of-line fix): frames are queued and drained by a
    # per-channel task, so one slow local consumer can never park the shared
    # tunnel receiver loop.
    out_queue: Optional[asyncio.Queue] = None
    pump_task: Optional[asyncio.Task] = None


class UdpRelayProtocol(asyncio.DatagramProtocol):
    """Local UDP endpoint that tun2socks sends SOCKS-UDP datagrams to."""

    def __init__(self, assoc: "UdpAssociation"):
        self.assoc = assoc

    def datagram_received(self, data: bytes, addr):
        self.assoc.on_client_datagram(data, addr)


class UdpAssociation:
    """
    One SOCKS5 UDP ASSOCIATE. Bridges tun2socks' local UDP relay socket to a
    tunnel channel. Outbound datagrams carry a SOCKS-UDP header
    (RSV2 FRAG1 ATYP addr port data); the ATYP+addr+port+data slice is exactly
    the FRAME_UDP payload, so we forward it verbatim. Replies from the server
    arrive as FRAME_UDP and are wrapped back with a zero RSV/FRAG header.
    """

    def __init__(self, tunnel: "TunnelClient"):
        self.tunnel = tunnel
        self.channel_id: Optional[int] = None
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.client_addr = None  # tun2socks source to send replies back to

    def on_client_datagram(self, data: bytes, addr):
        if self.channel_id is None or len(data) < 4:
            return
        if data[2] != 0:  # FRAG: fragmentation not supported
            return
        atyp = data[3]
        idx = 4
        try:
            if atyp == SOCKS5.ATYP_IPV4:
                addr_end = idx + 4
            elif atyp == SOCKS5.ATYP_IPV6:
                addr_end = idx + 16
            elif atyp == SOCKS5.ATYP_DOMAIN:
                addr_end = idx + 1 + data[idx]
            else:
                return
            dst_port = struct.unpack(">H", data[addr_end:addr_end + 2])[0]
        except (IndexError, struct.error):
            return

        # QUIC over a TCP tunnel is pathological (TCP-over-TCP), so silently
        # drop UDP/443: the QUIC handshake then times out and the browser
        # falls back to HTTP/2 over TCP. The association must stay alive —
        # closing the control connection here surfaces as an immediate UDP
        # failure, which Chrome reports as ERR_QUIC_PROTOCOL_ERROR without
        # falling back.
        if BLOCK_QUIC_UDP and dst_port == 443:
            return

        self.client_addr = addr
        payload = data[3:]  # atyp+addr+port+data == FRAME_UDP payload
        if len(payload) > 65535:
            return
        task = asyncio.ensure_future(
            self.tunnel.send_frame(FRAME_UDP, self.channel_id, payload)
        )
        # Keep a reference until done — bare ensure_future tasks can otherwise
        # be garbage-collected before they run under heavy UDP load.
        self.tunnel._udp_tasks.add(task)
        task.add_done_callback(self.tunnel._udp_tasks.discard)

    def deliver_from_server(self, payload: bytes):
        # payload = atyp+addr+port(src)+data; wrap with RSV(2)+FRAG(1)=0.
        if self.transport and self.client_addr:
            try:
                self.transport.sendto(b"\x00\x00\x00" + payload, self.client_addr)
            except Exception:
                pass


# ============================================================================
# Tunnel Client
# ============================================================================
class TunnelClient:
    def __init__(self, config: ClientConfig, ca_cert: str = None, stats=None):
        self.config = config
        self.ca_cert = ca_cert
        self.stats = stats

        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.connected = False

        self.channels: Dict[int, Channel] = {}
        self.udp_assoc: Dict[int, "UdpAssociation"] = {}
        self._udp_tasks: set = set()
        self.next_channel_id = 1
        self.channel_lock = asyncio.Lock()

        self.connect_events: Dict[int, asyncio.Event] = {}
        self.connect_results: Dict[int, bool] = {}
        self.write_lock = asyncio.Lock()

    async def connect(self) -> bool:
        try:
            if self.stats:
                self.stats.emit_log(
                    None,
                    f"Подключение к {self.config.server_host}:{self.config.server_port}",
                    f"Connecting to {self.config.server_host}:{self.config.server_port}",
                )

            t0 = time.time()
            self.reader, self.writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self.config.server_host, self.config.server_port
                ),
                timeout=12.0,
            )
            # A silently dropped link (NAT/DPI/Wi-Fi switch, no RST) otherwise
            # stays half-open forever: reads just time out, connected stays
            # True and the engine loop never reconnects. Let the OS detect it.
            sock = self.writer.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                for opt, val in (("TCP_KEEPIDLE", 20), ("TCP_KEEPINTVL", 5), ("TCP_KEEPCNT", 3)):
                    if hasattr(socket, opt):
                        sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)

            if not await self._smtp_handshake():
                return False

            ping_ms = int((time.time() - t0) * 1000)
            self.connected = True
            if self.stats:
                self.stats.emit_log(
                    None,
                    f"Ping — {ping_ms} мс",
                    f"Ping — {ping_ms} ms",
                )
                self.stats.emit_log(
                    None, "Соединение установлено", "Connection established", is_success=True
                )
            return True
        except Exception as e:
            if self.stats:
                self.stats.emit_log(
                    None,
                    f"Ошибка: {e}",
                    f"Error: {e}",
                    is_error=True,
                )
            return False

    async def _smtp_handshake(self) -> bool:
        try:
            line = await self._read_line()
            if not line or not line.startswith("220"):
                return False

            await self._send_line("EHLO tunnel-client.local")
            if not await self._expect_250():
                return False

            await self._send_line("STARTTLS")
            line = await self._read_line()
            if not line or not line.startswith("220"):
                return False

            await self._upgrade_tls()

            await self._send_line("EHLO tunnel-client.local")
            if not await self._expect_250():
                return False

            timestamp = int(time.time())
            crypto = TunnelCrypto(self.config.secret, is_server=False)
            token = crypto.generate_auth_token(timestamp, self.config.username)

            await self._send_line(f"AUTH PLAIN {token}")
            line = await self._read_line()
            if not line or not line.startswith("235"):
                return False

            await self._send_line("BINARY")
            line = await self._read_line()
            if not line or not line.startswith("299"):
                return False

            if self.stats:
                self.stats.emit_log(
                    None,
                    "Бинарный режим активен",
                    "Binary mode active",
                    is_success=True
                )

            return True
        except Exception:
            return False

    async def _upgrade_tls(self):
        ssl_context = ssl.create_default_context()
        if self.ca_cert and os.path.exists(self.ca_cert):
            ssl_context.load_verify_locations(self.ca_cert)
        else:
            # No CA on disk: the server's self-signed cert can't be validated,
            # so verification is turned off to keep the tunnel usable. Say so —
            # this downgrade used to be completely silent.
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            if self.stats:
                self.stats.emit_log(
                    None,
                    "ca.crt не найден — TLS без проверки сертификата",
                    "ca.crt not found — TLS without certificate verification",
                    is_error=True,
                )

        transport = self.writer.transport
        protocol = self.writer._protocol
        loop = asyncio.get_running_loop()

        new_transport = await loop.start_tls(
            transport,
            protocol,
            ssl_context,
            server_hostname=self.config.server_host,
        )
        self.writer._transport = new_transport
        self.reader._transport = new_transport

    async def _send_line(self, line: str):
        self.writer.write(f"{line}\r\n".encode())
        await self.writer.drain()

    async def _read_line(self) -> Optional[str]:
        try:
            data = await asyncio.wait_for(self.reader.readline(), timeout=30.0)
            return (
                data.decode("utf-8", errors="replace").strip() if data else None
            )
        except Exception:
            return None

    async def _expect_250(self) -> bool:
        while True:
            line = await self._read_line()
            if not line:
                return False
            if line.startswith("250 "):
                return True
            if line.startswith("250-"):
                continue
            return False

    async def _receiver_loop(self):
        buffer = b""
        while self.connected:
            try:
                chunk = await asyncio.wait_for(
                    self.reader.read(65536), timeout=300.0
                )
                if not chunk:
                    break
                buffer += chunk

                while len(buffer) >= FRAME_HEADER_SIZE:
                    frame_type, channel_id, payload_len = struct.unpack(
                        ">BHH", buffer[:5]
                    )
                    total_len = FRAME_HEADER_SIZE + payload_len
                    if len(buffer) < total_len:
                        break

                    payload = buffer[FRAME_HEADER_SIZE:total_len]
                    buffer = buffer[total_len:]

                    if frame_type == FRAME_DATA and self.stats:
                        self.stats.add_download(len(payload))

                    await self._handle_frame(frame_type, channel_id, payload)
            except asyncio.TimeoutError:
                continue
            except Exception:
                break
        self.connected = False

    async def _handle_frame(
        self, frame_type: int, channel_id: int, payload: bytes
    ):
        if frame_type == FRAME_CONNECT_OK:
            if channel_id in self.connect_events:
                self.connect_results[channel_id] = True
                self.connect_events[channel_id].set()
        elif frame_type == FRAME_CONNECT_FAIL:
            if channel_id in self.connect_events:
                self.connect_results[channel_id] = False
                self.connect_events[channel_id].set()
        elif frame_type == FRAME_DATA:
            channel = self.channels.get(channel_id)
            if channel:
                if channel.pump_task is not None:
                    try:
                        channel.out_queue.put_nowait(payload)
                    except asyncio.QueueFull:
                        # Local consumer is hopelessly behind: kill this
                        # channel instead of letting it stall the whole tunnel.
                        await self._close_channel(channel, force=True)
                        await self.send_frame(FRAME_CLOSE, channel_id)
                else:
                    # Arrived after CONNECT_OK but before the SOCKS side wired
                    # up its writer. Buffer in order instead of dropping.
                    channel.inbound_buffer.extend(payload)
        elif frame_type == FRAME_CLOSE:
            channel = self.channels.get(channel_id)
            if channel:
                if channel.attached:
                    # Stop uploading from the local side; the pump flushes the
                    # queued inbound bytes first, then finalizes the channel.
                    channel.connected = False
                    try:
                        channel.out_queue.put_nowait(None)
                    except asyncio.QueueFull:
                        await self._close_channel(channel, force=True)
                else:
                    channel.closed_pending = True
            if channel_id in self.connect_events:
                # Server closed while the connect was still pending: unblock
                # the waiter instead of letting it sit out the full timeout.
                self.connect_results[channel_id] = False
                self.connect_events[channel_id].set()
        elif frame_type == FRAME_UDP:
            assoc = self.udp_assoc.get(channel_id)
            if assoc:
                assoc.deliver_from_server(payload)

    async def send_frame(
        self, frame_type: int, channel_id: int, payload: bytes = b""
    ):
        if not self.connected or not self.writer:
            return
        async with self.write_lock:
            try:
                frame = make_frame(frame_type, channel_id, payload)
                self.writer.write(frame)
                await self.writer.drain()
                if frame_type == FRAME_DATA and self.stats:
                    self.stats.add_upload(len(payload))
            except Exception:
                self.connected = False

    async def _alloc_channel_id(self) -> Optional[int]:
        """Allocate a free 16-bit channel id, wrapping around in-use ids."""
        async with self.channel_lock:
            for _ in range(65535):
                cid = self.next_channel_id
                self.next_channel_id = self.next_channel_id % 65535 + 1
                if cid not in self.channels and cid not in self.udp_assoc:
                    return cid
        return None  # extremely unlikely: 65535 channels live at once

    async def open_channel(self, host: str, port: int):
        """Open a tunnel channel. Returns the Channel on success, else None."""
        if not self.connected:
            return None
        channel_id = await self._alloc_channel_id()
        if channel_id is None:
            return None

        # Register the channel BEFORE sending CONNECT so that any DATA/CLOSE the
        # server sends immediately after CONNECT_OK is buffered on it rather
        # than dropped (the writer gets attached by the SOCKS handler shortly).
        channel = Channel(channel_id=channel_id, host=host, port=port)
        self.channels[channel_id] = channel

        event = asyncio.Event()
        self.connect_events[channel_id] = event
        self.connect_results[channel_id] = False

        try:
            payload = make_connect_payload(host, port)
            await self.send_frame(FRAME_CONNECT, channel_id, payload)
            await asyncio.wait_for(event.wait(), timeout=15.0)
            success = self.connect_results.get(channel_id, False)
        except Exception:
            success = False

        self.connect_events.pop(channel_id, None)
        self.connect_results.pop(channel_id, None)
        if not success:
            self.channels.pop(channel_id, None)
            # Our connect timeout is shorter than the server's, so it may
            # still be connecting (or may have connected after we gave up).
            # Tell it to drop the channel either way — otherwise it leaks
            # there and this channel_id can later be handed out again and
            # refer to two different connections on the two sides.
            await self.send_frame(FRAME_CLOSE, channel_id)
            return None
        return channel

    async def send_data(self, channel_id: int, data: bytes):
        await self.send_frame(FRAME_DATA, channel_id, data)

    async def open_udp_assoc(self, assoc: "UdpAssociation") -> Optional[int]:
        channel_id = await self._alloc_channel_id()
        if channel_id is None:
            return None
        self.udp_assoc[channel_id] = assoc
        await self.send_frame(FRAME_UDP_ASSOC, channel_id)
        return channel_id

    async def close_udp_assoc(self, channel_id: int):
        if self.udp_assoc.pop(channel_id, None) is not None:
            await self.send_frame(FRAME_CLOSE, channel_id)

    async def close_channel_remote(self, channel_id: int):
        await self.send_frame(FRAME_CLOSE, channel_id)

    async def _pump_loop(self, channel: Channel):
        """
        Deliver inbound frames to the local (SOCKS) socket. Runs as its own
        task so a slow local consumer parks only this pump — never the shared
        tunnel receiver loop. A None item is end-of-stream: everything queued
        before it is flushed in order, then the channel is finalized here.
        """
        cid = channel.channel_id
        broken = False
        try:
            while True:
                data = await channel.out_queue.get()
                if data is None:
                    break
                channel.writer.write(data)
                await channel.writer.drain()
        except asyncio.CancelledError:
            return  # hard teardown (_close_channel) owns the rest
        except Exception:
            broken = True
        channel.connected = False
        self.channels.pop(cid, None)
        if channel.writer:
            try:
                channel.writer.close()
                await asyncio.wait_for(channel.writer.wait_closed(), timeout=1.0)
            except Exception:
                pass
        if broken:
            await self.send_frame(FRAME_CLOSE, cid)

    async def _close_channel(self, channel: Channel, force: bool = False) -> bool:
        """
        Tear down a channel. Returns True if the local writer was closed here,
        False if a live pump was handed the final cleanup (it flushes queued
        inbound bytes first and closes the writer itself). force=True always
        tears down immediately (tunnel shutdown / dead consumer).
        """
        if self.channels.get(channel.channel_id) is not channel:
            return True  # already removed (e.g. by its own pump)
        channel.connected = False
        pump = channel.pump_task
        if pump is not None and not pump.done() and not force:
            try:
                channel.out_queue.put_nowait(None)
                return False  # pump flushes, then finalizes
            except asyncio.QueueFull:
                pass  # consumer hopelessly behind — hard teardown below
        if pump is not None and not pump.done():
            pump.cancel()
            try:
                await pump
            except BaseException:
                pass
        self.channels.pop(channel.channel_id, None)
        if channel.writer:
            try:
                channel.writer.close()
                await asyncio.wait_for(channel.writer.wait_closed(), timeout=1.0)
            except Exception:
                pass
        return True

    async def disconnect(self):
        self.connected = False
        for channel in list(self.channels.values()):
            await self._close_channel(channel, force=True)
        if self.writer:
            try:
                self.writer.close()
                await asyncio.wait_for(self.writer.wait_closed(), timeout=0.5)
            except Exception:
                pass
        self.reader = None
        self.writer = None
        self.channels.clear()


# ============================================================================
# SOCKS5 Server
# ============================================================================
class SOCKS5Server:
    def __init__(
        self,
        tunnel: TunnelClient,
        host: str = "127.0.0.1",
        port: int = 1080,
        stats=None,
    ):
        self.tunnel = tunnel
        self.host = host
        self.port = port
        self.stats = stats
        self.active_writers = set()

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ):
        self.active_writers.add(writer)
        channel = None
        try:
            if not self.tunnel or not self.tunnel.connected:
                writer.close()
                return

            # SOCKS framing is fixed-length: use readexactly, NOT read().
            # read(n) returns *up to* n bytes; a short read here misaligns the
            # parse and connects to the wrong host:port (garbage TLS -> SSL
            # errors), which surfaces under TUN where the SOCKS client segments
            # its writes differently than a browser on localhost.
            try:
                data = await reader.readexactly(2)
                if data[0] != SOCKS5.VERSION:
                    writer.close()
                    return

                nmethods = data[1]
                await reader.readexactly(nmethods)
                writer.write(bytes([SOCKS5.VERSION, SOCKS5.AUTH_NONE]))
                await writer.drain()

                data = await reader.readexactly(4)
                version, cmd, _, atyp = data

                if atyp == SOCKS5.ATYP_IPV4:
                    addr_data = await reader.readexactly(4)
                    host = socket.inet_ntoa(addr_data)
                elif atyp == SOCKS5.ATYP_DOMAIN:
                    length = (await reader.readexactly(1))[0]
                    host = (await reader.readexactly(length)).decode()
                elif atyp == SOCKS5.ATYP_IPV6:
                    addr_data = await reader.readexactly(16)
                    host = socket.inet_ntop(socket.AF_INET6, addr_data)
                else:
                    writer.close()
                    return

                port_data = await reader.readexactly(2)
                port = struct.unpack(">H", port_data)[0]
            except asyncio.IncompleteReadError:
                writer.close()
                return

            if cmd == SOCKS5.CMD_UDP_ASSOCIATE:
                # UDP relay: the parsed host:port is the client's advertised
                # source (usually 0.0.0.0:0) and is ignored per RFC1928.
                await self._handle_udp_associate(reader, writer)
                return
            if cmd != SOCKS5.CMD_CONNECT:
                writer.write(
                    bytes([SOCKS5.VERSION, 0x07, 0, 1, 0, 0, 0, 0, 0, 0])
                )
                await writer.drain()
                writer.close()
                return

            channel = await self.tunnel.open_channel(host, port)
            if channel:
                # DNS lookups are internal plumbing (the TUN-mode resolver
                # forwards every query over its own channel) — logging them
                # buries the connections the user actually cares about.
                if self.stats and port != 53:
                    self.stats.emit_log(
                        None,
                        f"{host}:{port}",
                        f"{host}:{port}",
                        is_success=True,
                    )
                channel.reader = reader
                channel.writer = writer
                # Bounded per-channel queue + pump: a slow local consumer
                # parks only this channel's pump, never the shared tunnel
                # receiver loop (head-of-line fix).
                channel.out_queue = asyncio.Queue(maxsize=128)
                channel.pump_task = asyncio.ensure_future(
                    self.tunnel._pump_loop(channel)
                )
                # 1) SOCKS success reply must precede any application bytes.
                #    Written directly — the pump cannot run before the next
                #    await, so ordering with the queued data is guaranteed.
                writer.write(
                    bytes(
                        [
                            SOCKS5.VERSION,
                            SOCKS5.REP_SUCCESS,
                            0,
                            1,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ]
                    )
                )
                # 2) Hand the pump everything the server sent before attach.
                if channel.inbound_buffer:
                    channel.out_queue.put_nowait(bytes(channel.inbound_buffer))
                    channel.inbound_buffer.clear()
                channel.attached = True
                channel.connected = True
                await writer.drain()
                if channel.closed_pending:
                    # Remote closed before attach: flush the queue, then end.
                    # connected=False skips the forward loop; the pump
                    # finalizes the channel.
                    channel.connected = False
                    try:
                        channel.out_queue.put_nowait(None)
                    except asyncio.QueueFull:
                        await self.tunnel._close_channel(channel, force=True)
                else:
                    await self._forward_loop(channel)
            else:
                if self.stats and port != 53:
                    self.stats.emit_log(
                        None,
                        f"Отказ: {host}:{port}",
                        f"Refused: {host}:{port}",
                        is_error=True,
                    )
                writer.write(
                    bytes(
                        [
                            SOCKS5.VERSION,
                            SOCKS5.REP_FAILURE,
                            0,
                            1,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ]
                    )
                )
                await writer.drain()
        except Exception:
            pass
        finally:
            if channel and self.tunnel:
                await self.tunnel.close_channel_remote(channel.channel_id)
                # False => a live pump took over final cleanup (it flushes
                # queued inbound bytes, then closes the writer); closing the
                # writer here would cut those bytes off.
                if await self.tunnel._close_channel(channel):
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:
                        pass
            else:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
            self.active_writers.discard(writer)

    async def _handle_udp_associate(self, reader, writer):
        """
        SOCKS5 UDP ASSOCIATE: stand up a local UDP relay, tell tun2socks where
        to send, bridge datagrams to a tunnel UDP channel, and keep the TCP
        control connection open for the association's lifetime.
        """
        loop = asyncio.get_event_loop()
        assoc = UdpAssociation(self.tunnel)
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: UdpRelayProtocol(assoc),
                local_addr=("127.0.0.1", 0),
            )
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            return
        assoc.transport = transport
        bnd_port = transport.get_extra_info("sockname")[1]

        channel_id = await self.tunnel.open_udp_assoc(assoc)
        if channel_id is None:
            try:
                transport.close()
                writer.close()
            except Exception:
                pass
            return
        assoc.channel_id = channel_id

        # Reply: success, BND.ADDR=127.0.0.1, BND.PORT=<relay port>.
        writer.write(
            bytes([SOCKS5.VERSION, SOCKS5.REP_SUCCESS, 0, SOCKS5.ATYP_IPV4])
            + socket.inet_aton("127.0.0.1")
            + struct.pack(">H", bnd_port)
        )
        await writer.drain()

        # The association lives as long as this TCP connection stays open.
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
        except Exception:
            pass
        finally:
            try:
                transport.close()
            except Exception:
                pass
            await self.tunnel.close_udp_assoc(channel_id)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            self.active_writers.discard(writer)

    async def _forward_loop(self, channel: Channel):
        try:
            while channel.connected and self.tunnel and self.tunnel.connected:
                try:
                    data = await asyncio.wait_for(
                        channel.reader.read(32768), timeout=0.1
                    )
                    if data:
                        await self.tunnel.send_data(channel.channel_id, data)
                    elif data == b"":
                        break
                except asyncio.TimeoutError:
                    continue
        except Exception:
            pass

    def close_all_clients(self):
        for w in list(self.active_writers):
            try:
                w.close()
            except Exception:
                pass
        self.active_writers.clear()


# ============================================================================
# Stats & Signal Bridge Hub
# ============================================================================
class TunnelStats:
    def __init__(self, signals):
        self.signals = signals
        self.lock = threading.Lock()
        self.down_bytes = 0
        self.up_bytes = 0
        self.session_down = 0
        self.session_up = 0
        self.start_time = 0
        self.is_active = False

    def start_session(self):
        with self.lock:
            self.session_down = 0
            self.session_up = 0
            self.down_bytes = 0
            self.up_bytes = 0
            self.start_time = time.time()
            self.is_active = True

    def stop_session(self):
        with self.lock:
            self.session_down = 0
            self.session_up = 0
            self.down_bytes = 0
            self.up_bytes = 0
            self.start_time = 0
            self.is_active = False

    def add_download(self, bytes_count: int):
        with self.lock:
            if self.is_active:
                self.down_bytes += bytes_count
                self.session_down += bytes_count

    def add_upload(self, bytes_count: int):
        with self.lock:
            if self.is_active:
                self.up_bytes += bytes_count
                self.session_up += bytes_count

    def tick_speed(self):
        with self.lock:
            if not self.is_active:
                return 0.0, 0.0, 0.0, 0, False
            rx_speed = self.down_bytes * 8
            tx_speed = self.up_bytes * 8
            self.down_bytes = 0
            self.up_bytes = 0
            total_session_mb = (self.session_down + self.session_up) / (1024 * 1024)
            duration = int(time.time() - self.start_time) if self.start_time else 0
        return rx_speed, tx_speed, total_session_mb, duration, True

    def emit_log(
        self,
        key: Optional[str],
        text_ru: str,
        text_en: str = None,
        is_error: bool = False,
        is_success: bool = False,
    ):
        t_str = time.strftime("%H:%M:%S")
        self.signals.log_added.emit(
            t_str, key, text_ru, text_en or text_ru, is_error, is_success
        )


class BridgeSignals(QWidget):
    status_changed = Signal(bool, str)
    speed_updated = Signal(float, float, float, int, bool)
    log_added = Signal(str, object, str, str, bool, bool)


# ============================================================================
# Background Async Engine Thread
# ============================================================================
class AsyncTunnelWorker(threading.Thread):
    def __init__(self, config_path: str, stats: TunnelStats, initial_active: bool = False):
        super().__init__(daemon=True)
        self.config_path = config_path
        self.stats = stats
        self.loop = None
        self.tunnel = None
        self.socks_server_obj = None
        self.asyncio_server = None
        self.router = None  # SystemProxyManager / TunManager, or None for socks
        self.running = True
        self.desired_state = initial_active
        self.current_connected = False
        self.interrupt_event = None

    def run(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.loop.set_exception_handler(self._loop_exception_handler)
        self.loop.run_until_complete(self._engine_loop())

    @staticmethod
    def _loop_exception_handler(loop, context):
        # A peer that resets the connection makes the proactor transport blow
        # up in _call_connection_lost (WinError 10054). It is cosmetic — the
        # socket is already dead — but it dumps a traceback on every reset.
        exc = context.get("exception")
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError)):
            return
        loop.default_exception_handler(context)

    def toggle_connection(self, enabled: bool):
        self.desired_state = enabled
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self._handle_manual_toggle)

    def _handle_manual_toggle(self):
        if not self.desired_state:
            if self.asyncio_server:
                self.asyncio_server.close()
            if self.socks_server_obj:
                self.socks_server_obj.close_all_clients()
            if self.tunnel:
                self.tunnel.connected = False
            if self.interrupt_event:
                self.interrupt_event.set()

    def reload_config(self, config_path: str):
        self.config_path = config_path
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self._handle_manual_toggle)

    def restart_connection(self):
        """Bounce the active session so config changes (e.g. mode) re-apply."""
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self._trigger_restart)

    def _trigger_restart(self):
        # Breaks the inner serve loop; the engine loop reconnects if still
        # desired, re-reading config and re-applying the routing mode.
        if self.interrupt_event:
            self.interrupt_event.set()

    async def _close_listener(self):
        """
        Shut the local SOCKS listener down without ever blocking forever.

        Server.wait_closed() only returns once every accepted connection has
        been detached from the server. On Windows a ConnectionResetError
        (WinError 10054) raised inside
        _ProactorBasePipeTransport._call_connection_lost aborts that detach,
        so the active-connection count never drops to zero and wait_closed()
        waits for a connection that is already gone. That froze the engine
        loop mid-teardown and left the UI toggle dead. Close the clients
        first, then bound the wait.
        """
        if self.socks_server_obj:
            self.socks_server_obj.close_all_clients()
        server = self.asyncio_server
        self.asyncio_server = None
        if server is None:
            return
        try:
            server.close()
            await asyncio.wait_for(server.wait_closed(), timeout=2.0)
        except Exception:
            pass

    async def _engine_loop(self):
        self.interrupt_event = asyncio.Event()

        while self.running:
            if not self.desired_state:
                if self.current_connected:
                    await self._close_listener()
                    if self.tunnel:
                        await self.tunnel.disconnect()
                    self.current_connected = False
                    self.stats.stop_session()
                    self.stats.signals.status_changed.emit(False, "")

                self.interrupt_event.clear()
                try:
                    await asyncio.wait_for(self.interrupt_event.wait(), timeout=0.3)
                except asyncio.TimeoutError:
                    pass
                continue

            self.interrupt_event.clear()

            try:
                config_data = load_config(self.config_path)
            except Exception:
                config_data = {}

            client_conf = config_data.get("client", {})
            mode = client_conf.get("mode", "socks")
            split_settings = SplitSettings()
            invalid_split_settings = False
            if mode == "tunnel":
                try:
                    split_settings = SplitSettings.parse(client_conf.get("split_tunnel"))
                except ValueError:
                    invalid_split_settings = True
            config = ClientConfig(
                server_host=client_conf.get("server_host", "localhost"),
                server_port=client_conf.get("server_port", 587),
                socks_port=client_conf.get("socks_port", 1080),
                socks_host=client_conf.get("socks_host", "127.0.0.1"),
                username=client_conf.get("username", ""),
                secret=client_conf.get("secret", ""),
                mode=mode,
                split_tunnel=split_settings,
            )
            ca_cert = resolve_ca_cert(client_conf.get("ca_cert"))

            self.tunnel = TunnelClient(config, ca_cert, self.stats)
            connect_task = asyncio.create_task(self.tunnel.connect())
            interrupt_wait = asyncio.create_task(self.interrupt_event.wait())

            done, pending = await asyncio.wait(
                [connect_task, interrupt_wait], return_when=asyncio.FIRST_COMPLETED
            )

            for p in pending:
                p.cancel()

            if self.interrupt_event.is_set() or not self.desired_state:
                if self.tunnel:
                    await self.tunnel.disconnect()
                continue

            success = connect_task.result() if connect_task in done else False
            if not success:
                self.stats.signals.status_changed.emit(False, "")
                if self.tunnel:
                    await self.tunnel.disconnect()
                try:
                    await asyncio.wait_for(self.interrupt_event.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    pass
                continue

            self.current_connected = True
            self.stats.start_session()
            self.stats.signals.status_changed.emit(True, "")

            receiver_task = asyncio.create_task(self.tunnel._receiver_loop())
            self.socks_server_obj = SOCKS5Server(
                self.tunnel, config.socks_host, config.socks_port, self.stats
            )

            try:
                self.asyncio_server = await asyncio.start_server(
                    self.socks_server_obj.handle_client,
                    self.socks_server_obj.host,
                    self.socks_server_obj.port,
                    reuse_address=True,
                )

                # Global / TUN routing sits on top of the local SOCKS listener.
                if invalid_split_settings:
                    self.stats.emit_log(
                        None, "Неверные правила Split tunelling. TUN не запущен.",
                        "Invalid split tunnel rules. TUN did not start.", is_error=True,
                    )
                else:
                    peer = self.tunnel.writer.get_extra_info("peername")
                    self.router = build_router(config.mode, config, self.stats,
                                               server_ip=peer[0] if peer else None)
                if self.router:
                    self.router.apply()

                # NB: no `async with self.asyncio_server` here — its
                # __aexit__ awaits wait_closed(), which can hang forever (see
                # _close_listener). Teardown happens in the finally instead.
                while (
                    self.tunnel.connected
                    and self.desired_state
                    and not receiver_task.done()
                    and not self.interrupt_event.is_set()
                ):
                    if config.split_tunnel.enabled and self.router:
                        self.router.check_running()
                    try:
                        await asyncio.wait_for(
                            self.interrupt_event.wait(), timeout=0.3
                        )
                        if self.interrupt_event.is_set():
                            break
                    except asyncio.TimeoutError:
                        pass
            except Exception:
                pass
            finally:
                if self.router:
                    self.router.revert()
                    self.router = None
                receiver_task.cancel()
                await self._close_listener()
                if self.tunnel:
                    await self.tunnel.disconnect()
                self.current_connected = False
                self.stats.stop_session()
                self.stats.signals.status_changed.emit(False, "")


# ============================================================================
# Audio Capture (equalizer easter egg)
# ============================================================================
class AudioSpectrumSource:
    """Turns whatever is playing into normalised per-band levels.

    Two capture backends, tried in order:

    1. soundcard — real loopback: WASAPI on Windows, PulseAudio monitor
       sources on Linux. This is the only way to get *system* audio in
       process. PortAudio has no loopback flag at all: sounddevice's
       WasapiSettings only exposes exclusive / auto_convert /
       explicit_sample_format, so the old code could never have captured
       playback and always fell through to a microphone.
    2. sounddevice — ordinary input devices. A virtual cable or "Stereo Mix"
       carries the output mix; anything else is a microphone, which still
       moves the bars but listens to the room, not to the track.

    Both libraries are optional. If neither is importable, start() says so and
    the caller falls back to a decorative demo animation.
    """

    LOW_HZ = 40.0
    HIGH_HZ = 14000.0
    FLOOR_DB = -72.0
    CEIL_DB = -12.0
    RATES = (48000.0, 44100.0)

    # Inputs that already carry a copy of the output mix: worth trying before
    # any real microphone.
    MIX_HINTS = (
        "loopback",
        "stereo mix",
        "стерео микшер",
        "what u hear",
        "wave out",
        "monitor of",
        "blackhole",
        "soundflower",
        "vb-audio",
        "virtual audio cable",
        "virtual cable",
        "cable output",
    )

    # MME/DirectSound aliases that just forward to the default device. They
    # open fine but hide which hardware is actually behind them.
    ALIAS_HINTS = (
        "sound mapper",
        "первичный драйвер",
        "первичный звуковой",
    )

    def __init__(self, bands: int = 28, block: int = 1024, preferred: str = ""):
        self.bands = bands
        self.block = block
        self.preferred = (preferred or "").strip()
        self.mode = "off"  # "loopback" | "input" | "off"
        self.device_name = ""
        self.last_error = ""
        self.attempts: List[str] = []
        self._open_errors: List[str] = []
        self._np = None
        self._sd = None
        self._stream = None          # sounddevice stream
        self._sc_recorder = None     # soundcard recorder (context manager)
        self._sc_thread = None
        self._sc_stop = None
        self._backend_found = False
        self._window = None
        self._edges: List[Tuple[int, int]] = []
        self._lock = threading.Lock()
        self._levels = [0.0] * bands

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> Tuple[bool, str]:
        """Returns (ok, reason). reason is the capture mode, or why it failed."""
        self.attempts = []
        self._open_errors = []
        self.last_error = ""
        self._backend_found = False

        try:
            import numpy as np
        except Exception as exc:
            self.last_error = f"numpy: {exc}"
            return False, "deps"
        self._np = np

        if self._start_soundcard():
            return True, self.mode
        if self._start_sounddevice():
            return True, self.mode

        self._np = None
        # A failed open tells the user far more than "library not installed",
        # so report that first when both kinds of note are present.
        self.last_error = next(
            iter(self._open_errors + self.attempts), "no capture devices found"
        )
        # The window's log strip is narrow, so the full list goes to stderr.
        print("[equalizer] capture unavailable:", file=sys.stderr)
        for line in list(dict.fromkeys(self.attempts))[:12]:
            print("  -", line, file=sys.stderr)
        return False, "device" if self._backend_found else "deps"

    def stop(self):
        if self._sc_stop is not None:
            self._sc_stop.set()
        thread, self._sc_thread = self._sc_thread, None
        if thread is not None:
            # The reader thread owns the recorder and closes it on the way out.
            # WASAPI loopback can park inside record() during total silence, so
            # don't wait forever; the thread is a daemon and will not outlive
            # the process.
            thread.join(timeout=1.0)
        self._sc_recorder = None
        self._sc_stop = None

        stream, self._stream = self._stream, None
        if stream is not None:
            try:
                stream.stop()
                stream.close()
            except Exception:
                pass

        with self._lock:
            self._levels = [0.0] * self.bands
        self.mode = "off"

    def levels(self) -> List[float]:
        with self._lock:
            return list(self._levels)

    # -- backend 1: soundcard (true loopback) ------------------------------
    def _start_soundcard(self) -> bool:
        try:
            import soundcard as sc
        except Exception as exc:
            self.attempts.append(f"soundcard not usable: {exc}")
            return False
        self._backend_found = True

        for label, mic, rate in self._soundcard_candidates(sc):
            try:
                # Windows/WASAPI records garbage when a single channel is
                # requested and may ignore blocksize unless it is comfortably
                # larger than the frames pulled per call — hence channels=None
                # and a 4x blocksize.
                recorder = mic.recorder(
                    samplerate=rate, channels=None, blocksize=self.block * 4
                )
                recorder.__enter__()
            except Exception as exc:
                message = f"soundcard {label} @ {int(rate)} Hz: {exc}"
                self.attempts.append(message)
                self._open_errors.append(message)
                continue

            self._prepare(float(rate))
            self._sc_recorder = recorder
            self._sc_stop = threading.Event()
            self._sc_thread = threading.Thread(
                target=self._soundcard_loop, daemon=True
            )
            self._sc_thread.start()
            self.mode = "loopback"
            self.device_name = label
            return True
        return False

    def _soundcard_candidates(self, sc):
        try:
            mics = sc.all_microphones(include_loopback=True)
        except Exception as exc:
            self.attempts.append(f"soundcard enumeration failed: {exc}")
            return

        # isloopback is the documented property; fall back to set difference if
        # a backend does not provide it.
        try:
            plain = {m.name for m in sc.all_microphones(include_loopback=False)}
        except Exception:
            plain = set()

        loopbacks = []
        for mic in mics:
            try:
                is_loop = bool(getattr(mic, "isloopback", mic.name not in plain))
            except Exception:
                is_loop = mic.name not in plain
            if is_loop:
                loopbacks.append(mic)

        if not loopbacks:
            self.attempts.append("soundcard: no loopback devices reported")
            return

        try:
            default_name = (sc.default_speaker().name or "").lower()
        except Exception:
            default_name = ""

        wanted = self.preferred.lower()

        def rank(mic):
            name = (mic.name or "").lower()
            if wanted and wanted in name:
                return 0
            if default_name and (default_name in name or name in default_name):
                return 1
            return 2

        for mic in sorted(loopbacks, key=rank):
            for rate in self.RATES:
                yield f"{mic.name} (loopback)", mic, rate

    def _soundcard_loop(self):
        recorder = self._sc_recorder
        stop = self._sc_stop
        try:
            while stop is not None and not stop.is_set():
                data = recorder.record(numframes=self.block)
                if data is None or len(data) == 0:
                    # Normal: WASAPI hands back empty blocks between buffers.
                    continue
                self._analyse(data)
        except Exception as exc:
            self.last_error = f"capture stopped: {exc}"
        finally:
            try:
                recorder.__exit__(None, None, None)
            except Exception:
                pass

    # -- backend 2: sounddevice (input devices) ----------------------------
    def _start_sounddevice(self) -> bool:
        try:
            import sounddevice as sd
        except Exception as exc:
            self.attempts.append(f"sounddevice not usable: {exc}")
            return False
        self._backend_found = True
        self._sd = sd

        try:
            candidates = list(self._sounddevice_candidates(sd))
        except Exception as exc:
            self.attempts.append(f"sounddevice enumeration failed: {exc}")
            candidates = []

        for label, device, channels, samplerate in candidates:
            variants = []
            for ch in (channels, 1):
                for sr in (samplerate, None):
                    if (ch, sr) not in variants:
                        variants.append((ch, sr))

            for ch, sr in variants:
                try:
                    stream = sd.InputStream(
                        device=device,
                        channels=ch,
                        samplerate=sr,
                        blocksize=self.block,
                        dtype="float32",
                        callback=self._on_audio,
                    )
                    stream.start()
                except Exception as exc:
                    rate = f"{int(sr)} Hz" if sr else "default rate"
                    message = f"{label} [{ch}ch, {rate}]: {exc}"
                    self.attempts.append(message)
                    self._open_errors.append(message)
                    continue

                self._stream = stream
                self._prepare(float(stream.samplerate))
                self.mode = "input"
                self.device_name = label
                return True
        return False

    def _sounddevice_candidates(self, sd):
        """Yield (label, device_index, channels, samplerate), best first."""
        devices = sd.query_devices()
        hostapis = sd.query_hostapis()

        default_in = sd.default.device
        default_in = (
            default_in[0] if isinstance(default_in, (list, tuple)) else default_in
        )
        wanted = self.preferred.lower()

        def rank(index):
            name = (devices[index]["name"] or "").lower()
            api = (hostapis[devices[index]["hostapi"]].get("name") or "").lower()
            # WASAPI first within each tier: lower latency and real device
            # names rather than MME's truncated aliases.
            api_bonus = 0 if "wasapi" in api else 1
            if wanted and wanted in name:
                return (0, api_bonus, index)
            if any(hint in name for hint in self.MIX_HINTS):
                return (1, api_bonus, index)
            if any(hint in name for hint in self.ALIAS_HINTS):
                # Aliases work but hide the real device; keep them last.
                return (4, api_bonus, index)
            if index == default_in:
                return (2, api_bonus, index)
            return (3, api_bonus, index)

        inputs = [i for i, d in enumerate(devices) if d["max_input_channels"] > 0]
        for index in sorted(inputs, key=rank):
            info = devices[index]
            channels = min(2, int(info["max_input_channels"]))
            if channels < 1:
                continue
            api = hostapis[info["hostapi"]].get("name", "?")
            yield (
                f"{info['name']} ({api})",
                index,
                channels,
                float(info["default_samplerate"]) or None,
            )

    def _on_audio(self, indata, frames, time_info, status):
        self._analyse(indata)

    # -- analysis ----------------------------------------------------------
    def is_microphone(self) -> bool:
        """True when the bars follow a room mic rather than the output mix."""
        if self.mode != "input":
            return False
        name = self.device_name.lower()
        return not any(hint in name for hint in self.MIX_HINTS)

    def _prepare(self, samplerate: float):
        """Pre-compute the analysis window and log-spaced band edges."""
        np = self._np
        self._window = np.hanning(self.block).astype("float32")
        bin_count = self.block // 2 + 1
        high = min(self.HIGH_HZ, samplerate * 0.45)
        ratio = (high / self.LOW_HZ) ** (1.0 / self.bands)

        edges = []
        freq = self.LOW_HZ
        for _ in range(self.bands):
            upper = freq * ratio
            lo = int(freq * self.block / samplerate)
            hi = max(lo + 1, int(upper * self.block / samplerate))
            edges.append((min(lo, bin_count - 1), min(hi, bin_count)))
            freq = upper
        self._edges = edges

    def _analyse(self, block):
        # Called from the PortAudio callback thread or the soundcard reader
        # thread: never touch Qt here, just stash the numbers behind the lock.
        np = self._np
        if np is None or not self._edges:
            return
        try:
            samples = block.mean(axis=1) if block.ndim > 1 else block.reshape(-1)
            if samples.shape[0] < self.block:
                samples = np.pad(samples, (0, self.block - samples.shape[0]))
            spectrum = np.abs(np.fft.rfft(samples[: self.block] * self._window))
            spectrum /= self.block / 2.0

            levels = []
            for lo, hi in self._edges:
                segment = spectrum[lo:hi]
                peak = float(segment.max()) if segment.size else 0.0
                db = 20.0 * math.log10(peak + 1e-9)
                norm = (db - self.FLOOR_DB) / (self.CEIL_DB - self.FLOOR_DB)
                levels.append(min(1.0, max(0.0, norm)))

            with self._lock:
                self._levels = levels
        except Exception:
            pass


# ============================================================================
# Full Window Width Traffic Activity Track
# ============================================================================
class TrafficActivityTrack(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(30)
        self.num_bars = 28
        self.rx_levels = [0.0] * self.num_bars
        self.tx_levels = [0.0] * self.num_bars
        self.is_connected = False

        # Equalizer easter egg (see TunnelDashboard.toggle_equalizer)
        self.eq_active = False
        self.eq_levels = [0.0] * self.num_bars
        self.eq_peaks = [0.0] * self.num_bars

    # Envelope shaping. Attack is near-instant so transients land on the frame
    # they happen; release is slow enough for the eye to follow the decay.
    EQ_ATTACK = 0.72
    EQ_RELEASE = 0.24
    # Peak caps start down as soon as the bar leaves them and slide at a
    # steady rate: in motion this tracks the music better than a hold-then-drop.
    EQ_PEAK_FALL = 0.025  # full scale in ~1.3 s at 30 fps
    # Expansion curve: pushes the quiet middle of a track down and lets the
    # loud parts run to the ceiling, so the bars have somewhere to jump to.
    EQ_GAMMA = 1.7
    EQ_GAIN = 1.45

    def set_equalizer(self, enabled: bool):
        self.eq_active = enabled
        self.eq_levels = [0.0] * self.num_bars
        self.eq_peaks = [0.0] * self.num_bars
        self.update()

    def push_spectrum(self, levels: List[float]):
        """One frame of band levels: fast attack, quick release, sliding caps."""
        if not self.eq_active:
            return
        for i in range(self.num_bars):
            raw = levels[i] if i < len(levels) else 0.0
            target = min(1.0, (raw**self.EQ_GAMMA) * self.EQ_GAIN)

            current = self.eq_levels[i]
            rate = self.EQ_ATTACK if target > current else self.EQ_RELEASE
            current += (target - current) * rate
            self.eq_levels[i] = current

            self.eq_peaks[i] = max(current, self.eq_peaks[i] - self.EQ_PEAK_FALL)
        self.update()

    def set_data(self, rx_norm: float, tx_norm: float, is_connected: bool):
        self.is_connected = is_connected
        if is_connected:
            self.rx_levels.pop(0)
            self.rx_levels.append(rx_norm if rx_norm > 0.001 else 0.0)

            self.tx_levels.pop(0)
            self.tx_levels.append(tx_norm if tx_norm > 0.001 else 0.0)
        else:
            self.rx_levels = [0.0] * self.num_bars
            self.tx_levels = [0.0] * self.num_bars
        # While the equalizer is on it owns the strip; the traffic history still
        # rolls underneath so switching back shows real data, not a blank track.
        if not self.eq_active:
            self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        if self.eq_active:
            self._paint_equalizer(painter)
            return

        w = self.width()
        h = self.height()
        base_y = h - 2.0

        gap = 2.0
        bar_w = (w - (self.num_bars - 1) * gap) / self.num_bars

        for i in range(self.num_bars):
            rx_val = self.rx_levels[i]
            tx_val = self.tx_levels[i]
            bx = i * (bar_w + gap)

            if self.is_connected and (rx_val > 0.0 or tx_val > 0.0):
                if rx_val > 0.0:
                    rx_h = max(2.0, rx_val * (h - 2.0))
                    rect_rx = QRectF(bx, h - rx_h, bar_w, rx_h)
                    path_rx = QPainterPath()
                    path_rx.addRoundedRect(rect_rx, 1.0, 1.0)
                    painter.fillPath(path_rx, QColor("#2F6FD0"))

                if tx_val > 0.0:
                    tx_h = max(2.0, tx_val * (h - 2.0))
                    rect_tx = QRectF(bx, h - tx_h, bar_w, tx_h)
                    path_tx = QPainterPath()
                    path_tx.addRoundedRect(rect_tx, 1.0, 1.0)
                    painter.fillPath(path_tx, QColor("#6E798B"))
            else:
                dash_rect = QRectF(bx, base_y, bar_w, 2.0)
                path_dash = QPainterPath()
                path_dash.addRoundedRect(dash_rect, 1.0, 1.0)
                painter.fillPath(path_dash, QColor("#242B37"))

    def _paint_equalizer(self, painter: QPainter):
        w = self.width()
        h = self.height()
        span = h - 2.0
        gap = 2.0
        bar_w = (w - (self.num_bars - 1) * gap) / self.num_bars

        gradient = QLinearGradient(0.0, h, 0.0, 0.0)
        gradient.setColorAt(0.0, QColor("#2F6FD0"))
        gradient.setColorAt(0.55, QColor("#5AA6F0"))
        gradient.setColorAt(1.0, QColor("#7FE0C8"))
        brush = QBrush(gradient)

        for i in range(self.num_bars):
            bx = i * (bar_w + gap)

            rail = QPainterPath()
            rail.addRoundedRect(QRectF(bx, h - 2.0, bar_w, 2.0), 1.0, 1.0)
            painter.fillPath(rail, QColor("#1B2230"))

            level = self.eq_levels[i]
            if level > 0.01:
                bar_h = max(2.0, level * span)
                path = QPainterPath()
                path.addRoundedRect(QRectF(bx, h - bar_h, bar_w, bar_h), 1.0, 1.0)
                painter.fillPath(path, brush)

            peak = self.eq_peaks[i]
            if peak > 0.03:
                cap_y = max(0.0, h - max(2.0, peak * span) - 1.5)
                cap = QPainterPath()
                cap.addRoundedRect(QRectF(bx, cap_y, bar_w, 1.5), 0.75, 0.75)
                painter.fillPath(cap, QColor("#C3D4E8"))


class ClickableLabel(QLabel):
    """QLabel that reports left clicks (used by the equalizer easter egg)."""

    clicked = Signal()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)


class ToggleSwitch(QWidget):
    toggled = Signal(bool)

    def __init__(self, checked=False, parent=None):
        super().__init__(parent)
        self.setFixedSize(40, 20)
        self.setCursor(Qt.PointingHandCursor)
        self._checked = checked

    def isChecked(self) -> bool:
        return self._checked

    def setChecked(self, checked: bool):
        if self._checked != checked:
            self._checked = checked
            self.toggled.emit(self._checked)
            self.update()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.setChecked(not self._checked)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        bg_color = QColor("#2F6FD0") if self._checked else QColor("#2A313C")
        path = QPainterPath()
        path.addRoundedRect(QRectF(0, 0, 40, 20), 10, 10)
        painter.fillPath(path, bg_color)

        knob_x = 22 if self._checked else 2
        knob_path = QPainterPath()
        knob_path.addEllipse(QRectF(knob_x, 2, 16, 16))
        painter.fillPath(knob_path, QColor("#FFFFFF"))


class StyledDialog(QWidget):
    """
    Confirm/info popup built exactly like SettingsDialog — a frameless QWidget
    with the same stylesheet — so it blends into the app instead of looking
    like a separate OS window. (A QDialog with a translucent background draws a
    light frame on Windows, which is what made this stand out before.)

    Modality is done with a local event loop, since a plain QWidget has no
    exec(); `accepted` says whether the user confirmed.
    """

    def __init__(self, title, body, parent=None,
                 ok_text="\u041f\u0440\u043e\u0434\u043e\u043b\u0436\u0438\u0442\u044c",
                 cancel_text="\u041e\u0442\u043c\u0435\u043d\u0430", confirm=True,
                 prompt=False, placeholder=""):
        super().__init__(
            parent, Qt.Window | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint
        )
        self.accepted = False
        self._loop = None
        self.setFixedWidth(300)                 # same width as the main window
        # Never shorter than the settings panel it covers: a short warning
        # would otherwise leave the panel's last row peeking out underneath.
        self.setMinimumHeight(205)
        self.setObjectName("SettingsRoot")      # reuse the settings look 1:1
        self.setStyleSheet(
            """
            QWidget#SettingsRoot {
                background-color: #13171F;
                border: 1px solid #1E232D;
                border-radius: 8px;
                color: #D6DCE7;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            }
            QLabel {
                border: none;
                background: transparent;
                font-size: 11px;
                color: #8C96A5;
            }
            QPushButton {
                background-color: #191E27;
                border: 1px solid #28303D;
                border-radius: 4px;
                color: #D6DCE7;
                padding: 4px 10px;
                font-size: 11px;
                font-weight: 500;
            }
            QPushButton:hover {
                background-color: #202733;
                border-color: #2F6FD0;
            }
            QPushButton#DlgOk {
                background-color: #2F6FD0;
                border-color: #2F6FD0;
                color: #FFFFFF;
            }
            QPushButton#DlgOk:hover {
                background-color: #3B7BE0;
                border-color: #3B7BE0;
            }
            QPushButton#DlgCancel {
                color: #8C96A5;
            }
            QPushButton#DlgCancel:hover {
                color: #D6DCE7;
                border-color: #39424F;
            }
            QLineEdit {
                background-color: #191E27;
                border: 1px solid #28303D;
                border-radius: 4px;
                color: #D6DCE7;
                padding: 4px 8px;
                font-size: 11px;
            }
            QLineEdit:focus {
                border-color: #2F6FD0;
            }
        """
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)

        self.lbl_title = QLabel(title, self)
        self.lbl_title.setStyleSheet(
            "font-size: 10px; font-weight: 700; color: #5B6577; letter-spacing: 0.5px;"
        )
        layout.addWidget(self.lbl_title)

        self.lbl_body = QLabel(body, self)
        self.lbl_body.setWordWrap(True)
        self.lbl_body.setStyleSheet("font-size: 11px; color: #D2D7E0;")
        layout.addWidget(self.lbl_body)

        self.input = None
        if prompt:
            self.input = QLineEdit(self)
            self.input.setPlaceholderText(placeholder)
            self.input.setMinimumHeight(28)
            self.input.returnPressed.connect(self._on_ok)
            layout.addWidget(self.input)

        layout.addStretch()

        row = QHBoxLayout()
        row.setSpacing(8)
        if confirm:
            self.btn_cancel = QPushButton(cancel_text, self)
            self.btn_cancel.setObjectName("DlgCancel")
            self.btn_cancel.setMinimumHeight(28)
            self.btn_cancel.clicked.connect(self._on_cancel)
            row.addWidget(self.btn_cancel, 1)
        self.btn_ok = QPushButton(ok_text, self)
        self.btn_ok.setObjectName("DlgOk")
        self.btn_ok.setMinimumHeight(28)
        self.btn_ok.clicked.connect(self._on_ok)
        # Confirm carries the accent and the wider share of the row so the
        # primary action reads first; cancel stays quiet next to it.
        row.addWidget(self.btn_ok, 1 if confirm else 2)
        layout.addLayout(row)

    def _on_ok(self):
        self.accepted = True
        self.close()

    def _on_cancel(self):
        self.accepted = False
        self.close()

    def closeEvent(self, event):
        if self._loop is not None and self._loop.isRunning():
            self._loop.quit()
        super().closeEvent(event)

    def _place(self, parent):
        """
        Center on the parent, then clamp to the screen work area: the main
        window sits by the tray, where naive centering would run off-screen.
        """
        self.adjustSize()
        # adjustSize() shrinks to the content; keep the floor set above.
        if self.height() < self.minimumHeight():
            self.resize(self.width(), self.minimumHeight())
        screen = None
        if parent is not None:
            screen = QApplication.screenAt(parent.geometry().center())
        if screen is None:
            screen = QApplication.primaryScreen()
        area = screen.availableGeometry()

        if parent is not None:
            pt = parent.geometry().center() - self.rect().center()
        else:
            pt = area.center() - self.rect().center()

        x = max(area.left() + 8, min(pt.x(), area.right() - self.width() - 8))
        y = max(area.top() + 8, min(pt.y(), area.bottom() - self.height() - 8))
        self.move(x, y)

    def run(self, parent):
        """Show and block until closed; returns True when confirmed."""
        self._place(parent)
        self.show()
        self.raise_()
        self.activateWindow()
        self._loop = QEventLoop()
        self._loop.exec()
        self._loop = None
        return self.accepted

    @staticmethod
    def ask(parent, title, body, ok_text, cancel_text):
        return StyledDialog(
            title, body, parent, ok_text, cancel_text, confirm=True
        ).run(parent)

    @staticmethod
    def info(parent, title, body, ok_text="OK"):
        StyledDialog(title, body, parent, ok_text, "", confirm=False).run(parent)

    @staticmethod
    def prompt(parent, title, body, ok_text, cancel_text, placeholder=""):
        """Show a single-line input; returns the entered text, or None if cancelled."""
        dlg = StyledDialog(
            title, body, parent, ok_text, cancel_text,
            confirm=True, prompt=True, placeholder=placeholder,
        )
        if dlg.run(parent):
            return dlg.input.text().strip()
        return None


class SplitToggleSwitch(ToggleSwitch):
    def __init__(self, parent):
        super().__init__(parent=parent)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName("Split tunelling")

    def keyPressEvent(self, event):
        if event.key() == Qt.Key_Space:
            self.setChecked(not self.isChecked())
            event.accept()
        else:
            super().keyPressEvent(event)

    def paintEvent(self, event):
        super().paintEvent(event)
        if self.hasFocus():
            painter = QPainter(self)
            painter.setRenderHint(QPainter.Antialiasing)
            painter.setPen(QColor("#D6DCE7"))
            painter.drawRoundedRect(QRectF(1, 1, 38, 18), 9, 9)


class SplitTunnelDialog(QDialog):
    def __init__(self, parent, settings):
        super().__init__(parent, Qt.Dialog | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint)
        self.app_core = parent.app_core
        self.ru = self.app_core.lang == "ru"
        self.destinations = list(settings.destinations)
        self.programs = list(settings.programs)
        self.setFixedWidth(300)
        self.setObjectName("SettingsRoot")
        self.setStyleSheet(parent.styleSheet() + """
            QWidget#SettingsRoot { font-family: "Segoe UI"; }
            QListWidget, QLineEdit {
                background-color: #191E27; border: 1px solid #28303D;
                border-radius: 4px; color: #D6DCE7; padding: 4px;
            }
            QListWidget::item { padding: 5px 6px; }
            QListWidget::item:selected { background-color: #283C58; color: #FFFFFF; }
            QPushButton:focus, QComboBox:focus, QListWidget:focus,
            QLineEdit:focus, QCheckBox:focus { border: 1px solid #2F6FD0; }
            QPushButton:disabled { color: #657183; }
            QCheckBox { color: #D6DCE7; spacing: 8px; padding: 3px; }
            QPushButton#SplitSave { background-color: #2F6FD0; color: #FFFFFF; }
            QLabel#SplitTitle { font-size: 12px; font-weight: 600; color: #D6DCE7; }
            QLabel#SplitError { color: #F19191; }
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)
        self.title = QLabel(self)
        self.title.setObjectName("SplitTitle")
        layout.addWidget(self.title)

        self.overview, overview = self._page(layout)
        self.enabled = SplitToggleSwitch(self.overview)
        switch_label = QLabel("Split tunelling", self.overview)
        switch_label.setStyleSheet("color: #D6DCE7;")
        switch_label.setBuddy(self.enabled)
        self._row(overview, switch_label, self.enabled)
        self.options, options = self._page(overview)
        self.default_action = self._action_combo(self.options)
        self.default_action.setCurrentIndex(self.default_action.findData(settings.default))
        default_label = QLabel(self._text("По умолчанию", "Default route"), self.options)
        default_label.setBuddy(self.default_action)
        self._row(options, default_label, self.default_action)
        self.destination_button = self._button(options, "", lambda: self._show_rules("destinations"))
        self.program_button = self._button(options, "", lambda: self._show_rules("programs"))
        footer = QHBoxLayout()
        overview.addLayout(footer)
        self._button(footer, self._text("Отмена", "Cancel"), self.reject)
        save = self._button(footer, self._text("Сохранить", "Save"), self._save)
        save.setObjectName("SplitSave")

        self.rules_page, rules = self._page(layout)
        self.rule_list = QListWidget(self.rules_page)
        self.rule_list.setFixedHeight(144)
        self.rule_list.setWordWrap(True)
        self.rule_list.itemActivated.connect(lambda _: self._edit_selected())
        self.rule_list.currentRowChanged.connect(self._update_rule_buttons)
        rules.addWidget(self.rule_list)
        rules.addWidget(QLabel(self._text("Первое совпадение сверху определяет маршрут.",
                                          "The first matching rule sets the route.")))
        controls = QHBoxLayout()
        rules.addLayout(controls)
        self.up = self._button(controls, self._text("Выше", "Up"), lambda: self._move_rule(-1))
        self.down = self._button(controls, self._text("Ниже", "Down"), lambda: self._move_rule(1))
        self.delete_rule = self._button(controls, self._text("Удалить", "Delete"), self._delete_rule)
        rule_footer = QHBoxLayout()
        rules.addLayout(rule_footer)
        self._button(rule_footer, self._text("Назад", "Back"), self._show_overview)
        self.edit_rule = self._button(rule_footer, self._text("Правка", "Edit"), self._edit_selected)
        self._button(rule_footer, self._text("Добавить", "Add"), self._edit_new)

        self.editor, editor = self._page(layout)
        self.target = QLineEdit(self.editor)
        self.target.setAccessibleName(self._text("Цель правила", "Rule target"))
        editor.addWidget(self.target)
        self.browse_options = QWidget(self.editor)
        browse = QHBoxLayout(self.browse_options)
        browse.setContentsMargins(0, 0, 0, 0)
        self._button(browse, self._text("Выбрать файл…", "Choose file…"),
                     lambda: self._browse_target(False))
        self._button(browse, self._text("Выбрать папку…", "Choose folder…"),
                     lambda: self._browse_target(True))
        editor.addWidget(self.browse_options)
        self.subdomains = QCheckBox(self._text("Включая поддомены", "Include subdomains"), self.editor)
        editor.addWidget(self.subdomains)
        self.rule_hint = QLabel(self.editor)
        self.rule_hint.setWordWrap(True)
        editor.addWidget(self.rule_hint)
        self.action = self._action_combo(self.editor)
        action_label = QLabel(self._text("Маршрут", "Route"), self.editor)
        action_label.setBuddy(self.action)
        self._row(editor, action_label, self.action)
        self.error = QLabel(self.editor)
        self.error.setObjectName("SplitError")
        self.error.setWordWrap(True)
        editor.addWidget(self.error)
        edit_footer = QHBoxLayout()
        editor.addLayout(edit_footer)
        self._button(edit_footer, self._text("Отмена", "Cancel"),
                     lambda: self._show_rules(self.group, self.edit_index))
        self._button(edit_footer, self._text("Готово", "Done"), self._accept_rule)
        self.target.textChanged.connect(self._update_rule_input)
        self.enabled.toggled.connect(self._toggle_options)
        self.enabled.setChecked(settings.enabled)
        self._show_overview()

    def _text(self, ru, en):
        return ru if self.ru else en

    @staticmethod
    def _page(layout):
        page = QWidget()
        contents = QVBoxLayout(page)
        contents.setContentsMargins(0, 0, 0, 0)
        contents.setSpacing(8)
        layout.addWidget(page)
        return page, contents

    @staticmethod
    def _row(layout, label, field):
        row = QHBoxLayout()
        row.addWidget(label, 1)
        row.addWidget(field)
        layout.addLayout(row)

    @staticmethod
    def _button(layout, label, callback):
        button = QPushButton(label)
        button.setAutoDefault(False)
        button.clicked.connect(callback)
        layout.addWidget(button)
        return button

    def _action_combo(self, parent):
        combo = QComboBox(parent)
        combo.addItem(self._action_label("direct"), "direct")
        combo.addItem(self._action_label("tunnel"), "tunnel")
        return combo

    def _action_label(self, action):
        return (self._text("Напрямую", "Direct") if action == "direct"
                else self._text("Через туннель", "Through tunnel"))

    def _toggle_options(self, enabled):
        self.options.setVisible(enabled)
        if self.isVisible():
            self._refit(self.overview)

    def _refit(self, page):
        page.layout().invalidate()
        page.updateGeometry()
        self.layout().invalidate()
        self.layout().activate()
        StyledDialog._place(self, self.parentWidget())

    def _show_page(self, page, title, focus):
        self.title.setText(title)
        self.setWindowTitle(title)
        for candidate in (self.overview, self.rules_page, self.editor):
            candidate.setVisible(page is candidate)
        self._refit(page)
        focus.setFocus()

    def _show_overview(self):
        self.destination_button.setText(
            f"{self._text('Сайты и IP', 'Sites and IPs')}   {len(self.destinations)} ›"
        )
        self.program_button.setText(
            f"{self._text('Программы', 'Programs')}   {len(self.programs)} ›"
        )
        self.options.setVisible(self.enabled.isChecked())
        self._show_page(self.overview, self._text("Правила туннеля", "Tunnel rules"), self.enabled)

    def _show_rules(self, group, selected=-1):
        self.group = group
        self.rules = self.destinations if group == "destinations" else self.programs
        self.rule_list.clear()
        if not self.rules:
            empty = QListWidgetItem(self._text("Добавьте первое правило.", "Add the first rule."))
            empty.setFlags(Qt.NoItemFlags)
            self.rule_list.addItem(empty)
        for rule in self.rules:
            if rule.kind == "folder":
                suffix = self._text(" (с подпапками)", " (with subfolders)")
            elif rule.subdomains:
                suffix = self._text(" и поддомены", " and subdomains")
            else:
                suffix = ""
            target = rule.target + suffix
            short = self.rule_list.fontMetrics().elidedText(target, Qt.ElideMiddle, 235)
            item = QListWidgetItem(f"{short}\n{self._action_label(rule.action)}")
            item.setToolTip(target)
            self.rule_list.addItem(item)
        self.rule_list.setCurrentRow(min(selected, len(self.rules) - 1))
        self._update_rule_buttons(self.rule_list.currentRow())
        title = (self._text("Сайты и IP", "Sites and IPs") if group == "destinations"
                 else self._text("Программы", "Programs"))
        self._show_page(self.rules_page, title, self.rule_list)

    def _update_rule_buttons(self, row):
        selected = 0 <= row < len(self.rules)
        self.edit_rule.setEnabled(selected)
        self.delete_rule.setEnabled(selected)
        self.up.setEnabled(row > 0)
        self.down.setEnabled(0 <= row < len(self.rules) - 1)

    def _move_rule(self, direction):
        row = self.rule_list.currentRow()
        target = row + direction
        if 0 <= row < len(self.rules) and 0 <= target < len(self.rules):
            self.rules[row], self.rules[target] = self.rules[target], self.rules[row]
            self._show_rules(self.group, target)

    def _delete_rule(self):
        row = self.rule_list.currentRow()
        if 0 <= row < len(self.rules):
            del self.rules[row]
            self._show_rules(self.group, row)

    def _edit_selected(self):
        row = self.rule_list.currentRow()
        if 0 <= row < len(self.rules):
            self._open_editor(row)

    def _edit_new(self):
        self._open_editor(-1)

    def _open_editor(self, index):
        self.edit_index = index
        rule = self.rules[index] if index >= 0 else None
        target = rule.target if rule else ""
        if rule and rule.kind == "folder" and target.lower().endswith(".exe"):
            target += "\\"
        self.target.setText(target)
        programs = self.group == "programs"
        self.browse_options.setVisible(programs)
        self.target.setPlaceholderText(
            self._text("Имя EXE или полный путь", "EXE name or full path") if programs
            else self._text("Домен, IP или подсеть", "Domain, IP or subnet")
        )
        self.subdomains.setChecked(rule.subdomains if rule else False)
        self.action.setCurrentIndex(self.action.findData(rule.action if rule else "tunnel"))
        self._update_rule_input()
        self._show_page(self.editor, self._text("Правило", "Rule"), self.target)

    def _update_rule_input(self):
        try:
            kind = self._rule_from_input().kind
        except ValueError:
            kind = None
        self.subdomains.setVisible(kind == "domain")
        hints = {
            "exe_name": self._text("Любая папка", "Any folder"),
            "folder": self._text("Включая подпапки", "Includes subfolders"),
            "domain": self._text("Если имя сайта скрыто, проверяются остальные правила.",
                                 "If the site name is hidden, other rules are checked."),
        }
        self.rule_hint.setText(hints.get(kind, ""))
        self.rule_hint.setVisible(kind in hints)
        self.error.hide()
        if self.editor.isVisible():
            self._refit(self.editor)

    def _browse_target(self, folder):
        if folder:
            path = QFileDialog.getExistingDirectory(self, self._text("Выбрать папку", "Choose folder"))
            if path.lower().endswith(".exe"):
                path += "/"
        else:
            path, _ = QFileDialog.getOpenFileName(
                self, self._text("Выбрать программу", "Choose program"), "", "*.exe"
            )
        if path:
            self.target.setText(path)

    def _rule_from_input(self):
        return SplitRule.from_target(
            self.target.text(), self.group, self.action.currentData(), self.subdomains.isChecked(),
        )

    def _accept_rule(self):
        try:
            rule = self._rule_from_input()
        except ValueError:
            self.error.setText(
                self._text("Укажите домен, IP или подсеть.", "Enter a domain, IP address or subnet.")
                if self.group == "destinations" else
                self._text("Укажите имя EXE или полный путь к файлу EXE или папке.",
                           "Enter an EXE name or the full path to an EXE or folder.")
            )
            self.error.show()
            self._refit(self.editor)
            self.target.setFocus()
            return
        index = self.edit_index
        if index < 0:
            index = len(self.rules)
            self.rules.append(rule)
        else:
            self.rules[index] = rule
        self._show_rules(self.group, index)

    def _save(self):
        settings = SplitSettings(
            self.enabled.isChecked(), self.default_action.currentData(),
            tuple(self.destinations), tuple(self.programs),
        )
        if settings.enabled and not split_engine_path():
            StyledDialog.info(self, "Split tunelling",
                              self._text("Движок Split tunelling недоступен.",
                                         "The split tunnel engine is unavailable."))
            return
        try:
            self.app_core.save_split_tunnel(settings)
        except (OSError, ValueError, yaml.YAMLError):
            StyledDialog.info(self, "Split tunelling",
                              self._text("Не удалось сохранить настройки.",
                                         "Could not save settings."))
            return
        if self.app_core.worker.current_connected and StyledDialog.ask(
            self, "Split tunelling",
            self._text("Настройки сохранены. Переподключиться сейчас?",
                       "Settings saved. Reconnect now?"),
            self._text("Переподключиться", "Reconnect"), self._text("Позже", "Later"),
        ):
            self.app_core.worker.restart_connection()
        self.accept()


class SettingsDialog(QWidget):
    def __init__(self, app_core, parent=None):
        super().__init__(
            parent, Qt.Window | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint
        )
        self.app_core = app_core
        self.setFixedSize(300, 205)
        self.setObjectName("SettingsRoot")
        self.setStyleSheet(
            """
            QWidget#SettingsRoot {
                background-color: #13171F;
                border: 1px solid #1E232D;
                border-radius: 8px;
                color: #D6DCE7;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            }
            QLabel {
                border: none;
                background: transparent;
                font-size: 11px;
                color: #8C96A5;
            }
            QPushButton {
                background-color: #191E27;
                border: 1px solid #28303D;
                border-radius: 4px;
                color: #D6DCE7;
                padding: 4px 10px;
                font-size: 11px;
                font-weight: 500;
            }
            QPushButton:hover {
                background-color: #202733;
                border-color: #2F6FD0;
            }
            QComboBox {
                background-color: #191E27;
                border: 1px solid #28303D;
                border-radius: 4px;
                color: #D6DCE7;
                padding: 3px 8px;
                font-size: 11px;
            }
            QComboBox:hover {
                border-color: #2F6FD0;
            }
            QComboBox::drop-down {
                border: none;
                width: 14px;
            }
            QComboBox QAbstractItemView {
                background-color: #13171F;
                border: 1px solid #1E232D;
                selection-background-color: #2F6FD0;
                color: #D6DCE7;
            }
        """
        )
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)

        self.lbl_title = QLabel("НАСТРОЙКИ / SETTINGS", self)
        self.lbl_title.setStyleSheet(
            "font-size: 10px; font-weight: 700; color: #5B6577; letter-spacing: 0.5px;"
        )
        layout.addWidget(self.lbl_title)

        autoconn_box = QHBoxLayout()
        self.lbl_autoconn = QLabel(
            "Автоподключение:" if self.app_core.lang == "ru" else "Auto-connect:", self
        )
        self.toggle_autoconn = ToggleSwitch(
            checked=self.app_core.autoconn_enabled, parent=self
        )
        self.toggle_autoconn.toggled.connect(self.on_autoconn_toggled)
        autoconn_box.addWidget(self.lbl_autoconn)
        autoconn_box.addStretch()
        autoconn_box.addWidget(self.toggle_autoconn)
        layout.addLayout(autoconn_box)

        cfg_box = QHBoxLayout()
        self.lbl_cfg_file = QLabel(
            f"Config: {os.path.basename(self.app_core.config_path)}", self
        )
        self.btn_browse = QPushButton(
            "Импорт" if self.app_core.lang == "ru" else "Import", self
        )
        self.btn_browse.clicked.connect(self.show_import_menu)
        cfg_box.addWidget(self.lbl_cfg_file)
        cfg_box.addStretch()
        cfg_box.addWidget(self.btn_browse)
        layout.addLayout(cfg_box)

        lang_box = QHBoxLayout()
        self.lbl_lang = QLabel(
            "Язык / Language:", self
        )
        self.combo_lang = QComboBox(self)
        self.combo_lang.addItem("Русский (RU)", "ru")
        self.combo_lang.addItem("English (EN)", "en")
        idx = 0 if self.app_core.lang == "ru" else 1
        self.combo_lang.setCurrentIndex(idx)
        self.combo_lang.currentIndexChanged.connect(self.on_lang_changed)

        lang_box.addWidget(self.lbl_lang)
        lang_box.addStretch()
        lang_box.addWidget(self.combo_lang)
        layout.addLayout(lang_box)

        mode_box = QHBoxLayout()
        self.lbl_mode = QLabel(
            "Режим:" if self.app_core.lang == "ru" else "Mode:", self
        )
        self.combo_mode = QComboBox(self)
        for key in ("socks", "global", "tunnel"):
            self.combo_mode.addItem(self._mode_label(key, self.app_core.lang), key)
        cur = self.app_core.get_current_mode()
        cur_idx = max(0, self.combo_mode.findData(cur))
        self.combo_mode.setCurrentIndex(cur_idx)
        self._last_mode_index = cur_idx
        self._mode_guard = False
        self.combo_mode.currentIndexChanged.connect(self.on_mode_changed)

        mode_box.addWidget(self.lbl_mode)
        mode_box.addStretch()
        mode_box.addWidget(self.combo_mode)
        layout.addLayout(mode_box)
        self.btn_tunnel_rules = QPushButton(
            "Правила туннеля" if self.app_core.lang == "ru" else "Tunnel rules", self
        )
        self.btn_tunnel_rules.clicked.connect(self.show_tunnel_rules)
        layout.addWidget(self.btn_tunnel_rules)
        self.update_tunnel_rules_visibility()

    def update_tunnel_rules_visibility(self):
        visible = sys.platform == "win32" and self.combo_mode.currentData() == "tunnel"
        self.btn_tunnel_rules.setVisible(visible)
        self.setFixedHeight(236 if visible else 205)

    def show_tunnel_rules(self):
        try:
            settings = self.app_core.get_split_tunnel()
        except (OSError, ValueError, yaml.YAMLError):
            StyledDialog.info(
                self, "Split tunelling",
                "Проверьте правила в файле настроек." if self.app_core.lang == "ru"
                else "Check the rules in your configuration file.",
            )
            return
        dialog = SplitTunnelDialog(self, settings)
        dialog.exec()

    @staticmethod
    def _mode_label(key: str, lang: str) -> str:
        labels = {
            "socks": ("Только SOCKS", "SOCKS only"),
            "global": ("Системный прокси", "System proxy"),
            "tunnel": ("Туннель (TUN)", "Tunnel (TUN)"),
        }
        ru, en = labels[key]
        return ru if lang == "ru" else en

    def on_mode_changed(self, index: int):
        if self._mode_guard:
            return
        mode = self.combo_mode.itemData(index)
        if mode == "tunnel" and not self._confirm_tunnel_mode():
            self._revert_mode_combo()
            return
        self.app_core.save_mode(mode)
        self._last_mode_index = index
        self.update_tunnel_rules_visibility()

    def _revert_mode_combo(self):
        self._mode_guard = True
        self.combo_mode.setCurrentIndex(self._last_mode_index)
        self._mode_guard = False

    def _confirm_tunnel_mode(self) -> bool:
        """
        Gate TUN mode behind: bundled binary present -> user confirmation ->
        admin rights (offering elevation). Returns True only if it's safe to
        switch the running instance into TUN mode right now.
        """
        is_ru = self.app_core.lang == "ru"

        probe = TunManager("127.0.0.1", 1080, "", None)
        try:
            split = self.app_core.get_split_tunnel().enabled
        except (OSError, ValueError, yaml.YAMLError):
            StyledDialog.info(
                self, "TUN",
                "Проверьте правила в файле настроек." if is_ru
                else "Check the rules in your configuration file.",
            )
            return False
        if split and (sys.platform != "win32" or not split_engine_path()):
            StyledDialog.info(
                self, "TUN",
                "Движок Split tunelling недоступен." if is_ru
                else "The split tunnel engine is unavailable.",
            )
            return False
        if not split and not probe.available():
            StyledDialog.info(
                self,
                "TUN",
                "Не найден tun2socks — режим недоступен в этой сборке."
                if is_ru else
                "tun2socks not found — this mode is unavailable in this build.",
            )
            return False

        # 2) Explain what it does and confirm. If zapret is running, say so
        #    explicitly: it rewrites outbound 80/443 with WinDivert before those
        #    packets reach the TUN adapter, which corrupts tunneled TLS, so we
        #    park it for the session and restore it on disconnect.
        zapret_running = probe.zapret.detect()
        if is_ru:
            warn = ("Туннельный режим направит ВЕСЬ трафик системы через "
                    "туннель и требует прав администратора.")
            if zapret_running:
                warn += ("\n\nZapret мешает работе туннеля — он будет временно "
                         "закрыт и снова запущен после отключения туннеля.")
            warn += "\n\nПродолжить?"
            ok_text, cancel_text = "Продолжить", "Отмена"
        else:
            warn = ("Tunnel mode routes ALL system traffic through the tunnel "
                    "and requires administrator privileges.")
            if zapret_running:
                warn += ("\n\nZapret interferes with the tunnel — it will be "
                         "closed temporarily and started again once the tunnel "
                         "is turned off.")
            warn += "\n\nContinue?"
            ok_text, cancel_text = "Continue", "Cancel"

        if not StyledDialog.ask(self, "TUN", warn, ok_text, cancel_text):
            return False

        # 3) Ensure we have admin rights, offering to relaunch elevated.
        if not is_admin():
            ask = (
                "Нужны права администратора. Перезапустить программу с "
                "повышением прав?"
                if is_ru else
                "Administrator rights are required. Relaunch the app elevated?"
            )
            if StyledDialog.ask(self, "TUN", ask,
                                "Перезапустить" if is_ru else "Relaunch",
                                "Отмена" if is_ru else "Cancel"):
                if relaunch_as_admin():
                    # Elevated copy is starting; shut this one down. Mode is
                    # intentionally NOT saved, so the user re-selects it once,
                    # now with rights — avoids auto-rerouting on every start.
                    self.app_core.quit_application()
                    return False
                StyledDialog.info(
                    self,
                    "TUN",
                    "Не удалось запросить повышение прав. Запустите программу "
                    "от имени администратора вручную."
                    if is_ru else
                    "Could not request elevation. Please run the app as "
                    "administrator manually.",
                )
            return False

        return True

    def show_import_menu(self):
        is_ru = self.app_core.lang == "ru"
        menu = QMenu(self)
        menu.setStyleSheet(
            """
            QMenu { background-color: #13171F; border: 1px solid #1E232D;
                    color: #D6DCE7; font-size: 11px; padding: 4px; }
            QMenu::item { padding: 5px 16px; border-radius: 3px; }
            QMenu::item:selected { background-color: #2F6FD0; }
            """
        )
        act_file = menu.addAction("Из файла…" if is_ru else "From file…")
        act_connstr = menu.addAction(
            "Строка подключения…" if is_ru else "Connection string…"
        )
        chosen = menu.exec(
            self.btn_browse.mapToGlobal(self.btn_browse.rect().bottomLeft())
        )
        if chosen == act_file:
            self.browse_config()
        elif chosen == act_connstr:
            self.paste_connection_string()

    def browse_config(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Config File",
            os.getcwd(),
            "YAML Files (*.yaml *.yml);;All Files (*)",
        )
        if file_path:
            self.app_core.update_config_file(file_path)
            self.lbl_cfg_file.setText(f"Config: {os.path.basename(file_path)}")

    def paste_connection_string(self):
        is_ru = self.app_core.lang == "ru"
        conn_str = StyledDialog.prompt(
            self,
            "СТРОКА ПОДКЛЮЧЕНИЯ" if is_ru else "CONNECTION STRING",
            "Вставьте строку smtptun://..." if is_ru else "Paste an smtptun://... string",
            "Применить" if is_ru else "Apply",
            "Отмена" if is_ru else "Cancel",
            placeholder="smtptun://...",
        )
        if not conn_str:
            return
        ok, message = self.app_core.apply_connection_string(conn_str)
        if ok:
            StyledDialog.info(
                self,
                "СТРОКА ПОДКЛЮЧЕНИЯ" if is_ru else "CONNECTION STRING",
                "Настройки применены." if is_ru else "Settings applied.",
            )
        else:
            StyledDialog.info(
                self,
                "СТРОКА ПОДКЛЮЧЕНИЯ" if is_ru else "CONNECTION STRING",
                message,
            )

    def on_autoconn_toggled(self, enabled: bool):
        self.app_core.save_autoconn(enabled)

    def on_lang_changed(self, index: int):
        new_lang = self.combo_lang.itemData(index)
        if new_lang != self.app_core.lang:
            self.app_core.set_language(new_lang)
            self.btn_browse.setText("Import" if new_lang == "en" else "Импорт")
            self.lbl_autoconn.setText("Auto-connect:" if new_lang == "en" else "Автоподключение:")
            self.lbl_mode.setText("Mode:" if new_lang == "en" else "Режим:")
            self.btn_tunnel_rules.setText("Tunnel rules" if new_lang == "en" else "Правила туннеля")
            for i in range(self.combo_mode.count()):
                key = self.combo_mode.itemData(i)
                self.combo_mode.setItemText(i, self._mode_label(key, new_lang))


# ============================================================================
# Main Dashboard Tray Window
# ============================================================================
class TunnelDashboard(QWidget):
    def __init__(self, app_core, signals: BridgeSignals):
        super().__init__(
            None, Qt.Window | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint
        )
        self.app_core = app_core
        self.signals = signals
        self.setFixedSize(300, 420)

        self.logs_history = deque(maxlen=500)
        self.peak_speed_bps = 0.0
        self.is_connected = False
        self.settings_dialog = None

        # Easter egg: clicking the "MB" unit label turns the traffic strip into
        # an audio equalizer driven by whatever is currently playing.
        self.eq_source = None
        self.eq_demo_phase = 0.0
        self.eq_timer = QTimer(self)
        self.eq_timer.setInterval(33)  # ~30 fps
        self.eq_timer.timeout.connect(self._eq_tick)

        self.setStyleSheet(
            """
            QWidget#DashboardRoot {
                background-color: #0E1116;
                border: 1px solid #1A202A;
                border-radius: 8px;
            }
            QLabel {
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                border: none;
                background: transparent;
            }
            QScrollArea {
                background: transparent;
                border: none;
            }
            QScrollBar:vertical {
                border: none;
                background: #0E1116;
                width: 4px;
                margin: 0px;
            }
            QScrollBar::handle:vertical {
                background: #2A313C;
                min-height: 20px;
                border-radius: 2px;
            }
            QScrollBar::handle:vertical:hover {
                background: #2F6FD0;
            }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
                height: 0px;
                border: none;
                background: none;
            }
            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
                background: none;
            }
        """
        )
        self.setObjectName("DashboardRoot")

        self.init_ui()
        self.hook_signals()

    def init_ui(self):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # ---------------------------------------------------------
        # TOP PANEL
        # ---------------------------------------------------------
        self.top_card = QWidget(self)
        self.top_card.setObjectName("TopCard")
        self.top_card.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.top_card.setStyleSheet(
            """
            QWidget#TopCard {
                background-color: #13171F;
                border-top-left-radius: 8px;
                border-top-right-radius: 8px;
                border-bottom: 1px solid #1C222C;
            }
        """
        )
        top_layout = QVBoxLayout(self.top_card)
        top_layout.setContentsMargins(16, 14, 16, 12)
        top_layout.setSpacing(0)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)

        self.status_dot = QWidget(self.top_card)
        self.status_dot.setFixedSize(8, 8)
        self.status_dot.setStyleSheet(
            "background-color: #4C5564; border-radius: 4px;"
        )

        self.lbl_status = QLabel("ОТКЛЮЧЕНО", self.top_card)
        self.lbl_status.setStyleSheet(
            "font-size: 10px; font-weight: 700; color: #5B6577; letter-spacing: 0.6px;"
        )

        self.toggle_conn = ToggleSwitch(checked=False, parent=self.top_card)
        self.toggle_conn.toggled.connect(self.on_connection_toggled)

        header_row.addWidget(self.status_dot, alignment=Qt.AlignVCenter)
        header_row.addSpacing(6)
        header_row.addWidget(self.lbl_status, alignment=Qt.AlignVCenter)
        header_row.addStretch()
        header_row.addWidget(self.toggle_conn, alignment=Qt.AlignVCenter)
        top_layout.addLayout(header_row)

        top_layout.addSpacing(14)

        traffic_row = QHBoxLayout()
        traffic_row.setContentsMargins(0, 0, 0, 0)

        self.lbl_volume = QLabel("0.0", self.top_card)
        self.lbl_volume.setStyleSheet(
            "font-size: 32px; font-weight: 700; color: #FFFFFF;"
        )

        self.lbl_unit = ClickableLabel("MB", self.top_card)
        self.lbl_unit.setStyleSheet(
            "font-size: 11px; font-weight: 600; color: #626D7E; margin-bottom: 5px;"
        )
        # Deliberately no tooltip and no hand cursor: it should stay unnoticed.
        self.lbl_unit.clicked.connect(self.toggle_equalizer)

        self.lbl_session = QLabel("за сессию · 00:00", self.top_card)
        self.lbl_session.setStyleSheet("font-size: 11px; color: #555F70;")

        traffic_row.addWidget(self.lbl_volume)
        traffic_row.addSpacing(4)
        traffic_row.addWidget(self.lbl_unit, alignment=Qt.AlignBottom)
        traffic_row.addStretch()
        traffic_row.addWidget(self.lbl_session, alignment=Qt.AlignBottom)
        top_layout.addLayout(traffic_row)

        top_layout.addSpacing(6)

        self.activity_track = TrafficActivityTrack(self.top_card)
        top_layout.addWidget(self.activity_track)

        top_layout.addSpacing(8)

        stats_row = QHBoxLayout()
        stats_row.setContentsMargins(0, 0, 0, 0)

        self.dot_rx = QWidget(self.top_card)
        self.dot_rx.setFixedSize(6, 6)
        self.dot_rx.setStyleSheet(
            "background-color: #2F6FD0; border-radius: 1px;"
        )

        self.lbl_rx = QLabel("↓ 0.0 kbps", self.top_card)
        self.lbl_rx.setStyleSheet("font-size: 11px; color: #6E798B;")

        self.dot_tx = QWidget(self.top_card)
        self.dot_tx.setFixedSize(6, 6)
        self.dot_tx.setStyleSheet(
            "background-color: #6E798B; border-radius: 1px;"
        )

        self.lbl_tx = QLabel("↑ 0.0 kbps", self.top_card)
        self.lbl_tx.setStyleSheet("font-size: 11px; color: #6E798B;")

        self.lbl_peak = QLabel("пик 0.0 kbps", self.top_card)
        self.lbl_peak.setStyleSheet("font-size: 11px; color: #555F70;")

        stats_row.addWidget(self.dot_rx)
        stats_row.addSpacing(3)
        stats_row.addWidget(self.lbl_rx)
        stats_row.addSpacing(14)
        stats_row.addWidget(self.dot_tx)
        stats_row.addSpacing(3)
        stats_row.addWidget(self.lbl_tx)
        stats_row.addStretch()
        stats_row.addWidget(self.lbl_peak)
        top_layout.addLayout(stats_row)

        # SOCKS5 badge wrapper below stats
        self.socks_wrapper = QWidget(self.top_card)
        self.socks_wrapper.setMaximumHeight(0)
        socks_layout = QVBoxLayout(self.socks_wrapper)
        socks_layout.setContentsMargins(0, 4, 0, 0)
        socks_layout.setSpacing(0)

        self.lbl_socks = QLabel("SOCKS5 127.0.0.1:1080", self.socks_wrapper)
        self.lbl_socks.setStyleSheet(
            """
            QLabel {
                background-color: #1B222D;
                color: #8C96A5;
                font-size: 10px;
                font-family: monospace;
                padding: 3px 0px;
                border-radius: 4px;
            }
            """
        )
        self.lbl_socks.setAlignment(Qt.AlignCenter)
        socks_layout.addWidget(self.lbl_socks)
        top_layout.addWidget(self.socks_wrapper)

        self.opacity_effect = QGraphicsOpacityEffect(self.socks_wrapper)
        self.opacity_effect.setOpacity(0.0)
        self.socks_wrapper.setGraphicsEffect(self.opacity_effect)

        self.badge_anim = QPropertyAnimation(self.socks_wrapper, b"maximumHeight")
        self.badge_anim.setDuration(250)
        self.badge_anim.setEasingCurve(QEasingCurve.InOutQuad)

        self.opacity_anim = QPropertyAnimation(self.opacity_effect, b"opacity")
        self.opacity_anim.setDuration(250)
        self.opacity_anim.setEasingCurve(QEasingCurve.InOutQuad)

        self.anim_group = QParallelAnimationGroup(self)
        self.anim_group.addAnimation(self.badge_anim)
        self.anim_group.addAnimation(self.opacity_anim)

        root_layout.addWidget(self.top_card)

        # ---------------------------------------------------------
        # BOTTOM PANEL (Logs & Footer)
        # ---------------------------------------------------------
        self.bottom_card = QWidget(self)
        self.bottom_card.setObjectName("BottomCard")
        self.bottom_card.setStyleSheet(
            """
            QWidget#BottomCard {
                background-color: #0B0E13;
                border-bottom-left-radius: 8px;
                border-bottom-right-radius: 8px;
            }
        """
        )
        bottom_layout = QVBoxLayout(self.bottom_card)
        bottom_layout.setContentsMargins(16, 12, 16, 12)
        bottom_layout.setSpacing(8)

        self.scroll_area = QScrollArea(self.bottom_card)
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.scroll_area.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        # Right-click anywhere in the log for copy/clear; individual lines are
        # also selectable so a single entry can be picked out with the mouse.
        self.scroll_area.setContextMenuPolicy(Qt.CustomContextMenu)
        self.scroll_area.customContextMenuRequested.connect(self._log_context_menu)

        self.scroll_content = QWidget()
        self.scroll_content.setStyleSheet("background: transparent;")
        self.log_container = QVBoxLayout(self.scroll_content)
        self.log_container.setContentsMargins(0, 0, 0, 0)
        self.log_container.setSpacing(7)
        self.log_container.addStretch()

        self.scroll_area.setWidget(self.scroll_content)
        bottom_layout.addWidget(self.scroll_area)

        # Footer Row
        footer_row = QHBoxLayout()
        footer_row.setContentsMargins(0, 0, 0, 0)

        self.toggle_autostart = ToggleSwitch(
            checked=self.app_core.autostart_enabled, parent=self.bottom_card
        )
        self.toggle_autostart.toggled.connect(self.on_autostart_toggled)

        self.lbl_autostart = QLabel("Автозапуск", self.bottom_card)
        self.lbl_autostart.setStyleSheet("font-size: 11px; color: #8F99A8;")

        self.btn_settings = QPushButton("Настройки", self.bottom_card)
        self.btn_settings.setCursor(Qt.PointingHandCursor)
        self.btn_settings.setStyleSheet(
            """
            QPushButton {
                background: transparent;
                border: none;
                color: #2F6FD0;
                font-size: 11px;
                font-weight: 500;
            }
            QPushButton:hover {
                color: #4C8EF0;
            }
        """
        )
        self.btn_settings.clicked.connect(self.toggle_settings)

        self.btn_exit = QPushButton("Выход", self.bottom_card)
        self.btn_exit.setCursor(Qt.PointingHandCursor)
        self.btn_exit.setStyleSheet(
            """
            QPushButton {
                background: transparent;
                border: none;
                color: #8C96A5;
                font-size: 11px;
            }
            QPushButton:hover {
                color: #E0E6ED;
            }
        """
        )
        self.btn_exit.clicked.connect(self.app_core.quit_application)

        footer_row.addWidget(self.toggle_autostart)
        footer_row.addSpacing(6)
        footer_row.addWidget(self.lbl_autostart)
        footer_row.addStretch()
        footer_row.addWidget(self.btn_settings)
        footer_row.addSpacing(14)
        footer_row.addWidget(self.btn_exit)
        bottom_layout.addLayout(footer_row)

        root_layout.addWidget(self.bottom_card)
        self.update_socks_label()

    # ---------------------------------------------------------
    # Equalizer easter egg
    # ---------------------------------------------------------
    def toggle_equalizer(self):
        if self.eq_timer.isActive():
            self.stop_equalizer()
        else:
            self.start_equalizer()

    def _equalizer_device_preference(self) -> str:
        """Optional ui.equalizer_device in config.yaml pins a capture device."""
        try:
            data = load_config(self.app_core.config_path)
            return str(data.get("ui", {}).get("equalizer_device", "") or "")
        except Exception:
            return ""

    def start_equalizer(self):
        source = AudioSpectrumSource(
            bands=self.activity_track.num_bars,
            preferred=self._equalizer_device_preference(),
        )
        ok, reason = source.start()

        if ok:
            self.eq_source = source
        else:
            # Nothing to listen to: the animation still runs, but as pure
            # decoration. Diagnostics stay on stderr — the easter egg should
            # not announce itself in the window's log.
            self.eq_source = None
            self.eq_demo_phase = 0.0

        if ok:
            kind = "system audio" if reason == "loopback" else (
                "microphone" if source.is_microphone() else "input"
            )
            print(f"[equalizer] {kind}: {source.device_name}", file=sys.stderr)
            if source.is_microphone():
                print(
                    "[equalizer] for system audio: pip install soundcard",
                    file=sys.stderr,
                )
        else:
            print(f"[equalizer] demo mode: {source.last_error}", file=sys.stderr)

        self.activity_track.set_equalizer(True)
        self.eq_timer.start()

    def stop_equalizer(self):
        if not self.eq_timer.isActive() and self.eq_source is None:
            return
        self.eq_timer.stop()
        if self.eq_source is not None:
            self.eq_source.stop()
            self.eq_source = None
        self.activity_track.set_equalizer(False)
        self.activity_track.set_data(0.0, 0.0, self.is_connected)

    def _eq_tick(self):
        if self.eq_source is not None:
            self.activity_track.push_spectrum(self.eq_source.levels())
            return

        # Demo fallback: a plausible spectrum shape so the egg still does
        # something visible. It reacts to nothing — it is pure animation.
        self.eq_demo_phase += 0.09
        bars = self.activity_track.num_bars
        levels = []
        for i in range(bars):
            tilt = 1.0 - (i / max(1, bars - 1)) * 0.65
            wave = (
                math.sin(self.eq_demo_phase * 1.7 + i * 0.55) * 0.35
                + math.sin(self.eq_demo_phase * 0.9 - i * 0.21) * 0.30
                + math.sin(self.eq_demo_phase * 3.3 + i * 1.31) * 0.20
            )
            levels.append(max(0.0, min(1.0, (0.36 + wave * 0.75) * tilt)))
        self.activity_track.push_spectrum(levels)

    def hideEvent(self, event):
        # Don't hold the mic / loopback device open while the window is hidden.
        self.stop_equalizer()
        super().hideEvent(event)

    def update_socks_label(self):
        try:
            data = load_config(self.app_core.config_path)
            client_conf = data.get("client", {})
            host = client_conf.get("socks_host", "127.0.0.1")
            port = client_conf.get("socks_port", 1080)
            self.lbl_socks.setText(f"SOCKS5 {host}:{port}")
        except:
            self.lbl_socks.setText("SOCKS5 127.0.0.1:1080")

    def hook_signals(self):
        self.signals.status_changed.connect(self.on_status_changed)
        self.signals.speed_updated.connect(self.on_speed_updated)
        self.signals.log_added.connect(self.on_log_added)

    def changeEvent(self, event):
        if event.type() == QEvent.ActivationChange:
            if not self.isActiveWindow() and self.isVisible():
                active_modal = QApplication.activeModalWidget() or QApplication.activeWindow()
                if not (active_modal and isinstance(active_modal, SettingsDialog)):
                    if self.settings_dialog and self.settings_dialog.isVisible():
                        self.settings_dialog.close()
                    self.hide()
        super().changeEvent(event)

    def on_connection_toggled(self, enabled: bool):
        self.app_core.worker.toggle_connection(enabled)
        if enabled:
            self._update_connection_label()
        else:
            self.on_status_changed(False, "")

    def on_autostart_toggled(self, enabled: bool):
        self.app_core.save_autostart(enabled)

    def toggle_settings(self):
        if self.settings_dialog and self.settings_dialog.isVisible():
            self.settings_dialog.close()
            self.settings_dialog = None
        else:
            self.settings_dialog = SettingsDialog(self.app_core, self)
            pos = self.mapToGlobal(QPoint(0, 0))
            self.settings_dialog.move(pos.x(), pos.y() + 115)
            self.settings_dialog.show()

    def _update_connection_label(self):
        is_ru = self.app_core.lang == "ru"
        if self.is_connected:
            text = "ПОДКЛЮЧЕНО" if is_ru else "CONNECTED"
        elif self.toggle_conn.isChecked():
            text = "ПОДКЛЮЧЕНИЕ" if is_ru else "CONNECTING"
        else:
            text = "ОТКЛЮЧЕНО" if is_ru else "DISCONNECTED"
        self.lbl_status.setText(text)

    def on_status_changed(self, connected: bool, _reason: str):
        # The switch owns the requested state, including between sessions.
        connected = connected and self.toggle_conn.isChecked()
        self.is_connected = connected
        is_ru = self.app_core.lang == "ru"
        self._update_connection_label()
        self.app_core.tray_icon.setIcon(self.app_core.generate_tray_icon(connected))
        if connected:
            self.status_dot.setStyleSheet(
                "background-color: #2F6FD0; border-radius: 4px;"
            )
            self.activity_track.set_data(0.0, 0.0, True)

            self.socks_wrapper.show()
            self.anim_group.stop()
            self.badge_anim.setStartValue(self.socks_wrapper.maximumHeight())
            self.badge_anim.setEndValue(24)
            self.opacity_anim.setStartValue(self.opacity_effect.opacity())
            self.opacity_anim.setEndValue(1.0)
            self.anim_group.start()
        else:
            self.status_dot.setStyleSheet(
                "background-color: #4C5564; border-radius: 4px;"
            )
            self.lbl_rx.setText("↓ 0.0 kbps")
            self.lbl_tx.setText("↑ 0.0 kbps")
            self.lbl_volume.setText("0.0")
            self.peak_speed_bps = 0.0
            peak_prefix = "пик" if is_ru else "peak"
            self.lbl_peak.setText(f"{peak_prefix} 0.0 kbps")
            prefix = "за сессию" if is_ru else "session"
            self.lbl_session.setText(f"{prefix} · 00:00")
            self.activity_track.set_data(0.0, 0.0, False)

            self.anim_group.stop()
            self.badge_anim.setStartValue(self.socks_wrapper.maximumHeight())
            self.badge_anim.setEndValue(0)
            self.opacity_anim.setStartValue(self.opacity_effect.opacity())
            self.opacity_anim.setEndValue(0.0)
            self.anim_group.start()

    def on_speed_updated(
        self,
        rx_bps: float,
        tx_bps: float,
        session_mb: float,
        duration_sec: int,
        is_active: bool,
    ):
        if not is_active or not self.is_connected:
            return

        def fmt_speed(bps):
            if bps >= 1024 * 1024:
                return f"{bps / (1024 * 1024):.1f} Mbps"
            return f"{bps / 1024:.0f} kbps"

        self.lbl_rx.setText(f"↓ {fmt_speed(rx_bps)}")
        self.lbl_tx.setText(f"↑ {fmt_speed(tx_bps)}")
        self.lbl_volume.setText(f"{session_mb:.1f}")

        is_ru = self.app_core.lang == "ru"
        unit_str = "MB" if not is_ru else "МВ"
        self.lbl_unit.setText(unit_str)

        # Roll over into H:MM:SS past the hour — otherwise a long session shows
        # a runaway minute count like "182:41".
        hours, rem = divmod(duration_sec, 3600)
        mins, secs = divmod(rem, 60)
        prefix = "за сессию" if is_ru else "session"
        if hours:
            self.lbl_session.setText(f"{prefix} · {hours}:{mins:02d}:{secs:02d}")
        else:
            self.lbl_session.setText(f"{prefix} · {mins:02d}:{secs:02d}")

        current_max_bps = max(rx_bps, tx_bps)
        if current_max_bps > self.peak_speed_bps:
            self.peak_speed_bps = current_max_bps
        peak_prefix = "пик" if is_ru else "peak"
        self.lbl_peak.setText(f"{peak_prefix} {fmt_speed(self.peak_speed_bps)}")

        scale_base = max(self.peak_speed_bps, 1024 * 1024)
        norm_rx = rx_bps / scale_base if rx_bps > 0 else 0.0
        norm_tx = tx_bps / scale_base if tx_bps > 0 else 0.0
        self.activity_track.set_data(norm_rx, norm_tx, True)

    def on_log_added(
        self,
        t_str: str,
        key: Optional[str],
        text_ru: str,
        text_en: str,
        is_error: bool,
        is_success: bool,
    ):
        dropped = len(self.logs_history) == self.logs_history.maxlen
        self.logs_history.append((t_str, key, text_ru, text_en, is_error, is_success))
        # Append just the new row instead of rebuilding the whole list: with a
        # long scrollback a full rebuild on every line is what makes the log
        # window stutter.
        if dropped:
            self._drop_oldest_row()
        self._append_row(
            (t_str, key, text_ru, text_en, is_error, is_success), scroll=True
        )

    def _drop_oldest_row(self):
        if self.log_container.count() <= 1:
            return
        item = self.log_container.takeAt(0)
        if item.widget():
            item.widget().deleteLater()
        elif item.layout():
            sub = item.layout()
            while sub.count():
                sub_item = sub.takeAt(0)
                if sub_item.widget():
                    sub_item.widget().deleteLater()

    def _append_row(self, entry, scroll=False):
        t_str, key, text_ru, text_en, is_error, is_success = entry
        is_ru = self.app_core.lang == "ru"

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)

        dot = QLabel("•", self.scroll_content)
        if is_error:
            dot_color = "#E05252"
        elif is_success or "установлено" in text_ru or "established" in text_en or "активен" in text_ru:
            dot_color = "#2ECC71"
        else:
            dot_color = "#8C96A5"
        dot.setStyleSheet(f"color: {dot_color}; font-size: 13px;")

        msg_text = text_ru if is_ru else text_en
        lbl_msg = QLabel(msg_text, self.scroll_content)
        lbl_msg.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        lbl_msg.setWordWrap(True)
        lbl_msg.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lbl_msg.setCursor(Qt.IBeamCursor)
        lbl_msg.setStyleSheet(
            f"color: {'#E05252' if is_error else '#D2D7E0'}; font-size: 11px;"
        )

        lbl_time = QLabel(t_str, self.scroll_content)
        lbl_time.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Preferred)
        lbl_time.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lbl_time.setStyleSheet(
            "color: #8F99A8; font-size: 10px; font-family: monospace;"
        )

        row.addWidget(dot, alignment=Qt.AlignTop)
        row.addWidget(lbl_msg, 1)
        row.addWidget(lbl_time, alignment=Qt.AlignTop)
        self.log_container.insertLayout(self.log_container.count() - 1, row)

        if scroll:
            QTimer.singleShot(
                50,
                lambda: self.scroll_area.verticalScrollBar().setValue(
                    self.scroll_area.verticalScrollBar().maximum()
                ),
            )

    def render_logs(self):
        """Full rebuild — used on language switch, not per incoming line."""
        while self.log_container.count() > 1:
            item = self.log_container.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
            elif item.layout():
                sub = item.layout()
                while sub.count():
                    sub_item = sub.takeAt(0)
                    if sub_item.widget():
                        sub_item.widget().deleteLater()

        for entry in self.logs_history:
            self._append_row(entry)

        QTimer.singleShot(
            50,
            lambda: self.scroll_area.verticalScrollBar().setValue(
                self.scroll_area.verticalScrollBar().maximum()
            ),
        )

    def _logs_as_text(self) -> str:
        is_ru = self.app_core.lang == "ru"
        lines = []
        for t_str, key, text_ru, text_en, is_error, is_success in self.logs_history:
            lines.append(f"[{t_str}] {text_ru if is_ru else text_en}")
        return "\n".join(lines)

    def copy_logs(self):
        QApplication.clipboard().setText(self._logs_as_text())

    def _log_context_menu(self, pos):
        is_ru = self.app_core.lang == "ru"
        menu = QMenu(self)
        menu.setStyleSheet(
            """
            QMenu { background-color: #13171F; border: 1px solid #1E232D;
                    color: #D6DCE7; font-size: 11px; padding: 4px; }
            QMenu::item { padding: 5px 16px; border-radius: 3px; }
            QMenu::item:selected { background-color: #2F6FD0; }
            """
        )
        act_copy = menu.addAction(
            "Копировать все логи" if is_ru else "Copy all logs"
        )
        act_clear = menu.addAction(
            "Очистить" if is_ru else "Clear"
        )
        chosen = menu.exec(self.scroll_area.viewport().mapToGlobal(pos))
        if chosen == act_copy:
            self.copy_logs()
        elif chosen == act_clear:
            self.logs_history.clear()
            self.render_logs()

    def apply_locale(self):
        is_ru = self.app_core.lang == "ru"
        self._update_connection_label()
        self.lbl_autostart.setText("Автозапуск" if is_ru else "Autostart")
        self.btn_settings.setText("Настройки" if is_ru else "Settings")
        self.btn_exit.setText("Выход" if is_ru else "Exit")
        self.render_logs()


# ============================================================================
# Main Application Controller & System Tray Engine
# ============================================================================
class SmtpTunnelTrayApp:
    def __init__(self, config_path: str = "config.yaml"):
        self.config_path = config_path
        self.app = QApplication(sys.argv)
        self.app.setQuitOnLastWindowClosed(False)

        self.lang = "ru"
        self.autostart_enabled = False
        self.autoconn_enabled = False
        self.load_app_settings()

        self.signals = BridgeSignals()
        self.stats = TunnelStats(self.signals)
        self.worker = AsyncTunnelWorker(
            self.config_path, self.stats, initial_active=self.autoconn_enabled
        )

        self.dashboard = TunnelDashboard(self, self.signals)
        self.tray_icon = QSystemTrayIcon()

        self.setup_tray_icon()
        self.setup_timer()

        self.app.installEventFilter(self.dashboard)

    def load_app_settings(self):
        try:
            if os.path.exists(self.config_path):
                data = load_config(self.config_path)
                ui_conf = data.get("ui", {})
                self.lang = ui_conf.get("language", "ru")
                self.autostart_enabled = ui_conf.get("autostart", False)
                self.autoconn_enabled = ui_conf.get("auto_connect", False)
        except Exception:
            pass

    def save_autostart(self, enabled: bool):
        self.autostart_enabled = enabled
        self._update_ui_config("autostart", enabled)

    def save_autoconn(self, enabled: bool):
        self.autoconn_enabled = enabled
        self._update_ui_config("auto_connect", enabled)

    def set_language(self, lang: str):
        self.lang = lang
        self._update_ui_config("language", lang)
        self.dashboard.apply_locale()

    def get_current_mode(self) -> str:
        try:
            if os.path.exists(self.config_path):
                data = load_config(self.config_path)
                return data.get("client", {}).get("mode", "socks")
        except Exception:
            pass
        return "socks"

    def save_mode(self, mode: str):
        self._update_client_config("mode", mode)
        # Re-apply live: bounce the session if connected, otherwise it takes
        # effect on the next connect.
        self.worker.restart_connection()

    def get_split_tunnel(self):
        if not os.path.exists(self.config_path):
            return SplitSettings()
        data = load_config(self.config_path)
        if not isinstance(data, dict) or not isinstance(data.get("client", {}), dict):
            raise ValueError("invalid client configuration")
        return SplitSettings.parse(data.get("client", {}).get("split_tunnel"))

    def save_split_tunnel(self, settings):
        path = os.path.abspath(self.config_path)
        data = load_config(path) if os.path.exists(path) else {}
        if not isinstance(data, dict) or not isinstance(data.get("client", {}), dict):
            raise ValueError("invalid client configuration")
        data.setdefault("client", {})["split_tunnel"] = settings.to_dict()
        pending = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=os.path.dirname(path),
                prefix=".smtptun-", suffix=".tmp", delete=False,
            ) as handle:
                pending = handle.name
                yaml.safe_dump(data, handle, allow_unicode=True)
            os.replace(pending, path)
        finally:
            if pending and os.path.exists(pending):
                os.unlink(pending)

    def _update_client_config(self, key: str, value):
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
            else:
                data = {}
            if "client" not in data:
                data["client"] = {}
            data["client"][key] = value
            with open(self.config_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(data, f)
        except Exception:
            pass

    def apply_connection_string(self, conn_str: str):
        """
        Decode a connection string and write server_host/server_port/username/
        secret into the active config.yaml, then reconnect. If the string
        carries the server's CA certificate, write it to a per-server file
        (ca-<host>.crt) next to the config and point ca_cert at it, so each
        server keeps its own trust and switching is a single paste. Returns
        (ok, message); message carries the error text when ok is False.
        """
        is_ru = self.lang == "ru"
        try:
            fields = decode_connection_string(conn_str)
        except ValueError as e:
            return False, (f"Неверная строка: {e}" if is_ru else str(e))

        ca_pem = fields.pop("ca_pem", None)

        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
            else:
                data = {}
            if "client" not in data:
                data["client"] = {}
            data["client"].update(fields)

            if ca_pem:
                host = fields["server_host"]
                safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in host)
                ca_dir = os.path.dirname(os.path.abspath(self.config_path))
                ca_path = os.path.join(ca_dir, f"ca-{safe}.crt")
                with open(ca_path, "w", encoding="utf-8") as f:
                    f.write(ca_pem)
                data["client"]["ca_cert"] = ca_path

            with open(self.config_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(data, f)
        except Exception as e:
            return False, (f"Не удалось сохранить: {e}" if is_ru else f"Could not save: {e}")

        # Re-apply live: bounce the session if connected, otherwise it takes
        # effect on the next connect.
        self.worker.restart_connection()
        return True, ""

    def _update_ui_config(self, key: str, value):
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
            else:
                data = {}
            if "ui" not in data:
                data["ui"] = {}
            data["ui"][key] = value
            with open(self.config_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(data, f)
        except Exception:
            pass

    def update_config_file(self, new_path: str):
        self.config_path = new_path
        self.worker.reload_config(new_path)
        self.dashboard.update_socks_label()

    def generate_tray_icon(self, active: bool = True) -> QIcon:
        pixmap = QPixmap(32, 32)
        pixmap.fill(Qt.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.Antialiasing)

        path = QPainterPath()
        path.addRoundedRect(QRectF(2, 2, 28, 28), 6, 6)
        painter.fillPath(path, QColor("#191B1F"))

        dot_color = QColor("#2F6FD0") if active else QColor("#5A6578")
        dot_path = QPainterPath()
        dot_path.addRoundedRect(QRectF(9, 9, 14, 14), 3, 3)
        painter.fillPath(dot_path, dot_color)
        painter.end()
        return QIcon(pixmap)

    def setup_tray_icon(self):
        self.tray_icon.setIcon(self.generate_tray_icon(self.dashboard.is_connected))
        self.tray_icon.setToolTip("SMTP Tunnel Client")

        menu = QMenu()
        menu.setStyleSheet(
            """
            QMenu {
                background-color: #13171F;
                border: 1px solid #1E232D;
                color: #D6DCE7;
                font-size: 11px;
                padding: 4px;
            }
            QMenu::item:selected {
                background-color: #2F6FD0;
                color: #FFFFFF;
            }
        """
        )
        self.action_show = QAction(
            "Показать" if self.lang == "ru" else "Show", menu
        )
        self.action_show.triggered.connect(self.toggle_dashboard)
        self.action_exit = QAction(
            "Выход" if self.lang == "ru" else "Exit", menu
        )
        self.action_exit.triggered.connect(self.quit_application)

        menu.addAction(self.action_show)
        menu.addSeparator()
        menu.addAction(self.action_exit)

        self.tray_icon.setContextMenu(menu)
        self.tray_icon.activated.connect(self.on_tray_activated)
        self.tray_icon.show()

    def on_tray_activated(self, reason):
        if reason in (
            QSystemTrayIcon.Trigger,
            QSystemTrayIcon.DoubleClick,
        ):
            self.toggle_dashboard()

    def toggle_dashboard(self):
        if self.dashboard.isVisible():
            if self.dashboard.settings_dialog and self.dashboard.settings_dialog.isVisible():
                self.dashboard.settings_dialog.close()
            self.dashboard.hide()
        else:
            geom = self.tray_icon.geometry()
            screen = QApplication.primaryScreen().availableGeometry()
            x = (
                geom.x() - self.dashboard.width() // 2
                if geom.x() > 0
                else screen.width() - self.dashboard.width() - 15
            )
            y = (
                geom.y() - self.dashboard.height() - 10
                if geom.y() > 0
                else screen.height() - self.dashboard.height() - 40
            )

            x = max(10, min(x, screen.width() - self.dashboard.width() - 10))
            y = max(10, min(y, screen.height() - self.dashboard.height() - 10))

            self.dashboard.move(x, y)
            self.dashboard.show()
            self.dashboard.raise_()
            self.dashboard.activateWindow()

    def setup_timer(self):
        self.timer = QTimer()
        self.timer.timeout.connect(self.on_poll_tick)
        self.timer.start(1000)

    def on_poll_tick(self):
        rx, tx, mb, duration, is_active = self.stats.tick_speed()
        self.signals.speed_updated.emit(rx, tx, mb, duration, is_active)

    def quit_application(self):
        try:
            self.dashboard.stop_equalizer()
        except Exception:
            pass
        self.worker.running = False
        self.worker.toggle_connection(False)
        if getattr(self.worker, "router", None):
            try:
                self.worker.router.revert()
            except Exception:
                pass
        self.tray_icon.hide()
        QApplication.quit()

    def run(self):
        self.worker.start()
        self.dashboard.toggle_conn.setChecked(self.autoconn_enabled)
        return self.app.exec()


# ============================================================================
# Entry Point
# ============================================================================
if __name__ == "__main__":
    if "--diagnose-audio" in sys.argv:
        import argparse
        from audio_diagnostics import run as diagnose_audio

        parser = argparse.ArgumentParser(description="Audio capture diagnostics")
        parser.add_argument("--diagnose-audio", required=True, metavar="REPORT_JSON")
        parser.add_argument("--test-tone", action="store_true")
        args = parser.parse_args()
        sys.exit(diagnose_audio(AudioSpectrumSource, args.diagnose_audio, args.test_tone))

    cfg_file = "config.yaml"
    if len(sys.argv) > 1 and sys.argv[1].endswith((".yaml", ".yml")):
        cfg_file = sys.argv[1]
    cfg_file = resolve_config_path(cfg_file)

    app = SmtpTunnelTrayApp(config_path=cfg_file)
    sys.exit(app.run())
