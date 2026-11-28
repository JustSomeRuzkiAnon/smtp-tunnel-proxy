"""
proxy_modes.py — routing modes for the SMTP-tunnel client.

Two managers that sit on top of the existing local SOCKS5 listener
(SOCKS5Server on socks_host:socks_port):

  * SystemProxyManager — "global proxy" mode. Points the OS-wide proxy
    setting at the local SOCKS listener, then restores the previous
    setting on stop / process exit. No admin rights. Covers only apps
    that honor the system proxy.

  * TunManager — "tunnel" (TUN) mode. Launches a bundled `tun2socks`
    binary that turns a virtual TUN interface into a SOCKS5 client and
    routes the whole system through it. Requires admin/root and a
    tun2socks binary.

Neither manager touches the tunnel wire protocol — both just wrap the
already-running 127.0.0.1:SOCKS listener.
"""

import atexit
import ipaddress
import json
import os
import platform
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from split_tunnel import sing_box_config


# ============================================================================
# Small helpers
# ============================================================================
_IS_WINDOWS = platform.system() == "Windows"
# CREATE_NO_WINDOW keeps console helpers (route/netsh/ip/powershell) from
# flashing a black window on Windows.
_NO_WINDOW = 0x08000000 if _IS_WINDOWS else 0


def _startupinfo():
    if not _IS_WINDOWS:
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0  # SW_HIDE
    return si


def _run(cmd, capture=False, timeout=15, encoding=None):
    """subprocess.run with no console window; never raises on non-zero."""
    return subprocess.run(
        cmd,
        stdout=(subprocess.PIPE if capture else subprocess.DEVNULL),
        stderr=(subprocess.PIPE if capture else subprocess.DEVNULL),
        creationflags=_NO_WINDOW,
        startupinfo=_startupinfo(),
        text=True,
        encoding=encoding,
        check=False,
        timeout=timeout,
    )


def _log(stats, ru, en, error=False, success=False):
    if stats is not None:
        stats.emit_log(None, ru, en, is_error=error, is_success=success)


def resource_dir() -> str:
    """
    Directory where bundled resources live.

    In a PyInstaller one-file build the payload is unpacked to sys._MEIPASS at
    runtime; from source it's the directory of the launching script.
    """
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return meipass
    return os.path.dirname(os.path.abspath(sys.argv[0]))


def _windows_iface_names():
    result = _run(["netsh", "interface", "show", "interface"],
                  capture=True, encoding="oem")
    if result.returncode:
        raise RuntimeError("netsh could not list network interfaces")
    # Each displayed column is padded with spaces, including localized headers.
    return {
        columns[3] for line in result.stdout.splitlines()
        if len(columns := re.split(r" {2,}", line.strip(), maxsplit=3)) == 4
    }


def is_admin() -> bool:
    """True if the current process has admin (Windows) / root (POSIX) rights."""
    try:
        if _IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """
    Relaunch the current program elevated.

    Returns True if a relaunch was *initiated* (the caller should then quit its
    own instance). On non-Windows there is no silent GUI elevation path, so it
    returns False and the caller should tell the user to start it with sudo/root.
    """
    try:
        if _IS_WINDOWS:
            import ctypes
            params = " ".join(f'"{a}"' for a in sys.argv[1:])
            # sys.executable is the .exe for a frozen build, python for source.
            ret = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, params, None, 1
            )
            return int(ret) > 32  # ShellExecute returns >32 on success
        return False
    except Exception:
        return False


# ============================================================================
# Global proxy mode  (system proxy setting -> local SOCKS)
# ============================================================================
class SystemProxyManager:
    """Set/revert the OS system SOCKS proxy to the local listener."""

    def __init__(self, host: str, port: int, stats=None):
        self.host = host or "127.0.0.1"
        self.port = int(port)
        self.stats = stats
        self.os = platform.system()
        self._applied = False
        self._prev = None  # platform-specific saved state

    # -- public ---------------------------------------------------------
    def apply(self):
        if self._applied:
            return
        try:
            if self.os == "Windows":
                self._apply_windows()
            elif self.os == "Darwin":
                self._apply_macos()
            else:
                self._apply_linux()
            self._applied = True
            atexit.register(self.revert)  # safety net on hard exit
            _log(self.stats, "Системный прокси включён",
                 "System proxy enabled", success=True)
        except Exception as e:
            _log(self.stats, f"Системный прокси: ошибка {e}",
                 f"System proxy error: {e}", error=True)

    def revert(self):
        if not self._applied:
            return
        try:
            if self.os == "Windows":
                self._revert_windows()
            elif self.os == "Darwin":
                self._revert_macos()
            else:
                self._revert_linux()
            _log(self.stats, "Системный прокси выключен",
                 "System proxy disabled")
        except Exception as e:
            _log(self.stats, f"Системный прокси: ошибка сброса {e}",
                 f"System proxy revert error: {e}", error=True)
        finally:
            self._applied = False

    # -- Windows (WinINET registry) ------------------------------------
    def _apply_windows(self):
        import winreg
        KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_ALL_ACCESS)
        try:
            self._prev = (self._reg_get(k, "ProxyEnable"),
                          self._reg_get(k, "ProxyServer"))
            # `socks=` prefix => route everything through the SOCKS listener.
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ,
                              f"socks={self.host}:{self.port}")
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        finally:
            winreg.CloseKey(k)
        self._wininet_refresh()

    def _revert_windows(self):
        import winreg
        KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_ALL_ACCESS)
        try:
            prev_enable, prev_server = self._prev or (0, "")
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD,
                              int(prev_enable or 0))
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ,
                              prev_server or "")
        finally:
            winreg.CloseKey(k)
        self._wininet_refresh()

    @staticmethod
    def _reg_get(k, name):
        import winreg
        try:
            return winreg.QueryValueEx(k, name)[0]
        except FileNotFoundError:
            return None

    @staticmethod
    def _wininet_refresh():
        import ctypes
        INTERNET_OPTION_SETTINGS_CHANGED = 39
        INTERNET_OPTION_REFRESH = 37
        w = ctypes.windll.wininet
        w.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        w.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)

    # -- macOS (networksetup) ------------------------------------------
    def _macos_services(self):
        out = subprocess.check_output(
            ["networksetup", "-listallnetworkservices"], text=True)
        # first line is a header; disabled services are prefixed with '*'
        return [ln for ln in out.splitlines()[1:] if ln and not ln.startswith("*")]

    def _apply_macos(self):
        self._prev = self._macos_services()
        for svc in self._prev:
            _run(["networksetup", "-setsocksfirewallproxy",
                  svc, self.host, str(self.port)])
            _run(["networksetup", "-setsocksfirewallproxystate", svc, "on"])

    def _revert_macos(self):
        for svc in (self._prev or self._macos_services()):
            _run(["networksetup", "-setsocksfirewallproxystate", svc, "off"])

    # -- Linux (GNOME gsettings; adjust for other DEs) -----------------
    def _apply_linux(self):
        g = ["gsettings", "set"]
        _run(g + ["org.gnome.system.proxy.socks", "host", self.host])
        _run(g + ["org.gnome.system.proxy.socks", "port", str(self.port)])
        _run(g + ["org.gnome.system.proxy", "mode", "manual"])

    def _revert_linux(self):
        _run(["gsettings", "set", "org.gnome.system.proxy", "mode", "none"])


# ============================================================================
# DNS-over-TCP forwarder (so DNS is tunneled, not lost on UDP)
# ============================================================================
DNS_SENTINEL = "_dns.tunnel"   # asks the server to use its own resolver


class DnsForwarder:
    """
    Tiny local resolver: listens on 127.0.0.1:53 (UDP) and forwards each query
    over TCP to an upstream resolver *through the SOCKS proxy*. The tunnel's
    SOCKS is TCP-only, so plain UDP DNS to a public resolver fails in TUN mode;
    relaying over TCP (SOCKS CONNECT) fixes resolution and keeps it tunneled.

    Best-effort: if it can't bind :53 it returns False from start() and the
    caller leaves the system DNS untouched (resolution keeps working, possibly
    leaking, but nothing breaks).
    """

    LISTEN = ("127.0.0.1", 53)

    def __init__(self, socks_host, socks_port, upstream="1.1.1.1", stats=None):
        self.socks_host = socks_host or "127.0.0.1"
        self.socks_port = int(socks_port)
        self.upstream = upstream
        self.stats = stats
        self.sock = None
        self.thread = None
        self.running = False
        self._last_stage = "connect"
        self.cache = {}            # (qname, qtype) -> (expiry, full_response)
        self.cache_lock = threading.Lock()
        self.cache_ttl = 60
        # Prefer resolving on the server (no hard-coded public DNS). Older
        # servers don't know the sentinel; the first failure latches this off
        # and we fall back to `upstream` for the rest of the session.
        self.server_side = True

    def start(self) -> bool:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # Windows: a reply sent to a client that already closed its port
            # draws an ICMP port-unreachable, and the NEXT recvfrom() on this
            # socket then raises WSAECONNRESET (WinError 10054). Disabling
            # SIO_UDP_CONNRESET stops that so the recv loop can't be killed by
            # a stale bounce. No-op on non-Windows.
            if hasattr(socket, "SIO_UDP_CONNRESET"):
                try:
                    s.ioctl(socket.SIO_UDP_CONNRESET, False)
                except Exception:
                    pass
            s.bind(self.LISTEN)
            s.settimeout(0.5)
            self.sock = s
            self.running = True
            self.thread = threading.Thread(target=self._loop, daemon=True)
            self.thread.start()
            return True
        except Exception as e:
            _log(self.stats, f"DNS-форвардер не запущен: {e}",
                 f"DNS forwarder not started: {e}", error=True)
            if self.sock:
                try:
                    self.sock.close()
                except Exception:
                    pass
                self.sock = None
            self.running = False
            return False

    def stop(self):
        self.running = False
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
        if self.thread:
            self.thread.join(timeout=2)
            self.thread = None

    def _loop(self):
        while self.running and self.sock:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except ConnectionResetError:
                # Windows ICMP-unreachable artifact from a prior reply to a
                # client that had already closed its port. Transient — keep
                # serving instead of killing DNS for the whole session.
                continue
            except OSError:
                if not self.running or self.sock is None:
                    break        # real shutdown (socket closed by stop())
                continue          # transient error — do not die
            threading.Thread(target=self._handle, args=(data, addr),
                             daemon=True).start()

    def _handle(self, query, addr):
        try:
            txid, key = self._parse_key(query)
            # Serve from cache (rewriting the transaction id) to cut tunnel load
            # and latency under the browser's bursts of parallel queries.
            if key:
                with self.cache_lock:
                    ent = self.cache.get(key)
                if ent and ent[0] > time.time():
                    if self.sock:
                        self.sock.sendto(txid + ent[1][2:], addr)
                    return
            # Ask the server to resolve with its own DNS first; only fall back
            # to the configured upstream if this server doesn't support it.
            resp = None
            if self.server_side:
                resp = self._resolve_over_socks(query, DNS_SENTINEL)
                if not resp:
                    self.server_side = False
                    _log(self.stats,
                         "DNS: сервер не поддерживает серверный резолв, "
                         f"переключаюсь на {self.upstream}",
                         "DNS: server-side resolve unsupported, falling back "
                         f"to {self.upstream}")
            # One retry: a single dropped channel under load shouldn't surface
            # to the browser as an unanswered query (-> DNS_PROBE).
            if not resp:
                resp = self._resolve_over_socks(query)
            if not resp:
                resp = self._resolve_over_socks(query)
            if resp:
                if key:
                    with self.cache_lock:
                        self.cache[key] = (time.time() + self.cache_ttl, resp)
                if self.sock:
                    self.sock.sendto(resp, addr)
        except Exception:
            pass

    @staticmethod
    def _parse_key(query):
        """(txid_bytes, (qname_lower, qtype_bytes)) or (txid, None) on parse fail."""
        try:
            txid = query[:2]
            i = 12
            labels = []
            while True:
                ln = query[i]
                if ln == 0:
                    i += 1
                    break
                labels.append(query[i + 1:i + 1 + ln].lower())
                i += 1 + ln
            qtype = query[i:i + 2]
            return txid, (b".".join(labels), qtype)
        except Exception:
            return query[:2], None

    def _resolve_over_socks(self, query, target=None, timeout=4):
        """
        Run one DNS-over-TCP exchange through the tunnel.

        `target` is the resolver to reach. DNS_SENTINEL asks the server to use
        its OWN system resolver (no hard-coded public DNS); anything else is
        dialed literally as an IPv4 address.
        """
        target = target or self.upstream
        stage = "connect"
        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        c.settimeout(timeout)
        try:
            c.connect((self.socks_host, self.socks_port))
            stage = "greet"
            c.sendall(b"\x05\x01\x00")                      # greeting, no auth
            if self._recvn(c, 2) != b"\x05\x00":
                self._last_stage = "greet"
                return None
            stage = "connect_cmd"
            if target == DNS_SENTINEL:
                name = target.encode()
                c.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name
                          + struct.pack(">H", 53))          # ATYP_DOMAIN
            else:
                c.sendall(b"\x05\x01\x00\x01"
                          + socket.inet_aton(target)
                          + struct.pack(">H", 53))          # CONNECT target:53
            rep = self._recvn(c, 10)                        # IPv4 bnd reply
            if not rep or rep[1] != 0x00:
                self._last_stage = "connect_reply"
                return None
            stage = "send_query"
            # TCP DNS frames the message with a 2-byte length prefix.
            c.sendall(struct.pack(">H", len(query)) + query)
            stage = "read_len"
            head = self._recvn(c, 2)
            if not head:
                self._last_stage = "read_len"
                return None
            stage = "read_body"
            length = struct.unpack(">H", head)[0]
            body = self._recvn(c, length)
            self._last_stage = "ok" if body else "read_body"
            return body
        except Exception:
            self._last_stage = stage
            return None
        finally:
            try:
                c.close()
            except Exception:
                pass

    @staticmethod
    def _build_query(name):
        """Minimal DNS A-record query for `name`."""
        txid = os.urandom(2)
        header = txid + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" * 3
        q = b""
        for label in name.split("."):
            q += bytes([len(label)]) + label.encode()
        q += b"\x00" + b"\x00\x01" + b"\x00\x01"
        return txid, header + q

    def selftest(self, name="cloudflare.com"):
        """
        Resolve a known name through the tunnel to confirm DNS actually works
        before we point the OS at this forwarder. Returns True on success.
        """
        self._last_stage = "connect"
        txid, query = self._build_query(name)
        resp = self._resolve_over_socks(query)
        ok = bool(resp) and len(resp) >= 12 and resp[:2] == txid
        if not ok:
            _log(self.stats,
                 f"Туннельный DNS не отвечает (этап: {self._last_stage})",
                 f"Tunneled DNS not responding (stage: {self._last_stage})",
                 error=True)
        return ok

    @staticmethod
    def _recvn(sock, n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf


# ============================================================================
# Tunnel (TUN) mode  (tun2socks -> local SOCKS)
# ============================================================================
class ZapretGuard:
    """
    Suspends zapret (winws.exe) for the lifetime of a TUN session, then puts
    it back exactly as it was.

    Why: zapret hooks outbound TCP/UDP 80/443 with WinDivert and rewrites those
    packets (fake/multisplit, fake-tls, fake-stun...). In TUN mode the browser's
    packets pass through that hook BEFORE reaching the tun2socks adapter, so the
    tunnel faithfully carries already-mangled bytes — a fake STUN blob lands in
    the middle of a TLS handshake and the site answers with an alert. The two
    tools cannot both own port 443 traffic, and while our tunnel is up zapret is
    redundant anyway: the tunnel is itself the circumvention.

    Two install shapes are handled:
      * service      -> sc stop / sc start (settings are baked into the service)
      * bare process -> the exact command line and working dir are captured via
                        WMI first, then the process is killed and later relaunched
                        with that identical command line. This is what makes
                        manually started (.bat) setups restorable without asking
                        the user to configure anything.
    """

    PROC = "winws.exe"

    def __init__(self, stats=None):
        self.stats = stats
        self.services = []      # service names we stopped
        self.procs = []        # {cmdline, cwd} we killed
        self.close_filtered = None
        self._suspended = False

    # -- discovery ------------------------------------------------------
    def _ps(self, script: str) -> str:
        """Run a PowerShell snippet, return stdout ('' on any failure)."""
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True, text=True, timeout=15,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return out.stdout or ""
        except Exception:
            return ""

    def _find_services(self):
        """Running services whose image path points at winws.exe."""
        out = self._ps(
            "Get-CimInstance Win32_Service | "
            "Where-Object { $_.PathName -like '*winws*' -and $_.State -eq 'Running' } | "
            "ForEach-Object { $_.Name }"
        )
        return [ln.strip() for ln in out.splitlines() if ln.strip()]

    def _find_procs(self):
        """Running winws.exe instances with full command line + exe dir."""
        out = self._ps(
            "Get-CimInstance Win32_Process -Filter \"Name='winws.exe'\" | "
            "ForEach-Object { $_.ProcessId.ToString() + '|' + "
            "$_.ExecutablePath + '|' + $_.CommandLine }"
        )
        found = []
        for line in out.splitlines():
            parts = line.strip().split("|", 2)
            if len(parts) == 3 and parts[2]:
                exe_path = parts[1]
                found.append({
                    "cmdline": parts[2],
                    "cwd": os.path.dirname(exe_path) if exe_path else None,
                })
        return found

    def detect(self) -> bool:
        """
        True if zapret appears to be running. Uses tasklist rather than WMI:
        this runs on the UI path (mode-switch dialog) and PowerShell startup
        costs a visible second. A zapret service also runs winws.exe, so
        checking the process alone is sufficient here.
        """
        if os.name != "nt":
            return False
        try:
            out = subprocess.run(
                ["tasklist", "/FI", f"IMAGENAME eq {self.PROC}", "/NH"],
                capture_output=True, text=True, timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return self.PROC.lower() in (out.stdout or "").lower()
        except Exception:
            return False

    # -- suspend / restore ----------------------------------------------
    def suspend(self):
        """Stop zapret, remembering how to bring it back."""
        if os.name != "nt" or self._suspended:
            return
        # Fast tasklist probe first: when zapret isn't running (the common
        # case) this skips several PowerShell/WMI spawns worth ~2s.
        if not self.detect():
            return
        self.services = self._find_services()
        # Capture command lines BEFORE stopping anything: once the service is
        # stopped its child winws.exe is gone and the args are unrecoverable.
        proc_snapshot = self._find_procs()

        for svc in self.services:
            _run(["sc", "stop", svc])

        # Anything still alive was started by hand (a .bat), not by a service.
        time.sleep(0.4)
        survivors = self._find_procs()
        if survivors:
            self.procs = survivors if survivors else proc_snapshot
            _run(["taskkill", "/IM", self.PROC, "/F"])

        if self.services or self.procs:
            self._suspended = True
            _log(self.stats,
                 "zapret приостановлен на время TUN-сессии",
                 "zapret suspended for this TUN session")

    def restore(self):
        """Put zapret back the way it was found."""
        if not self._suspended:
            return
        try:
            if self.close_filtered is not None:
                self.close_filtered()
                self.close_filtered = None
            for svc in self.services:
                _run(["sc", "start", svc])
            for p in self.procs:
                try:
                    # Give it a real console window, minimized — mirroring the
                    # launcher's `start "zapret: ..." /min`. Without a window
                    # the user has no way to close winws.exe afterwards.
                    si = subprocess.STARTUPINFO()
                    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                    si.wShowWindow = 7  # SW_SHOWMINNOACTIVE
                    subprocess.Popen(
                        p["cmdline"],
                        cwd=p.get("cwd") or None,
                        startupinfo=si,
                        creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
                        close_fds=True,
                    )
                except Exception:
                    pass
            _log(self.stats, "zapret восстановлен", "zapret restored")
        except Exception as e:
            _log(self.stats,
                 f"zapret: не удалось восстановить ({e}) — запустите вручную",
                 f"zapret: restore failed ({e}) — please start it manually",
                 error=True)
        finally:
            self._suspended = False
            self.services = []
            self.procs = []

    def exclude_interface(self, name, directory):
        """Keep a standalone zapret profile active on interfaces other than TUN."""
        if not self.detect():
            return
        try:
            profiles = self._find_procs()
            if len(profiles) != 1 or self._find_services():
                raise RuntimeError("expected one standalone winws profile")
            profile = profiles[0]
            command, cwd = profile["cmdline"], profile["cwd"]
            table = _run(["netsh", "interface", "ipv4", "show", "interfaces"],
                         capture=True, encoding="oem").stdout
            match = re.search(rf"^\s*(\d+)\s+.*[ \t]{re.escape(name)}[ \t]*$", table, re.M)
            if match is None:
                raise RuntimeError("TUN interface index not found")
            original = directory / "winws-original.filter"
            filtered = directory / "winws-tun-excluded.filter"
            check = directory / "winws-verified.filter"

            def export(args, path):
                try:
                    subprocess.run(
                        args + f' "--wf-save={path}"', cwd=cwd, capture_output=True,
                        check=True, timeout=4, creationflags=_NO_WINDOW,
                    )
                except subprocess.SubprocessError:
                    raise RuntimeError("could not export the winws filter") from None
                return path.read_text(encoding="utf-8").strip()

            expression = f"(ifIdx != {int(match[1])}) and ({export(command, original)})"
            filtered.write_text(expression, encoding="utf-8")
            restricted = command + f' "--wf-raw=@{filtered}"'
            if export(restricted, check) != expression or self._find_procs() != profiles:
                raise RuntimeError("winws filter validation failed or the running profile changed")
            self.suspend()
            if not self._suspended or self.services or self.procs != profiles or self.detect():
                raise RuntimeError("could not pause the original profile")
            proc = subprocess.Popen(
                restricted, cwd=cwd, creationflags=subprocess.CREATE_NEW_CONSOLE,
            )
            try:
                self.close_filtered = _own_windows_process(proc)
            except OSError:
                proc.terminate()
                raise
            time.sleep(0.25)
            if proc.poll() is not None:
                raise RuntimeError(f"winws exited ({proc.returncode})")
        except (OSError, RuntimeError, UnicodeError, subprocess.SubprocessError) as error:
            self.restore()
            _log(self.stats, f"zapret: не удалось исключить TUN из фильтра ({error})",
                 f"zapret: could not exclude TUN from the filter ({error})", error=True)
        else:
            _log(self.stats, "zapret исключает трафик виртуального адаптера TUN",
                 "zapret excludes traffic on the virtual TUN adapter")


class TunManager:
    """
    Route the whole system through the local SOCKS via a TUN device.

    Requires: admin/root, and a `tun2socks` binary (bundled by the build, or on
    PATH). Flow:
      1. resolve the tunnel server IP (to keep a direct route to it)
      2. pin: server_ip -> original default gateway            (anti-loop)
      3. start tun2socks -> local SOCKS, wait for the TUN adapter to appear
      4. give the adapter an address and steer traffic into it with a
         split default route (0.0.0.0/1 + 128.0.0.0/1), leaving the real
         default route untouched so restore is trivial
      5. best-effort: point DNS through the tunnel
      6. on stop: kill tun2socks, delete our routes, drop the server pin
    """

    TUN_NAME = "smtptun0"
    TUN_ADDR = "10.72.0.2"
    TUN_MASK = "255.255.255.0"
    TUN_GW = "10.72.0.1"
    TUN_MTU = 1400
    DNS = "1.1.1.1"
    BLOCK_QUIC = True  # block UDP/443 so browsers use HTTP/2-over-TCP (see apply)

    def __init__(self, socks_host, socks_port, server_host, stats=None,
                 tun2socks_path=None):
        self.socks_host = socks_host or "127.0.0.1"
        self.socks_port = int(socks_port)
        self.server_host = server_host
        self.stats = stats
        self.os = platform.system()
        self.proc = None
        self.server_ip = None
        self.orig_gw = None
        self.iface = self.TUN_NAME  # real adapter name, resolved at apply()
        self.dns_fwd = None
        self._log_path = None
        self._applied = False
        self.zapret = ZapretGuard(stats)
        self.bin = tun2socks_path or self._find_binary()

    # -- discovery ------------------------------------------------------
    def _find_binary(self):
        name = "tun2socks.exe" if self.os == "Windows" else "tun2socks"
        for base in (resource_dir(),
                     os.path.dirname(os.path.abspath(sys.argv[0]))):
            cand = os.path.join(base, name)
            if os.path.exists(cand):
                return cand
        return shutil.which(name)

    def available(self):
        return bool(self.bin)

    def _device_arg(self):
        # Windows/Linux accept an arbitrary tun name; macOS assigns utunN.
        if self.os == "Darwin":
            return "tun://utun"
        return f"tun://{self.TUN_NAME}"

    # -- public ---------------------------------------------------------
    def apply(self):
        if self._applied:
            return
        if not self.bin:
            _log(self.stats, "TUN: не найден tun2socks",
                 "TUN: tun2socks binary not found", error=True)
            return
        if not is_admin():
            _log(self.stats, "TUN: нужны права администратора",
                 "TUN: administrator rights required", error=True)
            return
        try:
            self.server_ip = self._resolve(self.server_host)
            self.orig_gw = self._default_gateway()
            if not self.orig_gw:
                _log(self.stats, "TUN: не найден шлюз по умолчанию",
                     "TUN: default gateway not found", error=True)
                return
            self._pin_server_route()      # keep the tunnel's own link direct

            # zapret rewrites outbound 80/443 before those packets reach the
            # TUN adapter, so the tunnel would carry mangled TLS. Park it.
            self.zapret.suspend()

            before = self._iface_names()  # snapshot to spot the new adapter
            self._start_tun2socks()

            # Just enough to catch an immediate death (missing wintun.dll, no
            # rights, bad flags). The adapter itself is waited for by
            # _detect_new_iface, which also aborts if the process exits — no
            # need to burn a fixed second here.
            time.sleep(0.25)
            if self.proc.poll() is not None:
                detail = self._read_log_tail()
                _log(self.stats,
                     f"TUN: tun2socks завершился ({detail})",
                     f"TUN: tun2socks exited ({detail})",
                     error=True)
                self.revert()
                return

            # Use whatever adapter actually appeared, not a hard-coded name —
            # tun2socks may name it differently across versions.
            found = self._detect_new_iface(before)
            if not found:
                detail = self._read_log_tail()
                _log(self.stats,
                     f"TUN: интерфейс не появился ({detail})",
                     f"TUN: interface did not come up ({detail})",
                     error=True)
                self.revert()
                return
            self.iface = found

            self._configure_iface()
            self._set_default_via_tun()
            self._set_dns()
            # UDP is tunneled for DNS/WebRTC/etc., but QUIC (UDP/443) is
            # deliberately blocked: carrying QUIC over a TCP tunnel is
            # "TCP-over-TCP" and starves the shared link, so we force browsers
            # to fall back to HTTP/2 over TCP. Toggle with BLOCK_QUIC.
            if self.BLOCK_QUIC:
                self._block_quic()
            self._applied = True
            atexit.register(self.revert)
            _log(self.stats, "TUN-режим включён", "TUN mode enabled", success=True)
        except Exception as e:
            _log(self.stats, f"TUN: ошибка {e}", f"TUN error: {e}", error=True)
            self.revert()

    def revert(self):
        if not self._applied and self.proc is None:
            return
        try:
            self._unblock_quic()
            self._restore_dns()
            self._restore_default()
            self._stop_tun2socks()
            self._unpin_server_route()
            self.zapret.restore()
            _log(self.stats, "TUN-режим выключен", "TUN mode disabled")
        except Exception as e:
            _log(self.stats, f"TUN: ошибка сброса {e}",
                 f"TUN revert error: {e}", error=True)
        finally:
            self._applied = False

    # -- process --------------------------------------------------------
    def _start_tun2socks(self):
        cmd = [
            self.bin,
            "-device", self._device_arg(),
            "-proxy", f"socks5://{self.socks_host}:{self.socks_port}",
        ]
        fd, self._log_path = tempfile.mkstemp(prefix="tun2socks_", suffix=".log")
        logf = os.fdopen(fd, "w")
        # Launch from the binary's own dir so a co-located wintun.dll resolves.
        self.proc = subprocess.Popen(
            cmd,
            cwd=os.path.dirname(self.bin) or None,
            stdout=logf,
            stderr=subprocess.STDOUT,
            creationflags=_NO_WINDOW,
            startupinfo=_startupinfo(),
        )

    def _stop_tun2socks(self):
        if self.proc and self.proc.poll() is None:
            try:
                if self.os == "Windows":
                    self.proc.terminate()
                else:
                    self.proc.send_signal(signal.SIGTERM)
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        self.proc = None
        if self._log_path and os.path.exists(self._log_path):
            try:
                os.remove(self._log_path)
            except Exception:
                pass
        self._log_path = None

    def _read_log_tail(self, n=200):
        try:
            with open(self._log_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().strip().splitlines()
            for line in reversed(lines):
                if "[ENGINE] failed to start:" in line:
                    return line.split("[ENGINE] failed to start:", 1)[1].strip().rstrip('"')[:n]
            return " ".join(lines)[-n:] if lines else "no output"
        except Exception:
            return "no output"

    # -- interface / routing -------------------------------------------
    @staticmethod
    def _resolve(host):
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            return socket.gethostbyname(host)

    def _iface_names(self):
        """Current network interface names (best-effort, no window flashing)."""
        try:
            if self.os == "Windows":
                # netsh, not PowerShell: this runs in the adapter-detection
                # poll loop, and a PowerShell cold start (~1s) per iteration is
                # most of the TUN start-up delay. netsh answers in ~30ms.
                # Hidden netsh uses the Windows OEM code page. Columns are
                # padded with spaces, while localized labels may contain spaces.
                return _windows_iface_names()
            if self.os == "Darwin":
                r = _run(["ifconfig", "-l"], capture=True)
                return set((r.stdout or "").split())
            r = _run(["ip", "-o", "link", "show"], capture=True)
            names = set()
            for line in (r.stdout or "").splitlines():
                parts = line.split(":")
                if len(parts) >= 2:
                    names.add(parts[1].strip().split("@")[0])
            return names
        except Exception:
            return set()

    def _detect_new_iface(self, before, timeout=8.0):
        """
        Return the name of the interface tun2socks created, detected as the one
        that appeared after start-up. Robust to tun2socks renaming the adapter
        between versions. Prefers a tun-looking name if several appear.
        """
        preferred = ("smtptun0", "wintun", "tun2socks", "utun", "tun")
        end = time.time() + timeout
        while time.time() < end:
            if self.proc.poll() is not None:
                return None
            new = self._iface_names() - before
            if new:
                for p in preferred:
                    for n in new:
                        if p in n.lower():
                            return n
                return sorted(new)[0]
            time.sleep(0.15)
        return None

    def _default_gateway(self):
        if self.os == "Windows":
            # `route print` is native and ~30ms; the PowerShell equivalent costs
            # about a second of start-up, and this sits on the TUN apply path.
            # Pick the 0.0.0.0 route with the lowest metric, skipping our own
            # split routes (gateway on the tun device) if a stale one lingers.
            r = _run(["route", "print", "-4", "0.0.0.0"], capture=True)
            best, best_metric = None, None
            for line in (r.stdout or "").splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    try:
                        metric = int(parts[4])
                    except ValueError:
                        continue
                    if gw.lower() in ("on-link", "оn-link"):
                        continue
                    if best_metric is None or metric < best_metric:
                        best, best_metric = gw, metric
            if best:
                return best
            # Fall back to PowerShell if the table couldn't be parsed (odd
            # locale, unusual routing setup).
            r = _run(["powershell", "-NoProfile", "-Command",
                      "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' "
                      "| Sort-Object RouteMetric | Select-Object -First 1)"
                      ".NextHop"], capture=True)
            gw = (r.stdout or "").strip()
            return gw or None
        if self.os == "Darwin":
            r = _run(["route", "-n", "get", "default"], capture=True)
            for line in (r.stdout or "").splitlines():
                if "gateway:" in line:
                    return line.split(":", 1)[1].strip()
            return None
        r = _run(["ip", "route", "show", "default"], capture=True)
        parts = (r.stdout or "").split()
        return parts[2] if "via" in parts else None

    def _configure_iface(self):
        if self.os == "Windows":
            _run(["netsh", "interface", "ip", "set", "address",
                  f"name={self.iface}", "static",
                  self.TUN_ADDR, self.TUN_MASK])
            # Conservative MTU avoids oversized segments stalling/breaking TLS.
            _run(["netsh", "interface", "ipv4", "set", "subinterface",
                  self.iface, f"mtu={self.TUN_MTU}", "store=active"])
        elif self.os == "Darwin":
            _run(["ifconfig", self.iface, self.TUN_ADDR, self.TUN_GW, "up"])
            _run(["ifconfig", self.iface, "mtu", str(self.TUN_MTU)])
        else:
            _run(["ip", "addr", "add", f"{self.TUN_ADDR}/24",
                  "dev", self.iface])
            _run(["ip", "link", "set", self.iface, "mtu", str(self.TUN_MTU)])
            _run(["ip", "link", "set", self.iface, "up"])

    def _pin_server_route(self):
        if not (self.server_ip and self.orig_gw):
            return
        ip, gw = self.server_ip, self.orig_gw
        if self.os == "Windows":
            _run(["route", "add", ip, "mask", "255.255.255.255", gw, "metric", "1"])
        elif self.os == "Darwin":
            _run(["route", "add", "-host", ip, gw])
        else:
            _run(["ip", "route", "add", f"{ip}/32", "via", gw])

    def _unpin_server_route(self):
        if not self.server_ip:
            return
        ip = self.server_ip
        if self.os == "Windows":
            _run(["route", "delete", ip])
        elif self.os == "Darwin":
            _run(["route", "delete", "-host", ip])
        else:
            _run(["ip", "route", "del", f"{ip}/32"])

    def _set_default_via_tun(self):
        # Split default: two /1 routes override the real default without
        # deleting it, so restore is just deleting these two.
        if self.os == "Windows":
            for pfx in ("0.0.0.0/1", "128.0.0.0/1"):
                _run(["netsh", "interface", "ipv4", "add", "route",
                      f"prefix={pfx}", f"interface={self.iface}",
                      f"nexthop={self.TUN_GW}", "metric=1", "store=active"])
        elif self.os == "Darwin":
            for net in ("0.0.0.0/1", "128.0.0.0/1"):
                _run(["route", "add", "-net", net, self.TUN_GW])
        else:
            for net in ("0.0.0.0/1", "128.0.0.0/1"):
                _run(["ip", "route", "add", net, "dev", self.iface])

    def _restore_default(self):
        if self.os == "Windows":
            for pfx in ("0.0.0.0/1", "128.0.0.0/1"):
                _run(["netsh", "interface", "ipv4", "delete", "route",
                      f"prefix={pfx}", f"interface={self.iface}"])
        elif self.os == "Darwin":
            for net in ("0.0.0.0/1", "128.0.0.0/1"):
                _run(["route", "delete", "-net", net, self.TUN_GW])
        else:
            for net in ("0.0.0.0/1", "128.0.0.0/1"):
                _run(["ip", "route", "del", net, "dev", self.iface])

    # -- DNS (tunneled over TCP; prevents leaks and the UDP-DNS breakage) ----
    def _set_dns(self):
        # A public resolver over UDP fails here (SOCKS is TCP-only), so run a
        # local forwarder that tunnels DNS over TCP. Only point the OS at it if
        # a live test succeeds — otherwise leave system DNS so names still work.
        self.dns_fwd = DnsForwarder(self.socks_host, self.socks_port,
                                    upstream=self.DNS, stats=self.stats)
        if not self.dns_fwd.start():
            self.dns_fwd = None
            return
        # Self-test + override must NOT run on the asyncio thread: the test dials
        # our own SOCKS server, which lives in that loop -> would deadlock.
        threading.Thread(target=self._activate_dns, daemon=True).start()

    def _activate_dns(self):
        fwd = self.dns_fwd
        if not fwd:
            return
        if not fwd.selftest():
            # Tunneled DNS isn't answering — keep the system's own resolver so
            # the user is never left with broken DNS. (stage is logged.)
            _log(self.stats,
                 "Оставляю системный DNS (туннельный не работает)",
                 "Keeping system DNS (tunneled DNS unavailable)", error=True)
            fwd.stop()
            self.dns_fwd = None
            return
        try:
            if self.os == "Windows":
                _run(["netsh", "interface", "ip", "set", "dns",
                      f"name={self.iface}", "static", "127.0.0.1"])
            elif self.os == "Linux":
                if os.path.isfile("/etc/resolv.conf") and not os.path.islink(
                        "/etc/resolv.conf"):
                    with open("/etc/resolv.conf", "r") as f:
                        self._prev_resolv = f.read()
                    with open("/etc/resolv.conf", "w") as f:
                        f.write("nameserver 127.0.0.1\n")
            _log(self.stats, "Туннельный DNS активен",
                 "Tunneled DNS active", success=True)
        except Exception:
            pass

    # -- QUIC / UDP 443 -------------------------------------------------
    # tun2socks relays UDP via SOCKS UDP ASSOCIATE, which this TCP-only SOCKS
    # server rejects, so HTTP/3 (UDP 443) black-holes and browsers stall for
    # seconds before falling back. Blocking outbound UDP 443 makes that fallback
    # to HTTP/2-over-TCP instant. The rule is removed on revert.
    QUIC_RULE = "SmtpTunnel-NoQUIC"

    def _block_quic(self):
        try:
            if self.os == "Windows":
                _run(["netsh", "advfirewall", "firewall", "add", "rule",
                      f"name={self.QUIC_RULE}", "dir=out", "action=block",
                      "protocol=UDP", "remoteport=443"])
            elif self.os == "Linux":
                _run(["iptables", "-I", "OUTPUT", "-p", "udp", "--dport", "443",
                      "-j", "REJECT"])
            # macOS: pf-based blocking is intrusive; left to the user if needed.
        except Exception:
            pass

    def _unblock_quic(self):
        try:
            if self.os == "Windows":
                _run(["netsh", "advfirewall", "firewall", "delete", "rule",
                      f"name={self.QUIC_RULE}"])
            elif self.os == "Linux":
                _run(["iptables", "-D", "OUTPUT", "-p", "udp", "--dport", "443",
                      "-j", "REJECT"])
        except Exception:
            pass

    def _restore_dns(self):
        if self.dns_fwd:
            self.dns_fwd.stop()
            self.dns_fwd = None
        # Windows: the TUN adapter and its DNS override vanish with tun2socks.
        try:
            if self.os == "Linux" and getattr(self, "_prev_resolv", None):
                with open("/etc/resolv.conf", "w") as f:
                    f.write(self._prev_resolv)
                self._prev_resolv = None
        except Exception:
            pass


# ============================================================================
# Factory used by the worker
# ============================================================================
def build_router(mode, config, stats=None, server_ip=None):
    """
    mode: "socks" (default, no-op) | "global" | "tunnel"
    Returns an object with .apply()/.revert(), or None for plain socks mode.
    """
    if mode == "global":
        return SystemProxyManager(config.socks_host, config.socks_port, stats)
    if mode == "tunnel":
        if config.split_tunnel.enabled:
            return SplitTunnelManager(config, server_ip, stats)
        return TunManager(config.socks_host, config.socks_port,
                          config.server_host, stats)
    return None


def split_engine_path():
    candidates = [Path(resource_dir()) / "sing-box" / "sing-box.exe"]
    if not getattr(sys, "frozen", False):
        candidates.extend(sorted((Path(__file__).resolve().parent / "build").glob(
            "sing-box-*-windows-amd64/sing-box.exe"
        )))
    return next((path for path in candidates if path.is_file()), None)


def _own_windows_process(proc):
    """Keep the engine tied to this process, including on application crash."""
    import ctypes as c
    from ctypes import wintypes as w

    class BasicLimit(c.Structure):
        _fields_ = [
            ("process_time", c.c_longlong), ("job_time", c.c_longlong),
            ("flags", w.DWORD), ("min_working_set", c.c_size_t),
            ("max_working_set", c.c_size_t), ("active", w.DWORD),
            ("affinity", c.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD),
        ]

    class ExtendedLimit(c.Structure):
        _fields_ = [
            ("basic", BasicLimit), ("io", c.c_ulonglong * 6),
            ("memory", c.c_size_t * 4),
        ]

    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [c.c_void_p, w.LPCWSTR]
    kernel.CreateJobObjectW.restype = w.HANDLE
    kernel.SetInformationJobObject.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD]
    kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    kernel.OpenProcess.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise c.WinError(c.get_last_error())
    try:
        limit = ExtendedLimit()
        limit.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(job, 9, c.byref(limit), c.sizeof(limit)):
            raise c.WinError(c.get_last_error())
        child = kernel.OpenProcess(0x0101, False, proc.pid)  # SET_QUOTA | TERMINATE
        if not child:
            raise c.WinError(c.get_last_error())
        try:
            if not kernel.AssignProcessToJobObject(job, child):
                raise c.WinError(c.get_last_error())
        finally:
            kernel.CloseHandle(child)
    except BaseException:
        kernel.CloseHandle(job)
        raise
    return lambda: kernel.CloseHandle(job)


class SplitTunnelManager:
    def __init__(self, config, server_ip, stats=None):
        self.config = config
        self.server_ip = server_ip
        self.stats = stats
        self.proc = None
        self.workdir = None
        self.log_path = None
        self.close_job = None
        self.lock = threading.RLock()
        self.zapret = ZapretGuard(stats)

    def _log_tail(self):
        try:
            with self.log_path.open("rb") as stream:
                stream.seek(max(0, self.log_path.stat().st_size - 8192))
                return stream.read().decode("utf-8", errors="replace")
        except OSError:
            return ""

    def apply(self):
        with self.lock:
            self._apply()

    def _apply(self):
        if self.proc is not None:
            return
        if not _IS_WINDOWS:
            _log(self.stats, "Split tunelling доступен на Windows",
                 "Split tunelling is available on Windows", error=True)
            return
        if not is_admin():
            _log(self.stats, "TUN: нужны права администратора",
                 "TUN: administrator rights required", error=True)
            return
        engine = split_engine_path()
        if engine is None:
            _log(self.stats, "Не найден движок Split tunelling",
                 "Split tunelling engine not found", error=True)
            return
        try:
            if {TunManager.TUN_NAME, "smtpsplit0"} & _windows_iface_names():
                _log(self.stats, "Уже запущен другой SMTP-туннель",
                     "Another SMTP tunnel is already running", error=True)
                return
            self.workdir = tempfile.TemporaryDirectory(prefix="smtptun-split-")
            directory = Path(self.workdir.name)
            config_path = directory / "config.json"
            self.log_path = directory / "engine.log"
            config_path.write_text(json.dumps(sing_box_config(
                self.config.split_tunnel, self.config.socks_host,
                self.config.socks_port, self.server_ip,
            )), encoding="utf-8")
            args = [str(engine), "--disable-color", "-c", str(config_path)]
            check = _run(args + ["check"], capture=True, encoding="utf-8")
            if check.returncode:
                raise RuntimeError((check.stderr or check.stdout).strip()[-320:])
            if self.config.split_tunnel.default == "tunnel":
                self.zapret.suspend()
            with self.log_path.open("wb") as log:
                self.proc = subprocess.Popen(
                    args + ["run"], cwd=directory, stdin=subprocess.DEVNULL,
                    stdout=log, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NEW_CONSOLE,
                    startupinfo=_startupinfo(),
                )
            self.close_job = _own_windows_process(self.proc)
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                if self.proc.poll() is not None:
                    lines = self._log_tail().strip().splitlines()
                    raise RuntimeError(lines[-1] if lines else self.proc.returncode)
                if "sing-box started" in self._log_tail():
                    if self.config.split_tunnel.default == "direct":
                        self.zapret.exclude_interface("smtpsplit0", directory)
                    atexit.register(self.revert)
                    _log(self.stats, "Split tunelling включён",
                         "Split tunelling enabled", success=True)
                    return
                time.sleep(0.1)
            raise RuntimeError("sing-box startup timeout")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            _log(self.stats, f"Split tunelling: {error}", f"Split tunelling: {error}", error=True)
            self.revert()

    def check_running(self):
        with self.lock:
            if self.proc is not None and self.proc.poll() is not None:
                code = self.proc.returncode
                lines = self._log_tail().strip().splitlines()
                detail = lines[-1] if lines else f"exit {code}"
                _log(self.stats, f"Split tunelling остановлен ({detail})",
                     f"Split tunelling stopped ({detail})", error=True)
                self.revert()

    def revert(self):
        with self.lock:
            self._revert()

    def _revert(self):
        atexit.unregister(self.revert)
        try:
            if self.proc is not None and self.proc.poll() is None:
                # Let sing-box close Wintun before falling back to the job kill.
                try:
                    _run(["taskkill", "/PID", str(self.proc.pid)], timeout=2)
                    self.proc.wait(timeout=4)
                except (OSError, subprocess.SubprocessError):
                    pass
            if self.close_job is not None:
                self.close_job()
                self.close_job = None
            if self.proc is not None:
                if self.proc.poll() is None:
                    self.proc.terminate()
                self.proc.wait(timeout=5)
        except (OSError, subprocess.SubprocessError) as error:
            _log(self.stats, f"Split tunelling: {error}", f"Split tunelling: {error}", error=True)
        finally:
            self.proc = None
            self.zapret.restore()
            try:
                if self.workdir is not None:
                    self.workdir.cleanup()
            except OSError as error:
                _log(self.stats, f"Split tunelling: {error}", f"Split tunelling: {error}", error=True)
            finally:
                self.workdir = None
