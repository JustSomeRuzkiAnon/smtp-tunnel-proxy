"""
SMTP Tunnel - Common utilities (client build).

Trimmed to exactly what newclient.py needs: ClientConfig, load_config and the
auth-token part of TunnelCrypto. The heavy ChaCha20/HKDF key derivation from
the full library is intentionally omitted here because the client tunnels over
TLS and never calls encrypt()/decrypt(); dropping it removes the entire
`cryptography` dependency (and its bundled OpenSSL/Rust binaries) from the
standalone build, with no change in behaviour or wire format.
"""

import base64
import hashlib
import hmac
import struct
from dataclasses import dataclass, field
from typing import Optional, Tuple

from split_tunnel import SplitSettings


# ============================================================================
# Cryptography (auth token only)
# ============================================================================
class TunnelCrypto:
    """
    Authentication-token generator for SMTP AUTH.

    Only the token logic is kept; it is byte-for-byte identical to the full
    implementation, so the server accepts it unchanged. Uses stdlib HMAC-SHA256.
    """

    def __init__(self, secret: str, is_server: bool = False):
        self.secret = secret.encode("utf-8")
        self.is_server = is_server

    def generate_auth_token(self, timestamp: int, username: str = None) -> str:
        """
        Generate authentication token for SMTP AUTH.
        Uses HMAC-SHA256 with timestamp to prevent replay.
        """
        if username:
            message = f"smtp-tunnel-auth:{username}:{timestamp}".encode()
            mac = hmac.new(self.secret, message, hashlib.sha256).digest()
            token = f"{username}:{timestamp}:{base64.b64encode(mac).decode()}"
        else:
            message = f"smtp-tunnel-auth:{timestamp}".encode()
            mac = hmac.new(self.secret, message, hashlib.sha256).digest()
            token = f"{timestamp}:{base64.b64encode(mac).decode()}"
        return base64.b64encode(token.encode()).decode()

    def verify_auth_token(
        self, token: str, max_age: int = 300
    ) -> Tuple[bool, Optional[str]]:
        """Server-side verification (kept for API parity; unused by client)."""
        import time

        try:
            decoded = base64.b64decode(token.encode()).decode()
            parts = decoded.split(":")
            if len(parts) == 3:
                username, ts_str, mac_b64 = parts
                timestamp = int(ts_str)
                message = f"smtp-tunnel-auth:{username}:{timestamp}".encode()
            elif len(parts) == 2:
                ts_str, mac_b64 = parts
                username = None
                timestamp = int(ts_str)
                message = f"smtp-tunnel-auth:{timestamp}".encode()
            else:
                return False, None

            if abs(int(time.time()) - timestamp) > max_age:
                return False, None

            expected = hmac.new(self.secret, message, hashlib.sha256).digest()
            got = base64.b64decode(mac_b64.encode())
            if hmac.compare_digest(expected, got):
                return True, username
            return False, None
        except Exception:
            return False, None


# ============================================================================
# Client configuration
# ============================================================================
@dataclass
class ClientConfig:
    """Client configuration."""
    server_host: str = "localhost"
    server_port: int = 587
    socks_port: int = 1080
    socks_host: str = "127.0.0.1"
    username: str = ""  # Username for multi-user auth
    secret: str = ""
    mode: str = "socks"  # routing mode: "socks" | "global" | "tunnel"
    split_tunnel: SplitSettings = field(default_factory=SplitSettings)


CONNECTION_STRING_SCHEME = "smtptun://"
CONNECTION_STRING_SUPPORTED = (1, 2)


def decode_connection_string(conn_str: str) -> dict:
    """
    Parse a connection string (smtptun://<base64url(json)>) produced by
    smtp-tunnel-adduser into a dict with keys:
    server_host, server_port, username, secret, ca_pem.

    ca_pem is the embedded CA certificate (PEM string) or None when the string
    does not carry one. Raises ValueError if malformed or an unsupported version.
    """
    import json

    s = conn_str.strip()
    if not s.startswith(CONNECTION_STRING_SCHEME):
        raise ValueError(f"Invalid connection string: missing {CONNECTION_STRING_SCHEME} prefix")

    blob = s[len(CONNECTION_STRING_SCHEME):]
    padding = "=" * (-len(blob) % 4)
    try:
        raw = base64.urlsafe_b64decode(blob + padding)
        payload = json.loads(raw)
    except Exception as e:
        raise ValueError(f"Invalid connection string: {e}")

    if payload.get("v") not in CONNECTION_STRING_SUPPORTED:
        raise ValueError(f"Unsupported connection string version: {payload.get('v')}")

    for key in ("h", "p", "u", "s"):
        if key not in payload:
            raise ValueError(f"Invalid connection string: missing field '{key}'")

    return {
        "server_host": payload["h"],
        "server_port": int(payload["p"]),
        "username": payload["u"],
        "secret": payload["s"],
        "ca_pem": payload.get("c"),
    }


def load_config(path: str) -> dict:
    """Load configuration from YAML file."""
    import yaml

    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}
