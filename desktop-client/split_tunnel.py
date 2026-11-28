"""Split-tunnel settings and sing-box configuration."""

import ipaddress
import ntpath
import re
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class SplitRule:
    kind: str
    target: str
    action: str
    subdomains: bool = False

    @classmethod
    def from_target(cls, target, group, action, subdomains=False):
        target = target.strip()
        if group == "destinations":
            try:
                ipaddress.ip_network(target, strict=False)
            except ValueError:
                kind = "domain"
            else:
                kind = "ip"
        elif ntpath.splitdrive(target)[0] or "/" in target or "\\" in target:
            kind = "exe" if target.lower().endswith(".exe") else "folder"
        else:
            kind = "exe_name"
        return cls.parse(
            {"kind": kind, "target": target, "action": action, "subdomains": subdomains},
            (kind,),
        )

    @classmethod
    def parse(cls, data, kinds):
        kind = data.get("kind") if isinstance(data, dict) else None
        if kind not in kinds or data.get("action") not in ("direct", "tunnel"):
            raise ValueError("rule")
        value = data.get("target")
        if not isinstance(value, str) or not value.strip():
            raise ValueError(kind)
        value = value.strip()
        if kind == "ip":
            try:
                value = str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                raise ValueError(kind) from None
        elif kind == "domain":
            try:
                value = value.removesuffix(".").encode("idna").decode("ascii").lower()
            except UnicodeError:
                raise ValueError(kind) from None
            if len(value) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in value.split(".")
            ) or all(label.isdecimal() for label in value.split(".")):
                raise ValueError(kind)
        elif kind == "exe_name":
            if len(value) <= 4 or not value.lower().endswith(".exe") or re.search(
                r'[\x00-\x1f<>:"/\\|?*]', value
            ):
                raise ValueError(kind)
        else:
            value = ntpath.normpath(value)
            drive, rest = ntpath.splitdrive(value)
            if (not drive or not ntpath.isabs(value)
                    or re.search(r'[\x00-\x1f<>:"|?*]', rest)
                    or (kind == "exe" and not value.lower().endswith(".exe"))):
                raise ValueError(kind)
        subdomains = data.get("subdomains", False)
        if not isinstance(subdomains, bool):
            raise ValueError("rule")
        return cls(kind, value, data["action"], kind == "domain" and subdomains)

    def route(self):
        if self.kind == "domain":
            matcher = {"domain": [self.target]}
            if self.subdomains:
                matcher["domain_suffix"] = ["." + self.target]
        elif self.kind == "ip":
            matcher = {"ip_cidr": [self.target]}
        elif self.kind == "exe_name":
            matcher = {"process_path_regex": [r"(?i)(^|[\\/])" + re.escape(self.target) + "$"]}
        else:
            path = re.escape(self.target)
            if self.kind == "folder":
                path = re.escape(self.target.rstrip("\\") + "\\") + r".+\.exe"
            matcher = {"process_path_regex": ["(?i)^" + path + "$"]}
        return {**matcher, "action": "route", "outbound": self.action}


@dataclass(frozen=True)
class SplitSettings:
    enabled: bool = False
    default: str = "tunnel"
    destinations: tuple[SplitRule, ...] = ()
    programs: tuple[SplitRule, ...] = ()

    @classmethod
    def parse(cls, data):
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise ValueError("settings")
        enabled, default = data.get("enabled", False), data.get("default", "tunnel")
        destinations = data.get("destinations", [])
        programs = data.get("programs", [])
        if (not isinstance(enabled, bool) or default not in ("direct", "tunnel")
                or not isinstance(destinations, list) or not isinstance(programs, list)):
            raise ValueError("settings")
        return cls(
            enabled, default,
            tuple(SplitRule.parse(rule, ("domain", "ip")) for rule in destinations),
            tuple(SplitRule.parse(rule, ("exe_name", "exe", "folder")) for rule in programs),
        )

    def to_dict(self):
        return {
            "enabled": self.enabled,
            "default": self.default,
            "destinations": [asdict(rule) for rule in self.destinations],
            "programs": [asdict(rule) for rule in self.programs],
        }


def direct_ipv6_rejections(settings):
    """Reject an unreachable direct IPv6 path before sniffing accepts TCP."""
    unavailable = [
        {"ip_cidr": ["2000::/3"]},
        {"default_interface_address": ["2000::/3"], "invert": True},
    ]
    tunnel_matches = []
    rejections = []
    for rule in (*settings.destinations, *settings.programs, None):
        if rule is None:
            if settings.default == "tunnel":
                break
            match = []
        elif rule.kind == "domain":
            # A browser using its own DNS may reveal the domain only after TCP.
            if rule.action == "tunnel":
                break
            continue
        else:
            if rule.kind == "ip" and ipaddress.ip_network(rule.target).version == 4:
                continue
            route = rule.route()
            match = [{key: value for key, value in route.items()
                      if key not in ("action", "outbound")}]
            if rule.action == "tunnel":
                tunnel_matches.extend(match)
                continue
        rules = [*unavailable, *match]
        if rule is None and any("process_path_regex" in item for item in tunnel_matches):
            # An unknown process could still match a tunnel rule after pre-match.
            rules.append({"process_path_regex": [".+"]})
        if tunnel_matches:
            rules.append({"type": "logical", "mode": "or", "rules": list(tunnel_matches),
                          "invert": True})
        rejections.append({"type": "logical", "mode": "and", "rules": rules,
                           "action": "reject", "no_drop": True})
    return rejections


def sing_box_config(settings, socks_host, socks_port, server_ip):
    peer = ipaddress.ip_address(server_ip)
    socks_host = {"0.0.0.0": "127.0.0.1", "localhost": "127.0.0.1",
                  "::": "::1"}.get(socks_host.lower(), socks_host)
    # DoH avoids Windows' strict_route block on DNS sent outside of the TUN.
    resolver = {"type": "https", "server": "8.8.8.8",
                "tls": {"server_name": "dns.google"}}
    dns = [
        {**resolver, "tag": "dns-direct"},
        {**resolver, "tag": "dns-tunnel", "detour": "tunnel"},
    ]
    route_rules = [
        *direct_ipv6_rejections(settings),
        # Keep DNS interception and domain matching. STUN sniffing stalls
        # direct STUN replies on Windows and provides no domain information.
        {"action": "sniff", "sniffer": ["dns", "tls", "http", "quic"]},
        {"protocol": "dns", "action": "hijack-dns"},
        # ICMP has no SOCKS transport. Reject it instead of leaking it via direct.
        {"network": "icmp", "action": "reject"},
        *(rule.route() for rule in settings.destinations + settings.programs),
    ]
    dns_rules = [
        {**{key: value for key, value in rule.route().items()
            if key in ("domain", "domain_suffix")},
         "action": "route", "server": "dns-" + rule.action}
        for rule in settings.destinations if rule.kind == "domain"
    ]
    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {"servers": dns, "rules": dns_rules, "final": "dns-" + settings.default,
                "reverse_mapping": True},
        "inbounds": [{
            "type": "tun", "interface_name": "smtpsplit0",
            "address": ["172.31.233.1/30", "fd7a:9b3c:cc75::1/126"],
            "mtu": 1400, "auto_route": True, "strict_route": True,
            "dns_mode": "hijack",
            "route_exclude_address": [f"{peer}/{peer.max_prefixlen}"],
            # Keep TCP translation inside the TUN stack when Windows has competing routes.
            "stack": "gvisor",
        }],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "socks", "tag": "tunnel", "server": socks_host,
             "server_port": socks_port, "version": "5"},
        ],
        "route": {"rules": route_rules, "auto_detect_interface": True,
                  "final": settings.default, "default_domain_resolver": "dns-" + settings.default},
    }
