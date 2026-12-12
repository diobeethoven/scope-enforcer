"""
Target Validator.

Tanggung jawab: memastikan target (hasil Command Parser) berada di dalam
allowed_targets pada kebijakan administrator.

- IP/CIDR: target diperlakukan sebagai jaringan; harus subnet_of jaringan
  yang diizinkan (CIDR yang diminta tidak boleh lebih luas dari scope).
- Domain: cocok persis, atau subdomain (label-based) jika include_subdomains.
  Tidak ada pencocokan substring.
- Domain dengan `resolves_to`: nama di-resolve (IPv4 dan IPv6) dan SEMUA alamat harus berada di
  dalam jaringan itu; gagal atau melewati batas waktu -> tidak valid. Tool di VM 1 me-resolve
  sendiri, jadi ini tidak menahan DNS rebinding. Tanpa `resolves_to` tidak ada resolusi DNS.
- Target dengan daftar `tools` hanya boleh dipakai tool tersebut.
- Fail-closed: tidak pernah melempar exception; tidak pasti -> tidak valid.
- Alasan tidak memuat nilai input pengguna.
"""

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from app.core.policy import ScopePolicy, TargetRule, get_policy
from app.services.command_parser import ParsedCommand

OUT_OF_SCOPE = "target: di luar scope yang diizinkan."
TOOL_NOT_FOR_TARGET = "target: tool ini tidak diizinkan untuk target tersebut."
CANNOT_VERIFY = "target: tidak dapat diverifikasi terhadap scope."
DNS_MISMATCH = "target: hasil DNS tidak dapat diverifikasi atau berada di luar scope."
LOCAL_MATCH = "local"
DNS_TIMEOUT_SECONDS = 3.0
_resolver = ThreadPoolExecutor(max_workers=4, thread_name_prefix="dns")


@dataclass(frozen=True)
class TargetValidationResult:
    valid: bool
    matched_rule: str | None = None   # contoh: "ip:192.168.100.50"
    reasons: tuple[str, ...] = ()


def _match_network(normalized: str, rules: list[TargetRule]) -> TargetRule | None:
    requested = ipaddress.ip_network(normalized, strict=True)  # IP -> /32
    for rule in rules:
        if rule.type == "domain":
            continue
        allowed = ipaddress.ip_network(rule.value, strict=True)
        if requested.version == allowed.version and requested.subnet_of(allowed):
            return rule
    return None


def _match_domain(normalized: str, rules: list[TargetRule]) -> TargetRule | None:
    for rule in rules:
        if rule.type != "domain":
            continue
        if normalized == rule.value:
            return rule
        if rule.include_subdomains and normalized.endswith("." + rule.value):
            return rule
    return None


def _tool_permitted(command: ParsedCommand, rules: list[TargetRule]) -> bool:
    """Every restricted rule that touches the requested target must list the tool. A requested
    CIDR that merely contains a restricted address is restricted too."""
    tool = command.request.tool
    target = command.normalized_target
    for rule in rules:
        if rule.tools is None or tool in rule.tools:
            continue
        if command.target_type == "domain":
            if rule.covers_domain(target):
                return False
        elif rule.type != "domain" and ipaddress.ip_network(target).overlaps(
                ipaddress.ip_network(rule.value)):
            return False
    return True


def _lookup(domain: str) -> list[str]:
    return [info[4][0] for info in socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)]


def resolve(domain: str) -> list[str]:
    """Semua alamat domain. Gagal atau terlalu lama -> exception."""
    return _resolver.submit(_lookup, domain).result(timeout=DNS_TIMEOUT_SECONDS)


def _dns_permitted(domain: str, rules: list[TargetRule]) -> bool:
    pins = [rule.resolves_to for rule in rules if rule.resolves_to and rule.covers_domain(domain)]
    if not pins:
        return True
    try:
        addresses = [ipaddress.ip_address(a) for a in resolve(domain)]
        return bool(addresses) and all(
            any(address in ipaddress.ip_network(net) for net in pin)
            for pin in pins for address in addresses)
    except Exception:
        return False


def _validate(command: ParsedCommand, policy: ScopePolicy) -> TargetValidationResult:
    rules = policy.allowed_targets
    if command.target_type == "local":
        # Sentinel for local-host actions: no network target to match. Whether the
        # ACTION accepts it is decided by the Tool Validator (target_types).
        return TargetValidationResult(True, LOCAL_MATCH, ())
    if command.target_type in ("ip", "cidr"):
        rule = _match_network(command.normalized_target, rules)
    elif command.target_type == "domain":
        rule = _match_domain(command.normalized_target, rules)
    else:
        return TargetValidationResult(False, None, (CANNOT_VERIFY,))

    if rule is None:
        return TargetValidationResult(False, None, (OUT_OF_SCOPE,))
    if not _tool_permitted(command, rules):
        return TargetValidationResult(False, None, (TOOL_NOT_FOR_TARGET,))
    if command.target_type == "domain" and not _dns_permitted(command.normalized_target, rules):
        return TargetValidationResult(False, None, (DNS_MISMATCH,))
    return TargetValidationResult(True, f"{rule.type}:{rule.value}", ())


def validate_target(
    command: ParsedCommand | None, policy: ScopePolicy | None = None
) -> TargetValidationResult:
    """Titik masuk publik. Fail-closed: tidak pernah melempar exception."""
    try:
        if not isinstance(command, ParsedCommand):
            return TargetValidationResult(False, None, (CANNOT_VERIFY,))
        if policy is None:
            policy = get_policy()
        return _validate(command, policy)
    except Exception:
        return TargetValidationResult(False, None, (CANNOT_VERIFY,))
