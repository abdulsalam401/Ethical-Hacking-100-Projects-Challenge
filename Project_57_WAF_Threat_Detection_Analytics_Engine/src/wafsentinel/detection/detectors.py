"""Nine evidence-based WAF attack detectors."""

from __future__ import annotations

import html
import ipaddress
import re
from urllib.parse import urlparse

from ..schema.enums import FindingType
from .base import Context, Finding, cutoff_time

_SQLI_PATTERNS = (
    (re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I), "union_select"),
    (re.compile(r"(?:'|\"|%27)\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.I), "tautology"),
    (re.compile(r";\s*(?:drop|alter|truncate|exec|execute|xp_cmdshell)\b", re.I), "stacked_query"),
    (re.compile(r"\b(?:sleep|benchmark)\s*\(\s*\d+\s*\)|waitfor\s+delay\b", re.I), "time_blind"),
    (re.compile(r"\binformation_schema\.(?:tables|columns)\b", re.I), "schema_enum"),
)

_XSS_PATTERNS = (
    (re.compile(r"<\s*script\b[^>]*>", re.I), "script_tag"),
    (re.compile(r"\bon(?:error|load|click|mouseover|focus)\s*=", re.I), "event_handler"),
    (re.compile(r"javascript\s*:", re.I), "javascript_uri"),
    (re.compile(r"(?:document\.cookie|window\.location|eval\s*\(|alert\s*\()", re.I), "dom_sink"),
)

_TRAVERSAL_RE = re.compile(r"(?:\.\./|\.\.\\){2,}")
_TRAVERSAL_TARGET_RE = re.compile(
    r"(?:\.\./|\.\.\\)+.*(?:/etc/passwd|/etc/shadow|win\.ini|boot\.ini|\.env|web\.config)",
    re.I,
)

_RFI_PARAM_RE = re.compile(
    r"(?:file|page|include|inc|template|load|src|view|path)=((?:https?|ftp|php|data)://[^\s&]+)",
    re.I,
)
_URL_PARAM_RE = re.compile(r"(?:url|target|dest|redirect|callback|next|fetch|uri)=([^\s&]+)", re.I)

_CMD_PATTERNS = (
    (
        re.compile(
            r"(?:;|&&|\|\||\||`)\s*(?:cat|id|whoami|uname|ls|pwd|nc|ncat|curl|wget|bash|sh|python3?|powershell|cmd\.exe)\b",
            re.I,
        ),
        "shell_metachar_command",
    ),
    (re.compile(r"\$\(\s*(?:id|whoami|cat|curl|wget|uname)\b", re.I), "command_substitution"),
)

_INTERNAL_HOST_LITERALS = {"localhost", "metadata.google.internal", "169.254.169.254"}
_STANDARD_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


def _is_internal_target(raw_url: str) -> str | None:
    low = raw_url.strip().lower()
    if low.startswith(("file://", "gopher://", "dict://")):
        return f"restricted_scheme:{low.split(':', 1)[0]}"
    parsed = urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    if host in _INTERNAL_HOST_LITERALS:
        return f"internal_host:{host}"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return f"private_or_loopback_ip:{ip}"
    except ValueError:
        pass
    return None


def sql_injection(ctx: Context) -> Finding | None:
    if ctx.allowlist.endpoint_exempt(ctx.event.endpoint, FindingType.SQL_INJECTION):
        return None
    surface = ctx.decoded_surface
    hits = [label for rx, label in _SQLI_PATTERNS if rx.search(surface)]
    if not hits:
        return None
    return Finding(
        FindingType.SQL_INJECTION,
        f"SQL injection pattern ({', '.join(hits)}) on {ctx.event.endpoint}",
        {"indicators": hits, "endpoint": ctx.event.endpoint, "sample": surface[:140]},
    )


def xss(ctx: Context) -> Finding | None:
    if ctx.allowlist.endpoint_exempt(ctx.event.endpoint, FindingType.XSS):
        return None
    surface = html.unescape(ctx.decoded_surface)
    hits = [label for rx, label in _XSS_PATTERNS if rx.search(surface)]
    if not hits:
        return None
    return Finding(
        FindingType.XSS,
        f"cross-site scripting payload ({', '.join(hits)}) on {ctx.event.endpoint}",
        {"indicators": hits, "endpoint": ctx.event.endpoint, "sample": surface[:140]},
    )


def path_traversal(ctx: Context) -> Finding | None:
    surface = ctx.decoded_surface
    matched = _TRAVERSAL_TARGET_RE.search(surface) or _TRAVERSAL_RE.search(surface)
    if not matched:
        return None
    return Finding(
        FindingType.PATH_TRAVERSAL,
        f"directory traversal sequence targeting {ctx.event.endpoint}",
        {"matched": matched.group(0)[:120], "endpoint": ctx.event.endpoint},
    )


def remote_file_inclusion(ctx: Context) -> Finding | None:
    if ctx.allowlist.endpoint_exempt(ctx.event.endpoint, FindingType.REMOTE_FILE_INCLUSION):
        return None
    surface = ctx.decoded_surface
    m = _RFI_PARAM_RE.search(surface)
    if not m:
        return None
    target_url = m.group(1)
    host = (urlparse(target_url).hostname or "").lower()
    if host and ctx.allowlist.domain_approved(host):
        return None
    return Finding(
        FindingType.REMOTE_FILE_INCLUSION,
        f"remote file inclusion reference to {target_url[:100]}",
        {"remote_url": target_url[:140], "endpoint": ctx.event.endpoint},
    )


def ssrf(ctx: Context) -> Finding | None:
    surface = ctx.decoded_surface
    for m in _URL_PARAM_RE.finditer(surface):
        target = m.group(1)
        reason = _is_internal_target(target)
        if reason:
            return Finding(
                FindingType.SSRF,
                f"SSRF attempt targeting internal resource ({reason})",
                {"target_url": target[:140], "reason": reason, "endpoint": ctx.event.endpoint},
            )
    return None


def command_injection(ctx: Context) -> Finding | None:
    surface = ctx.decoded_surface
    hits = [label for rx, label in _CMD_PATTERNS if rx.search(surface)]
    if not hits:
        return None
    return Finding(
        FindingType.COMMAND_INJECTION,
        f"OS command injection indicator ({', '.join(hits)}) on {ctx.event.endpoint}",
        {"indicators": hits, "endpoint": ctx.event.endpoint, "sample": surface[:140]},
    )


def api_abuse(ctx: Context) -> Finding | None:
    ev = ctx.event
    indicators: list[str] = []
    ab = ctx.app_baseline
    if ab and ab.sample_count >= ctx.settings.min_baseline_samples:
        expected = ab.endpoint_methods.get(ev.endpoint)
        if expected and ev.method not in expected and ev.method not in {"OPTIONS", "HEAD"}:
            indicators.append(f"unexpected_method:{ev.method}")

    cutoff = cutoff_time(ev.event_time, ctx.settings.window_minutes)
    recent_count = sum(1 for ts in ctx.ip_state.requests if ts >= cutoff) + 1
    rate_limit = ctx.settings.api_burst_min_requests
    ib = ctx.ip_baseline
    if ib and ib.mean_requests_per_window > 0:
        scaled = int(ib.mean_requests_per_window * ctx.settings.api_rate_multiplier)
        rate_limit = max(rate_limit, scaled)

    if recent_count >= rate_limit:
        indicators.append(f"rate_burst:{recent_count}/{ctx.settings.window_minutes}m")

    if not indicators:
        return None
    return Finding(
        FindingType.API_ABUSE,
        f"API abuse on {ev.endpoint} ({', '.join(indicators)})",
        {
            "indicators": indicators,
            "method": ev.method,
            "endpoint": ev.endpoint,
            "window_requests": recent_count,
            "rate_limit": rate_limit,
        },
    )


def scanner_activity(ctx: Context) -> Finding | None:
    ev = ctx.event
    ua_low = ev.user_agent.lower()
    scanner_ua = next((s for s in ctx.settings.scanner_user_agents if s in ua_low), None)

    cutoff = cutoff_time(ev.event_time, ctx.settings.window_minutes)
    ep_low = ev.endpoint.lower()
    is_probe_path = any(ep_low.startswith(p) for p in ctx.settings.sensitive_probe_paths)

    distinct_probes = {
        path for ts, path in ctx.ip_state.probed_paths if ts >= cutoff
    }
    if is_probe_path or ev.status in {403, 404}:
        distinct_probes.add(ep_low)

    if not scanner_ua and len(distinct_probes) < ctx.settings.scanner_min_paths:
        return None
    return Finding(
        FindingType.SCANNER_ACTIVITY,
        f"scanner probing from {ev.src_ip} ({len(distinct_probes)} sensitive/404 paths"
        + (f", ua={scanner_ua}" if scanner_ua else "")
        + ")",
        {
            "distinct_paths": sorted(distinct_probes)[:12],
            "probe_count": len(distinct_probes),
            "scanner_ua": scanner_ua,
        },
    )


def http_protocol_abuse(ctx: Context) -> Finding | None:
    ev = ctx.event
    indicators: list[str] = []
    if len(ev.uri) > ctx.settings.max_uri_length:
        indicators.append(f"oversized_uri:{len(ev.uri)}")
    if ev.method not in _STANDARD_METHODS:
        indicators.append(f"disallowed_method:{ev.method}")
    if any(seq in ev.uri.lower() for seq in ("%0d%0a", "\r\n", "%0d", "%0a")):
        indicators.append("crlf_injection")
    if "content-length" in ev.headers and "transfer-encoding" in ev.headers:
        indicators.append("cl_te_smuggling_headers")

    if not indicators:
        return None
    return Finding(
        FindingType.HTTP_PROTOCOL_ABUSE,
        f"HTTP protocol abuse ({', '.join(indicators)}) on {ev.endpoint}",
        {"indicators": indicators, "method": ev.method, "uri_len": len(ev.uri)},
    )


DETECTORS = (
    sql_injection,
    xss,
    path_traversal,
    remote_file_inclusion,
    ssrf,
    command_injection,
    api_abuse,
    scanner_activity,
    http_protocol_abuse,
)
