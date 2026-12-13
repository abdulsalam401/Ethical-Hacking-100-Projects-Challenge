"""Behavioral process detectors mapped to endpoint attack scenarios."""

from __future__ import annotations

import base64
import re

from ..schema.enums import FindingType, IntegrityLevel
from .base import Finding, ProcessContext

_PS_ENC_RE = re.compile(r"(?:-e|-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
_PS_PATTERNS = (
    (re.compile(r"(?:-e|-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{12,}", re.I), "encoded_command"),
    (re.compile(r"-w(?:indowstyle)?\s+hidden", re.I), "hidden_window"),
    (re.compile(r"-ep\s+bypass|-executionpolicy\s+bypass", re.I), "execution_policy_bypass"),
    (re.compile(r"\biex\b|invoke-expression", re.I), "invoke_expression"),
    (
        re.compile(r"downloadstring|downloadfile|net\.webclient|invoke-webrequest", re.I),
        "web_cradle",
    ),
    (re.compile(r"frombase64string", re.I), "base64_decode"),
)

_SCRIPT_PATTERNS = (
    (re.compile(r"pty\.spawn|socket\.socket|/dev/tcp/", re.I), "reverse_or_pty_shell"),
    (re.compile(r"(?:curl|wget)[^|]+\|\s*(?:ba)?sh", re.I), "pipe_to_shell"),
    (re.compile(r"base64\s+-d", re.I), "base64_decode"),
    (re.compile(r"-c\s+.*(?:urllib|requests|subprocess|exec\()", re.I), "inline_python_payload"),
)

_LOLBIN_NAMES = {
    "certutil.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "curl",
    "wget",
}

_RECON_OR_STAGE_BINS = {
    "whoami",
    "whoami.exe",
    "id",
    "hostname",
    "hostname.exe",
    "ipconfig.exe",
    "net.exe",
    "net1.exe",
    "nltest.exe",
    "systeminfo.exe",
    "uname",
    "curl",
    "wget",
    "certutil.exe",
    "schtasks.exe",
    "powershell.exe",
    "python3",
    "bash",
    "sh",
}

_DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|txt|jpg|png|zip)\.(?:exe|scr|bat|cmd|vbs|ps1|js)$",
    re.IGNORECASE,
)


def _decode_ps_b64(cmdline: str) -> str | None:
    match = _PS_ENC_RE.search(cmdline)
    if not match:
        return None
    blob = match.group(1)
    try:
        raw = base64.b64decode(blob, validate=True)
    except Exception:
        return None
    for enc in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(enc).strip()
            if text and all(ch.isprintable() or ch.isspace() for ch in text):
                return text[:160]
        except UnicodeDecodeError:
            continue
    return None


def _in_temp_dir(path: str, temp_dirs: tuple[str, ...]) -> str | None:
    low = path.lower()
    for pat in temp_dirs:
        if pat in low:
            return pat
    return None


def suspicious_parent_child(ctx: ProcessContext) -> Finding | None:
    ev = ctx.event
    if not ev.parent_name:
        return None
    if ctx.allowlist.edge_trusted(ev.parent_name, ev.exe_name):
        return None
    if ctx.allowlist.cmdline_trusted(ev.cmdline):
        return None

    is_office_or_browser = (
        ev.parent_name in ctx.settings.office_parents
        or ev.parent_name in ctx.settings.browser_parents
    )
    if is_office_or_browser and ev.exe_name in ctx.settings.shell_and_script_children:
        return Finding(
            FindingType.SUSPICIOUS_PARENT_CHILD,
            f"unusual child {ev.exe_name} spawned by {ev.parent_name}",
            {
                "parent": ev.parent_name,
                "child": ev.exe_name,
                "cmdline": ev.cmdline,
            },
        )

    base = ctx.baseline
    safe_launchers = {
        "explorer.exe",
        "code.exe",
        "code",
        "systemd",
        "sshd",
        "bash",
        "sh",
        "zsh",
        "sudo",
        "cron",
    }
    if (
        base
        and base.sample_count >= ctx.settings.min_baseline_samples
        and ev.exe_name in ctx.settings.shell_and_script_children
        and ev.parent_name not in safe_launchers
        and not base.has_edge(ev.parent_name, ev.exe_name)
    ):
        return Finding(
            FindingType.SUSPICIOUS_PARENT_CHILD,
            f"novel parent-child edge {ev.parent_name} -> {ev.exe_name} on {ev.host}",
            {"parent": ev.parent_name, "child": ev.exe_name, "cmdline": ev.cmdline},
        )
    return None


def powershell_abuse(ctx: ProcessContext) -> Finding | None:
    ev = ctx.event
    if ev.exe_name not in {"powershell.exe", "pwsh.exe", "pwsh"}:
        return None
    if ctx.allowlist.cmdline_trusted(ev.cmdline):
        return None
    hits = [label for rx, label in _PS_PATTERNS if rx.search(ev.cmdline)]
    if not hits:
        return None
    evidence: dict = {"indicators": hits, "cmdline": ev.cmdline}
    decoded = _decode_ps_b64(ev.cmdline)
    if decoded:
        evidence["decoded_preview"] = decoded
    return Finding(
        FindingType.POWERSHELL_ABUSE,
        f"suspicious PowerShell execution ({', '.join(hits)})",
        evidence,
    )


def script_interpreter_abuse(ctx: ProcessContext) -> Finding | None:
    ev = ctx.event
    interpreters = {
        "python",
        "python3",
        "bash",
        "sh",
        "zsh",
        "wscript.exe",
        "cscript.exe",
        "perl",
        "ruby",
        "osascript",
    }
    if ev.exe_name not in interpreters or ctx.allowlist.cmdline_trusted(ev.cmdline):
        return None

    hits = [label for rx, label in _SCRIPT_PATTERNS if rx.search(ev.cmdline)]
    if ev.exe_name in {"wscript.exe", "cscript.exe"} and _in_temp_dir(
        ev.cmdline, ctx.settings.temp_dirs
    ):
        hits.append("script_in_temp_dir")

    if not hits:
        return None
    return Finding(
        FindingType.SCRIPT_INTERPRETER_ABUSE,
        f"suspicious {ev.exe_name} script activity ({', '.join(hits)})",
        {"interpreter": ev.exe_name, "indicators": hits, "cmdline": ev.cmdline},
    )


def lolbin_abuse(ctx: ProcessContext) -> Finding | None:
    ev = ctx.event
    if ev.exe_name not in _LOLBIN_NAMES or ctx.allowlist.cmdline_trusted(ev.cmdline):
        return None
    low = ev.cmdline.lower()
    indicators: list[str] = []
    if ev.exe_name == "certutil.exe" and ("-urlcache" in low or "-decode" in low):
        indicators.append("certutil_download_or_decode")
    if ev.exe_name == "mshta.exe" and (
        "http://" in low or "https://" in low or "javascript:" in low or "vbscript:" in low
    ):
        indicators.append("mshta_remote_or_script")
    if ev.exe_name in {"rundll32.exe", "regsvr32.exe"} and (
        "http://" in low or "https://" in low or "scrobj.dll" in low or "javascript:" in low
    ):
        indicators.append("proxy_execution")
    if ev.exe_name == "bitsadmin.exe" and ("/transfer" in low or "http" in low):
        indicators.append("bitsadmin_transfer")
    if ev.exe_name == "wmic.exe" and "process call create" in low:
        indicators.append("wmic_process_create")
    if ev.exe_name in {"curl", "wget"} and (
        any(t in low for t in ("/tmp/", "/var/tmp/", "/dev/shm/"))
        or "| sh" in low
        or "| bash" in low
    ):
        indicators.append("remote_staging_download")

    if not indicators:
        return None
    return Finding(
        FindingType.LOLBIN_ABUSE,
        f"living-off-the-land abuse via {ev.exe_name} ({', '.join(indicators)})",
        {"binary": ev.exe_name, "indicators": indicators, "cmdline": ev.cmdline},
    )


def unusual_location(ctx: ProcessContext) -> Finding | None:
    ev = ctx.event
    if ctx.allowlist.executable_trusted(ev.exe_path):
        return None
    matched = _in_temp_dir(ev.exe_path, ctx.settings.temp_dirs)
    if not matched:
        return None
    return Finding(
        FindingType.UNUSUAL_LOCATION,
        f"{ev.exe_name} launched from staging location {matched}",
        {"exe_path": ev.exe_path, "matched_dir": matched},
    )


def suspicious_process_chain(ctx: ProcessContext) -> Finding | None:
    ev = ctx.event
    lineage = ctx.lineage_names
    desc_names = [d.event.exe_name for d in ctx.descendants]

    # Case 1: Deep chain (>= chain_min_depth) ending in a recon/staging/payload step
    # spawned from an office, browser, or untrusted service parent
    if len(lineage) >= ctx.settings.chain_min_depth:
        root_name = lineage[0]
        risky_root = (
            root_name in ctx.settings.office_parents
            or root_name in ctx.settings.browser_parents
            or root_name in {"nginx", "apache2", "httpd", "java", "node", "w3wp.exe"}
        )
        has_shell = any(n in ctx.settings.shell_and_script_children for n in lineage[1:])
        if risky_root and has_shell and ev.exe_name in _RECON_OR_STAGE_BINS:
            return Finding(
                FindingType.SUSPICIOUS_PROCESS_CHAIN,
                f"multi-stage process chain detected: {' -> '.join(lineage)}",
                {"chain": lineage, "depth": len(lineage)},
            )

    # Case 2: Shell/script process spawning multiple recon/staging children
    if ev.exe_name in ctx.settings.shell_and_script_children:
        recon_children = sorted({n for n in desc_names if n in _RECON_OR_STAGE_BINS})
        if len(recon_children) >= 2 and not ctx.allowlist.cmdline_trusted(ev.cmdline):
            return Finding(
                FindingType.SUSPICIOUS_PROCESS_CHAIN,
                f"{ev.exe_name} spawned multi-step child sequence: {', '.join(recon_children)}",
                {"parent": ev.exe_name, "children": recon_children, "chain": lineage},
            )
    return None


def persistence_execution(ctx: ProcessContext) -> Finding | None:
    ev = ctx.event
    if ctx.allowlist.cmdline_trusted(ev.cmdline):
        return None
    low = ev.cmdline.lower()
    indicators: list[str] = []

    if ev.exe_name == "schtasks.exe" and "/create" in low:
        indicators.append("scheduled_task_create")
    if ev.exe_name == "reg.exe" and "add" in low and ("\\run" in low or "\\runonce" in low):
        indicators.append("registry_run_key")
    if ev.exe_name == "sc.exe" and ("create " in low or "config " in low):
        indicators.append("service_persistence")
    if ev.exe_name == "crontab" and ("-l" not in low):
        indicators.append("crontab_modification")
    if any(p in low for p in ("/etc/cron", "/etc/systemd/system/", ".bashrc", "\\startup\\")):
        indicators.append("startup_file_target")

    if not indicators:
        return None
    return Finding(
        FindingType.PERSISTENCE_EXECUTION,
        f"persistence-related execution via {ev.exe_name} ({', '.join(indicators)})",
        {"exe_name": ev.exe_name, "indicators": indicators, "cmdline": ev.cmdline},
    )


def privilege_escalation(ctx: ProcessContext) -> Finding | None:
    ev = ctx.event
    if ctx.allowlist.executable_trusted(ev.exe_path) or ctx.allowlist.cmdline_trusted(ev.cmdline):
        return None
    low = ev.cmdline.lower()
    indicators: list[str] = []

    elevated = ev.integrity_level in {
        IntegrityLevel.HIGH,
        IntegrityLevel.SYSTEM,
        IntegrityLevel.ROOT,
    }
    if elevated and _in_temp_dir(ev.exe_path, ctx.settings.temp_dirs):
        indicators.append("elevated_execution_from_temp")
    if ev.exe_name in {"pkexec", "runas.exe"}:
        indicators.append(f"privilege_helper_{ev.exe_name}")
    if "chmod u+s" in low or "chmod +s" in low or "chmod 4755" in low:
        indicators.append("suid_bit_modification")
    if "lsass" in low and any(k in low for k in ("dump", "procdump", "comsvcs", "minidump")):
        indicators.append("credential_dump_lsass")
    if ev.parent_name in {"eventvwr.exe", "fodhelper.exe", "computerdefaults.exe"} and (
        ev.exe_name in ctx.settings.shell_and_script_children
    ):
        indicators.append("uac_bypass_pattern")

    if not indicators:
        return None
    return Finding(
        FindingType.PRIVILEGE_ESCALATION,
        f"privilege escalation indicator ({', '.join(indicators)})",
        {
            "exe_name": ev.exe_name,
            "integrity": ev.integrity_level.value,
            "indicators": indicators,
            "cmdline": ev.cmdline,
        },
    )


def masquerading(ctx: ProcessContext) -> Finding | None:
    ev = ctx.event
    if ctx.allowlist.executable_trusted(ev.exe_path):
        return None
    expected = ctx.settings.system_binary_paths.get(ev.exe_name)
    if expected:
        low_path = ev.exe_path.lower()
        if not any(low_path.startswith(prefix) for prefix in expected):
            return Finding(
                FindingType.MASQUERADING,
                f"system binary name {ev.exe_name} executed from unexpected path {ev.exe_path}",
                {"exe_name": ev.exe_name, "exe_path": ev.exe_path, "expected_prefixes": expected},
            )
    if _DOUBLE_EXT_RE.search(ev.exe_name):
        return Finding(
            FindingType.MASQUERADING,
            f"executable uses deceptive double extension: {ev.exe_name}",
            {"exe_name": ev.exe_name, "exe_path": ev.exe_path},
        )
    return None


DETECTORS = (
    suspicious_parent_child,
    powershell_abuse,
    script_interpreter_abuse,
    lolbin_abuse,
    unusual_location,
    suspicious_process_chain,
    persistence_execution,
    privilege_escalation,
    masquerading,
)
