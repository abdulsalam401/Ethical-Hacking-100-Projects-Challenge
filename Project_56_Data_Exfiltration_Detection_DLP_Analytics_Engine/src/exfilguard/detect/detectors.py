"""Detectors for the 7 single-stage exfiltration & DLP behaviors."""

from __future__ import annotations

from collections import Counter

from ..schema.enums import FindingType, SensitivityLevel, SourceType
from ..schema.events import parent_dir
from .base import Context, Finding, cutoff_time


def _is_staging_path(path: str | None, patterns: tuple[str, ...]) -> str | None:
    if not path:
        return None
    low = path.lower()
    for pat in patterns:
        if pat in low:
            return pat
    return None


def bulk_collection(ctx: Context) -> Finding | None:
    ev = ctx.event
    if ev.source_type is not SourceType.FILE_EVENT:
        return None
    if ev.action not in {"access", "read", "copy"}:
        return None
    if ctx.allowlist.user_always_trusted(ev.user) or ctx.allowlist.workspace_approved(ev.file_path):
        return None

    cutoff = cutoff_time(ev.event_time, ctx.settings.window_minutes)
    recent = [
        (cnt, sz, path)
        for ts, cnt, sz, path in ctx.user_state.file_accesses
        if ts >= cutoff and not ctx.allowlist.workspace_approved(path)
    ]
    total_files = sum(cnt for cnt, _, _ in recent) + ev.file_count
    total_bytes = sum(sz for _, sz, _ in recent) + ev.file_size

    threshold = ctx.settings.bulk_collection_min_files
    ub = ctx.user_baseline
    if ub and ub.sample_count >= ctx.settings.min_baseline_samples and ub.mean_files_per_window > 0:
        threshold = max(
            threshold,
            int(ub.mean_files_per_window * ctx.settings.bulk_collection_baseline_multiplier),
        )

    if total_files < threshold:
        return None
    return Finding(
        FindingType.BULK_COLLECTION,
        f"{ev.user} accessed {total_files} files in {ctx.settings.window_minutes} min "
        f"(threshold {threshold})",
        {
            "file_count": total_files,
            "threshold": threshold,
            "window_min": ctx.settings.window_minutes,
        },
        estimated_bytes=total_bytes,
    )


def data_staging(ctx: Context) -> Finding | None:
    ev = ctx.event
    if ev.source_type is not SourceType.FILE_EVENT or ev.action not in {"copy", "move", "create"}:
        return None
    target = ev.dest_path or ev.file_path
    if not target or ctx.allowlist.workspace_approved(target):
        return None
    matched_pat = _is_staging_path(target, ctx.settings.staging_dir_patterns)
    target_dir = parent_dir(target)
    if not matched_pat and ev.action != "copy":
        return None

    cutoff = cutoff_time(ev.event_time, ctx.settings.window_minutes)
    dir_counts: Counter = Counter()
    dir_bytes: Counter = Counter()
    for ts, d, cnt, sz in ctx.user_state.staged_copies:
        if ts >= cutoff:
            dir_counts[d] += cnt
            dir_bytes[d] += sz
    dir_counts[target_dir] += ev.file_count
    dir_bytes[target_dir] += ev.file_size

    count = dir_counts[target_dir]
    if count < ctx.settings.staging_min_files:
        return None
    return Finding(
        FindingType.DATA_STAGING,
        f"{count} files staged in {target_dir} within {ctx.settings.window_minutes} min",
        {"staging_dir": target_dir, "file_count": count, "pattern": matched_pat or "copy_cluster"},
        estimated_bytes=dir_bytes[target_dir],
    )


def archive_preparation(ctx: Context) -> Finding | None:
    ev = ctx.event
    if ev.source_type is not SourceType.ARCHIVE_EVENT:
        return None
    if ctx.allowlist.workspace_approved(ev.file_path) and not ctx.is_sensitive:
        return None

    in_staging = bool(_is_staging_path(ev.file_path, ctx.settings.staging_dir_patterns))
    large = ev.file_size >= ctx.settings.archive_min_bytes
    many = ev.file_count >= ctx.settings.archive_min_files
    if not (large or many or (in_staging and ctx.is_sensitive)):
        return None
    return Finding(
        FindingType.ARCHIVE_PREPARATION,
        f"suspicious archive {ev.file_name or ev.file_path} "
        f"({ev.file_count} files, {ev.file_size} bytes)",
        {
            "archive_path": ev.file_path,
            "file_count": ev.file_count,
            "archive_bytes": ev.file_size,
            "in_staging_dir": in_staging,
            "sensitive": ctx.is_sensitive,
        },
        estimated_bytes=ev.file_size,
    )


def unusual_outbound_transfer(ctx: Context) -> Finding | None:
    ev = ctx.event
    if ev.source_type is SourceType.DNS_QUERY:
        sub = (ev.dest_domain or "").split(".")[0]
        if (
            len(sub) >= ctx.settings.dns_min_subdomain_len
            and (ev.dns_entropy or 0.0) >= ctx.settings.dns_min_entropy
            and not ctx.allowlist.destination_approved(ev.dest_domain, ev.user)
        ):
            return Finding(
                FindingType.UNUSUAL_OUTBOUND_TRANSFER,
                f"high-entropy DNS query to {ev.dest_domain} (entropy={ev.dns_entropy})",
                {"query_domain": ev.dest_domain, "entropy": ev.dns_entropy, "len": len(sub)},
                estimated_bytes=ev.bytes_out,
            )
        return None

    if ev.source_type not in {SourceType.PROXY_UPLOAD, SourceType.CLOUD_UPLOAD}:
        return None
    if ctx.allowlist.bulk_transfer_authorized(ev.user, ev.dest_domain, ev.bytes_out):
        return None

    cutoff = cutoff_time(ev.event_time, ctx.settings.window_minutes)
    user_bytes = (
        sum(b for ts, dom, b in ctx.user_state.outbound_transfers if ts >= cutoff
            and not ctx.allowlist.bulk_transfer_authorized(ev.user, dom, b))
        + ev.bytes_out
    )

    if ctx.allowlist.bulk_transfer_authorized(ev.user, ev.dest_domain, user_bytes):
        return None

    threshold = ctx.settings.outbound_min_bytes
    ub = ctx.user_baseline
    if ub and ub.upload_count >= 5 and ub.mean_upload_bytes > 0:
        threshold = max(
            threshold,
            int(ub.mean_upload_bytes * ctx.settings.outbound_baseline_multiplier),
        )

    if user_bytes < threshold:
        return None
    return Finding(
        FindingType.UNUSUAL_OUTBOUND_TRANSFER,
        f"outbound upload of {user_bytes:,} bytes to {ev.dest_domain} exceeds threshold "
        f"{threshold:,} bytes",
        {
            "dest_domain": ev.dest_domain,
            "window_bytes": user_bytes,
            "threshold_bytes": threshold,
            "baseline_mean_bytes": ub.mean_upload_bytes if ub else 0.0,
        },
        estimated_bytes=user_bytes,
    )


def sensitive_data_movement(ctx: Context) -> Finding | None:
    ev = ctx.event
    if ev.source_type not in {
        SourceType.PROXY_UPLOAD,
        SourceType.CLOUD_UPLOAD,
        SourceType.USB_EVENT,
    }:
        return None
    if ev.source_type is SourceType.USB_EVENT and ev.action not in {"copy", "write"}:
        return None
    if not ctx.is_sensitive:
        return None
    if ev.source_type in {SourceType.PROXY_UPLOAD, SourceType.CLOUD_UPLOAD}:
        if ctx.allowlist.bulk_transfer_authorized(ev.user, ev.dest_domain, ev.bytes_out):
            return None
        if (
            ev.approved_tenant is True
            and ctx.allowlist.destination_approved(ev.dest_domain, ev.user)
            and ev.sensitivity in {SensitivityLevel.PUBLIC, SensitivityLevel.INTERNAL}
        ):
            return None

    return Finding(
        FindingType.SENSITIVE_DATA_MOVEMENT,
        f"{ev.sensitivity.value} data ({ev.file_name or ev.file_path}) moved via "
        f"{ev.source_type.value}",
        {
            "sensitivity": ev.sensitivity.value,
            "content_tags": ev.content_tags,
            "dest_domain": ev.dest_domain,
            "device_id": ev.device_id,
            "bytes": ev.bytes_out or ev.file_size,
        },
        estimated_bytes=ev.bytes_out or ev.file_size,
    )


def cloud_storage_misuse(ctx: Context) -> Finding | None:
    ev = ctx.event
    if ev.source_type not in {SourceType.CLOUD_UPLOAD, SourceType.PROXY_UPLOAD}:
        return None
    dom = ev.dest_domain or ""
    if ctx.allowlist.destination_approved(dom, ev.user) or ev.approved_tenant is True:
        return None
    is_cloud = ev.source_type is SourceType.CLOUD_UPLOAD or any(
        dom == c or dom.endswith(f".{c}") for c in ctx.settings.cloud_storage_domains
    )
    if not is_cloud:
        return None
    return Finding(
        FindingType.CLOUD_STORAGE_MISUSE,
        f"upload of {ev.bytes_out:,} bytes to unapproved cloud destination {dom}",
        {
            "dest_domain": dom,
            "provider": ev.provider,
            "bytes_out": ev.bytes_out,
            "file_path": ev.file_path,
        },
        estimated_bytes=ev.bytes_out,
    )


def removable_media_copy(ctx: Context) -> Finding | None:
    ev = ctx.event
    if ev.source_type is not SourceType.USB_EVENT or ev.action not in {"copy", "write"}:
        return None
    if ctx.allowlist.user_always_trusted(ev.user):
        return None

    cutoff = cutoff_time(ev.event_time, ctx.settings.window_minutes)
    recent = [
        (cnt, sz)
        for ts, cnt, sz in ctx.user_state.usb_copies
        if ts >= cutoff
    ]
    total_files = sum(cnt for cnt, _ in recent) + ev.file_count
    total_bytes = sum(sz for _, sz in recent) + (ev.bytes_out or ev.file_size)

    if (
        total_files < ctx.settings.usb_min_files
        and total_bytes < ctx.settings.usb_min_bytes
        and not ctx.is_sensitive
    ):
        return None
    return Finding(
        FindingType.REMOVABLE_MEDIA_COPY,
        f"{total_files} file(s) ({total_bytes:,} bytes) copied to USB device "
        f"{ev.device_id} ({ev.volume_label or 'unknown'})",
        {
            "device_id": ev.device_id,
            "volume_label": ev.volume_label,
            "file_count": total_files,
            "bytes": total_bytes,
            "sensitive": ctx.is_sensitive,
        },
        estimated_bytes=total_bytes,
    )


DETECTORS = (
    bulk_collection,
    data_staging,
    archive_preparation,
    unusual_outbound_transfer,
    sensitive_data_movement,
    cloud_storage_misuse,
    removable_media_copy,
)
