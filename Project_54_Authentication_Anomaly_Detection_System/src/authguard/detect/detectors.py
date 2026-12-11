"""Detectors. Each returns at most one Finding for the current event."""

from __future__ import annotations

from datetime import timedelta

from ..baseline.stats import hour_distance
from ..geo.geoip import haversine_km
from ..schema.enums import AuthResult, FindingType
from .base import Context, Finding


def _window(ctx: Context) -> timedelta:
    return timedelta(minutes=ctx.settings.window_minutes)


def brute_force(ctx: Context) -> Finding | None:
    if ctx.event.result is not AuthResult.FAILURE:
        return None
    cutoff = ctx.event.event_time - _window(ctx)
    per_user: dict[str, int] = {}
    for ts, user in ctx.ip_state.attempts:
        if ts >= cutoff:
            per_user[user] = per_user.get(user, 0) + 1
    if not per_user:
        return None
    peak_user, peak_count = max(per_user.items(), key=lambda kv: kv[1])
    if peak_count < ctx.settings.brute_force_min_failures:
        return None
    return Finding(
        FindingType.BRUTE_FORCE,
        f"{peak_count} failed logins against {peak_user} from {ctx.event.src_ip} in "
        f"{ctx.settings.window_minutes} min",
        {"failures": peak_count, "target_user": peak_user, "src_ip": ctx.event.src_ip},
    )


def password_spray(ctx: Context) -> Finding | None:
    if ctx.event.result is not AuthResult.FAILURE:
        return None
    cutoff = ctx.event.event_time - _window(ctx)
    users: dict[str, int] = {}
    for ts, user in ctx.ip_state.attempts:
        if ts >= cutoff:
            users[user] = users.get(user, 0) + 1
    if len(users) < ctx.settings.spray_min_users:
        return None
    avg = sum(users.values()) / len(users)
    if avg > ctx.settings.spray_max_attempts_per_user:
        return None
    return Finding(
        FindingType.PASSWORD_SPRAY,
        f"{len(users)} distinct accounts targeted from {ctx.event.src_ip} "
        f"at {avg:.1f} attempts each",
        {"distinct_users": len(users), "avg_attempts": round(avg, 2), "src_ip": ctx.event.src_ip},
    )


def success_after_failures(ctx: Context) -> Finding | None:
    if ctx.event.result is not AuthResult.SUCCESS:
        return None
    cutoff = ctx.event.event_time - _window(ctx)
    recent = [t for t, ip in ctx.user_state.failures if t >= cutoff and ip == ctx.event.src_ip]
    if len(recent) < ctx.settings.success_after_failures_min:
        return None
    return Finding(
        FindingType.SUCCESS_AFTER_FAILURES,
        f"successful login after {len(recent)} failures from the same IP",
        {"prior_failures": len(recent), "src_ip": ctx.event.src_ip},
    )


def impossible_travel(ctx: Context) -> Finding | None:
    if ctx.event.result is not AuthResult.SUCCESS or not ctx.geo:
        return None
    if ctx.trusted_travel_context:
        return None
    prev_geo, prev_time = ctx.user_state.last_success_geo, ctx.user_state.last_success_time
    if not prev_geo or not prev_time:
        return None
    distance = haversine_km(prev_geo, ctx.geo)
    if distance < ctx.settings.impossible_travel_min_km:
        return None
    hours = max((ctx.event.event_time - prev_time).total_seconds() / 3600, 0.01)
    speed = distance / hours
    if speed <= ctx.settings.impossible_travel_kmh:
        return None
    return Finding(
        FindingType.IMPOSSIBLE_TRAVEL,
        f"{distance:.0f} km in {hours * 60:.0f} min "
        f"({speed:.0f} km/h) from {prev_geo.city} to {ctx.geo.city}",
        {
            "distance_km": round(distance, 1),
            "implied_kmh": round(speed, 1),
            "from_city": prev_geo.city,
            "to_city": ctx.geo.city,
        },
    )


def unusual_time(ctx: Context) -> Finding | None:
    if ctx.event.result is not AuthResult.SUCCESS:
        return None
    if ctx.trusted_travel_context:
        return None
    base = ctx.baseline
    if not base or base.hour_resultant < ctx.settings.unusual_time_min_resultant:
        return None
    hour = ctx.local_hour
    if hour is None:
        return None
    delta = hour_distance(hour, base.mean_hour)
    if delta <= ctx.settings.unusual_time_tolerance_hours:
        return None
    scaled = min(int(delta / ctx.settings.unusual_time_tolerance_hours), 3)
    finding = Finding(
        FindingType.UNUSUAL_TIME,
        f"login at {hour:04.1f}h local, habit is {base.mean_hour:04.1f}h (±{delta:.1f}h)",
        {"local_hour": round(hour, 2), "baseline_hour": round(base.mean_hour, 2)},
    )
    finding.weight = scaled * ctx.settings.weights[FindingType.UNUSUAL_TIME]
    return finding


def new_device(ctx: Context) -> Finding | None:
    if ctx.event.result is not AuthResult.SUCCESS:
        return None
    base = ctx.baseline
    if not base or not base.mature:
        return None
    if ctx.allowlist.device_trusted(ctx.event.user, ctx.event.device_key, ctx.event.device_id):
        return None
    if ctx.event.device_key in base.devices:
        return None
    return Finding(
        FindingType.NEW_DEVICE,
        f"unrecognised device {ctx.event.device_key} for {ctx.event.user}",
        {"device_key": ctx.event.device_key, "user_agent": ctx.event.user_agent},
    )


def new_ip(ctx: Context) -> Finding | None:
    if ctx.event.result is not AuthResult.SUCCESS:
        return None
    base = ctx.baseline
    if not base or not base.mature:
        return None
    if ctx.allowlist.ip_trusted(ctx.event.src_ip) or ctx.trusted_travel_context:
        return None
    prefix = ".".join(ctx.event.src_ip.split(".")[:3])
    if prefix in base.ip_prefixes:
        return None
    return Finding(
        FindingType.NEW_IP,
        f"first login from network {prefix}.0/24",
        {"prefix": prefix},
    )


def unusual_country(ctx: Context) -> Finding | None:
    if ctx.event.result is not AuthResult.SUCCESS or not ctx.geo:
        return None
    base = ctx.baseline
    if not base or not base.mature or not base.countries:
        return None
    if ctx.allowlist.country_trusted(ctx.event.user, ctx.geo.country):
        return None
    if ctx.geo.country in base.countries:
        return None
    return Finding(
        FindingType.UNUSUAL_COUNTRY,
        f"login from {ctx.geo.city}, {ctx.geo.country} — never seen for this user",
        {"country": ctx.geo.country, "city": ctx.geo.city},
    )


DETECTORS = (
    brute_force,
    password_spray,
    success_after_failures,
    impossible_travel,
    unusual_time,
    new_device,
    new_ip,
    unusual_country,
)

BASELINE_GATED_DETECTORS = {
    unusual_time,
    new_device,
    new_ip,
    unusual_country,
}
