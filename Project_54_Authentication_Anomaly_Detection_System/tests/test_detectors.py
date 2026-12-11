from datetime import UTC, datetime, timedelta

from authguard.detect import detectors
from authguard.geo.geoip import get_resolver
from authguard.schema.enums import FindingType

from .conftest import context, event

T0 = datetime(2026, 12, 8, 10, 0, tzinfo=UTC)


def test_brute_force_fires_at_threshold(settings, allowlist):
    ev = event(result="failure")
    ctx = context(ev, settings, allowlist)
    for i in range(settings.brute_force_min_failures):
        ctx.ip_state.attempts.append((T0 - timedelta(seconds=10 * i), "j.rivera"))
    assert detectors.brute_force(ctx).type is FindingType.BRUTE_FORCE


def test_brute_force_silent_below_threshold(settings, allowlist):
    ctx = context(event(result="failure"), settings, allowlist)
    ctx.ip_state.attempts.append((T0 - timedelta(seconds=5), "j.rivera"))
    assert detectors.brute_force(ctx) is None


def test_brute_force_ignores_spread_spray(settings, allowlist):
    ctx = context(event(result="failure"), settings, allowlist)
    for i in range(settings.brute_force_min_failures):
        ctx.ip_state.attempts.append((T0 - timedelta(seconds=i), f"user{i}"))
    assert detectors.brute_force(ctx) is None


def test_spray_fires_on_many_users(settings, allowlist):
    ctx = context(event(result="failure"), settings, allowlist)
    for i in range(settings.spray_min_users):
        ctx.ip_state.attempts.append((T0 - timedelta(seconds=i), f"user{i}"))
    assert detectors.password_spray(ctx).type is FindingType.PASSWORD_SPRAY


def test_spray_silent_when_deep_per_user(settings, allowlist):
    ctx = context(event(result="failure"), settings, allowlist)
    for i in range(10):
        ctx.ip_state.attempts.append((T0 - timedelta(seconds=i), "one_user"))
    assert detectors.password_spray(ctx) is None


def test_success_after_failures(settings, allowlist):
    ctx = context(event(), settings, allowlist)
    for i in range(4):
        ctx.user_state.failures.append((T0 - timedelta(seconds=i), "81.2.69.10"))
    assert detectors.success_after_failures(ctx) is not None


def test_success_after_failures_ignores_other_ip(settings, allowlist):
    ctx = context(event(), settings, allowlist)
    for i in range(4):
        ctx.user_state.failures.append((T0 - timedelta(seconds=i), "203.0.113.44"))
    assert detectors.success_after_failures(ctx) is None


def test_impossible_travel_detected(settings, allowlist):
    ctx = context(event(src_ip="133.242.11.8"), settings, allowlist)
    ctx.user_state.last_success_geo = get_resolver().lookup("81.2.69.10")
    ctx.user_state.last_success_time = T0 - timedelta(minutes=40)
    assert detectors.impossible_travel(ctx) is not None


def test_impossible_travel_allows_slow_move(settings, allowlist):
    ctx = context(event(src_ip="133.242.11.8"), settings, allowlist)
    ctx.user_state.last_success_geo = get_resolver().lookup("81.2.69.10")
    ctx.user_state.last_success_time = T0 - timedelta(hours=20)
    assert detectors.impossible_travel(ctx) is None


def test_unusual_time_fires(settings, allowlist, mature_baseline):
    ctx = context(event(event_time="2026-12-08T03:00:00Z"), settings, allowlist, mature_baseline)
    assert detectors.unusual_time(ctx) is not None


def test_unusual_time_silent_in_habit(settings, allowlist, mature_baseline):
    ctx = context(event(event_time="2026-12-08T10:30:00Z"), settings, allowlist, mature_baseline)
    assert detectors.unusual_time(ctx) is None


def test_new_device_fires(settings, allowlist, mature_baseline):
    ctx = context(event(device_id="never-seen"), settings, allowlist, mature_baseline)
    assert detectors.new_device(ctx) is not None


def test_new_device_silent_when_known(settings, allowlist, mature_baseline):
    ctx = context(event(device_id="known-dev"), settings, allowlist, mature_baseline)
    assert detectors.new_device(ctx) is None


def test_new_device_allowlisted_by_raw_id(settings, allowlist, mature_baseline):
    allowlist.users["j.rivera"] = {"trusted_device_ids": ["corp-laptop-01"]}
    ctx = context(event(device_id="corp-laptop-01"), settings, allowlist, mature_baseline)
    assert detectors.new_device(ctx) is None


def test_new_ip_trusted_cidr_silent(settings, allowlist, mature_baseline):
    ctx = context(event(src_ip="10.8.0.9"), settings, allowlist, mature_baseline)
    assert detectors.new_ip(ctx) is None


def test_unusual_country_allowlisted_silent(settings, allowlist, mature_baseline):
    al = allowlist
    al.users["j.rivera"] = {"trusted_countries": ["JP"]}
    ctx = context(event(src_ip="133.242.11.8"), settings, al, mature_baseline)
    assert detectors.unusual_country(ctx) is None
