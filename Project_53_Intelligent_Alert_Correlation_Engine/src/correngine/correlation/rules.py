"""Correlation rules over normalized events.

The rules deliberately produce investigation leads, not attack verdicts. Each
match keeps the exact events that support it so the scoring and timeline remain
auditable.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from pathlib import PureWindowsPath

from ..schema.enums import EventCategory, Outcome, Severity, SourceType
from ..schema.events import NormalizedEvent
from .entities import is_external_ip
from .scoring import CorrelationMatch

BRUTE_FORCE_WINDOW = timedelta(minutes=15)
HOSTILE_IP_WINDOW = timedelta(minutes=30)
MALWARE_WINDOW = timedelta(minutes=30)
PRIVILEGE_WINDOW = timedelta(minutes=15)
PERSISTENT_WINDOW = timedelta(minutes=30)

BRUTE_FORCE_THRESHOLD = 5
HOSTILE_EVENT_THRESHOLD = 3
HOSTILE_HOST_THRESHOLD = 2
MALWARE_OUTBOUND_THRESHOLD = 2
PRIVILEGE_EVENT_THRESHOLD = 3
PERSISTENT_EVENT_THRESHOLD = 3


def _unique(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    by_id = {event.event_id: event for event in events}
    return sorted(by_id.values(), key=lambda event: (event.event_time, event.event_id))


def _auth_key(event: NormalizedEvent) -> tuple[str, str, str] | None:
    if not event.user or not event.network or not event.network.src_ip:
        return None
    return (event.host, event.user, event.network.src_ip)


def _best_window(
    events: list[NormalizedEvent],
    window: timedelta,
    *,
    minimum_events: int,
    minimum_hosts: int = 1,
) -> list[NormalizedEvent]:
    """Return the densest qualifying trailing window for one entity group."""
    ordered = _unique(events)
    best: list[NormalizedEvent] = []
    for end in ordered:
        candidate = [
            item
            for item in ordered
            if end.event_time - window <= item.event_time <= end.event_time
        ]
        if len(candidate) < minimum_events:
            continue
        if len({item.host for item in candidate}) < minimum_hosts:
            continue
        if len(candidate) > len(best):
            best = candidate
    return best


def _format_span(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.0f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    return f"{seconds / 3600:.1f} hours"


def _outbound(event: NormalizedEvent) -> bool:
    if not event.network:
        return False
    if event.network.direction == "outbound":
        return True
    return event.source_type is not SourceType.NETWORK_IDS and event.action in {
        "network_connect",
        "dns_query",
    }


def match_brute_force_then_success(events: list[NormalizedEvent]) -> list[CorrelationMatch]:
    """Five or more failures followed by a success for the same auth key."""
    failures: dict[tuple[str, str, str], list[NormalizedEvent]] = defaultdict(list)
    successes: list[NormalizedEvent] = []

    for event in events:
        if event.category is not EventCategory.AUTHENTICATION:
            continue
        key = _auth_key(event)
        if key is None:
            continue
        if event.outcome is Outcome.FAILURE:
            failures[key].append(event)
        elif event.outcome is Outcome.SUCCESS:
            successes.append(event)

    matches: list[CorrelationMatch] = []
    handled: set[tuple[str, str, str]] = set()
    for success in _unique(successes):
        key = _auth_key(success)
        if key is None or key in handled:
            continue
        window_start = success.event_time - BRUTE_FORCE_WINDOW
        burst = [
            event
            for event in failures.get(key, [])
            if window_start <= event.event_time < success.event_time
        ]
        if len(burst) < BRUTE_FORCE_THRESHOLD:
            continue
        selected = _unique([*burst, success])
        host, user, src_ip = key
        span = _format_span((selected[-1].event_time - selected[0].event_time).total_seconds())
        matches.append(
            CorrelationMatch(
                rule_id="brute_force_then_success",
                title="Failed Logons Followed by Successful Authentication",
                summary=(
                    f"{len(burst)} failed logons from {src_ip} were followed by a "
                    f"successful authentication for {user} on {host} within {span}."
                ),
                events=tuple(selected),
                key=f"{host}|{user}|{src_ip}",
                severity_floor=Severity.HIGH,
                base_confidence=78.0,
                entity_bonus=4.0,
                techniques=("T1110", "T1078"),
                recommended_actions=(
                    "Validate the successful session with the user and asset owner.",
                    "Review MFA, source IP reputation, and nearby authentication logs.",
                    "Reset credentials and revoke sessions if unauthorized access is suspected.",
                    "Block or rate-limit the source IP after validation.",
                ),
            )
        )
        handled.add(key)

    return matches


def match_repeated_hostile_ip(events: list[NormalizedEvent]) -> list[CorrelationMatch]:
    """One external source IP triggering alerts across multiple internal hosts."""
    groups: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        if not event.network or not event.network.src_ip:
            continue
        if event.category not in {EventCategory.NETWORK, EventCategory.AUTHENTICATION}:
            continue
        if is_external_ip(event.network.src_ip):
            groups[event.network.src_ip].append(event)

    matches: list[CorrelationMatch] = []
    for src_ip, candidates in groups.items():
        selected = _best_window(
            candidates,
            HOSTILE_IP_WINDOW,
            minimum_events=HOSTILE_EVENT_THRESHOLD,
            minimum_hosts=HOSTILE_HOST_THRESHOLD,
        )
        if not selected:
            continue
        hosts = {item.host for item in selected}
        span = _format_span(
            (selected[-1].event_time - selected[0].event_time).total_seconds()
        )
        actions = sorted({item.action for item in selected})
        floor = Severity.HIGH if any(
            item.action in {"port_scan", "c2_beacon"} or item.severity is Severity.HIGH
            for item in selected
        ) else Severity.MEDIUM
        matches.append(
            CorrelationMatch(
                rule_id="repeated_hostile_ip",
                title="Repeated Hostile Source IP Activity",
                summary=(
                    f"External source {src_ip} triggered {len(selected)} alerts across "
                    f"{len(hosts)} hosts within {span}. Observed actions: "
                    f"{', '.join(actions)}."
                ),
                events=tuple(selected),
                key=src_ip,
                severity_floor=floor,
                base_confidence=76.0,
                entity_bonus=5.0,
                techniques=tuple(
                    sorted({t for item in selected for t in item.mitre_techniques})
                ),
                recommended_actions=(
                    "Block the source IP at the perimeter after confirming it is hostile.",
                    "Review exposed services and authentication logs on every targeted host.",
                    "Check whether the source reached any other internal asset.",
                    "Hunt for successful authentication or lateral movement from the source.",
                ),
            )
        )

    return matches


def match_malware_then_beacon(events: list[NormalizedEvent]) -> list[CorrelationMatch]:
    """Malware detection followed by repeated outbound activity from the host."""
    malware_events = _unique(
        [event for event in events if event.category is EventCategory.MALWARE]
    )
    matches: list[CorrelationMatch] = []
    handled_hosts: set[str] = set()

    for malware in malware_events:
        if malware.host in handled_hosts:
            continue
        outbound = [
            event
            for event in events
            if event.host == malware.host
            and malware.event_time <= event.event_time <= malware.event_time + MALWARE_WINDOW
            and _outbound(event)
        ]
        destinations: dict[tuple[str | None, int | None, str | None], list[NormalizedEvent]] = (
            defaultdict(list)
        )
        for event in outbound:
            if not event.network:
                continue
            destinations[
                (event.network.dst_ip, event.network.dst_port, event.network.domain)
            ].append(event)

        repeated = [
            (destination, _unique(items))
            for destination, items in destinations.items()
            if len({item.event_id for item in items}) >= MALWARE_OUTBOUND_THRESHOLD
        ]
        if not repeated:
            continue
        destination, connections = max(repeated, key=lambda item: len(item[1]))

        process_events: list[NormalizedEvent] = []
        if malware.file and malware.file.path:
            file_name = PureWindowsPath(malware.file.path).name.lower()
            process_events = [
                event
                for event in events
                if event.category is EventCategory.PROCESS
                and event.action == "process_create"
                and event.host == malware.host
                and event.process
                and event.process.name.lower() == file_name
                and abs((event.event_time - malware.event_time).total_seconds()) <= 300
            ]

        selected = _unique([malware, *connections, *process_events])
        dst_ip, dst_port, domain = destination
        target = domain or dst_ip or "unknown destination"
        if dst_port:
            target += f":{dst_port}"
        span = _format_span(
            (connections[-1].event_time - malware.event_time).total_seconds()
        )
        threat = str(malware.raw.get("threat") or "malware detection")
        matches.append(
            CorrelationMatch(
                rule_id="malware_then_beacon",
                title="Malware Detection Followed by Suspicious Outbound Activity",
                summary=(
                    f"{threat} on {malware.host} was followed by {len(connections)} "
                    f"outbound connections to {target} within {span}."
                ),
                events=tuple(selected),
                key=malware.host,
                severity_floor=Severity.CRITICAL,
                base_confidence=86.0,
                entity_bonus=5.0,
                techniques=("T1204", "T1071"),
                recommended_actions=(
                    "Isolate the host from the network if the malware alert is credible.",
                    "Collect the process image, hash, command line, and network connections.",
                    "Block the destination and hunt for the same hash or destination elsewhere.",
                    "Review persistence, credential access, and lateral-movement evidence.",
                ),
            )
        )
        handled_hosts.add(malware.host)

    return matches


def match_privilege_burst(events: list[NormalizedEvent]) -> list[CorrelationMatch]:
    """Multiple privilege-related events involving one user in a short window."""
    groups: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        if event.category is EventCategory.PRIVILEGE and event.user:
            groups[event.user].append(event)

    matches: list[CorrelationMatch] = []
    for user, candidates in groups.items():
        selected = _best_window(
            candidates,
            PRIVILEGE_WINDOW,
            minimum_events=PRIVILEGE_EVENT_THRESHOLD,
        )
        if not selected:
            continue
        span = _format_span(
            (selected[-1].event_time - selected[0].event_time).total_seconds()
        )
        actions = sorted({item.action for item in selected})
        hosts = sorted({item.host for item in selected})
        matches.append(
            CorrelationMatch(
                rule_id="privilege_burst",
                title="Repeated Privilege Changes for One User",
                summary=(
                    f"{len(selected)} privilege-related events for {user} across "
                    f"{', '.join(hosts)} within {span}. Observed actions: "
                    f"{', '.join(actions)}."
                ),
                events=tuple(selected),
                key=user,
                severity_floor=Severity.HIGH,
                base_confidence=72.0,
                entity_bonus=4.0,
                techniques=("T1078", "T1098"),
                recommended_actions=(
                    "Validate the privilege changes with the account owner and change ticket.",
                    "Review domain-controller and group-management logs around the event.",
                    "Confirm the account was not used from an unexpected host or location.",
                    "Revoke excess privileges if the activity is unauthorized.",
                ),
            )
        )

    return matches


def match_persistent_network_activity(events: list[NormalizedEvent]) -> list[CorrelationMatch]:
    """Repeated C2 beacon detections to the same destination."""
    groups: dict[tuple[str, str, int | None], list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        if event.action != "c2_beacon" or not event.network:
            continue
        if not event.network.src_ip or not event.network.dst_ip:
            continue
        groups[
            (event.network.src_ip, event.network.dst_ip, event.network.dst_port)
        ].append(event)

    matches: list[CorrelationMatch] = []
    for (src_ip, dst_ip, dst_port), candidates in groups.items():
        selected = _best_window(
            candidates,
            PERSISTENT_WINDOW,
            minimum_events=PERSISTENT_EVENT_THRESHOLD,
        )
        if not selected:
            continue
        destination = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
        span = _format_span(
            (selected[-1].event_time - selected[0].event_time).total_seconds()
        )
        matches.append(
            CorrelationMatch(
                rule_id="persistent_network_activity",
                title="Persistent C2 Beacon Activity",
                summary=(
                    f"{len(selected)} C2 beacon alerts from {src_ip} to {destination} "
                    f"within {span}."
                ),
                events=tuple(selected),
                key=f"{src_ip}|{dst_ip}|{dst_port}",
                severity_floor=Severity.HIGH,
                base_confidence=78.0,
                entity_bonus=4.0,
                techniques=("T1071",),
                recommended_actions=(
                    "Isolate the source host and preserve network evidence.",
                    "Block the destination at egress controls after validation.",
                    "Review the beacon interval, process ancestry, and DNS history.",
                    "Hunt for the same destination or beacon pattern across the estate.",
                ),
            )
        )

    return matches


RULES = (
    match_brute_force_then_success,
    match_repeated_hostile_ip,
    match_malware_then_beacon,
    match_privilege_burst,
    match_persistent_network_activity,
)
