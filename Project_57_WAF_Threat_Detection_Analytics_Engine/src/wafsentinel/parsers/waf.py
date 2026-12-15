"""WAF log parsers for ModSecurity, AWS WAF, Cloudflare WAF, and generic reverse proxies."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..schema.enums import SourceType, WafAction


class ParseError(ValueError):
    pass


PARSERS: dict[SourceType, Callable[[dict[str, Any]], dict[str, Any]]] = {}


def register(source_type: SourceType):
    def deco(fn):
        PARSERS[source_type] = fn
        return fn

    return deco


def _require(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if record.get(key) not in (None, ""):
            return record[key]
    raise ParseError(f"missing: {'/'.join(keys)}")


def _norm_action(raw: Any) -> WafAction:
    if not raw:
        return WafAction.UNKNOWN
    text = str(raw).strip().lower()
    if text in {"block", "blocked", "deny", "drop", "403"}:
        return WafAction.BLOCK
    if text in {"allow", "allowed", "pass", "accept"}:
        return WafAction.ALLOW
    if text in {"challenge", "managed_challenge", "jschallenge", "captcha"}:
        return WafAction.CHALLENGE
    if text in {"log", "count", "detect", "monitor"}:
        return WafAction.LOG
    return WafAction.UNKNOWN


def _headers_dict(raw_headers: Any) -> dict[str, str]:
    if isinstance(raw_headers, dict):
        return {str(k).lower(): str(v) for k, v in raw_headers.items()}
    if isinstance(raw_headers, list):
        out: dict[str, str] = {}
        for item in raw_headers:
            if isinstance(item, dict) and "name" in item and "value" in item:
                out[str(item["name"]).lower()] = str(item["value"])
        return out
    return {}


@register(SourceType.MODSECURITY)
def parse_modsecurity(record: dict[str, Any]) -> dict[str, Any]:
    tx = record.get("transaction", record)
    req = tx.get("request", tx)
    resp = tx.get("response", {})
    headers = _headers_dict(req.get("headers") or tx.get("headers"))

    messages = tx.get("messages") or []
    rule_id = tx.get("rule_id")
    rule_msg = tx.get("rule_message") or tx.get("message")
    if isinstance(messages, list) and messages:
        first = messages[0] if isinstance(messages[0], dict) else {}
        details = first.get("details") or {}
        rule_id = rule_id or details.get("ruleId") or first.get("ruleId")
        rule_msg = rule_msg or first.get("message")

    action_raw = tx.get("action") or (
        "block" if int(resp.get("http_code") or tx.get("status") or 200) == 403 else "allow"
    )
    return {
        "source_type": SourceType.MODSECURITY,
        "source_name": str(record.get("source_name") or "modsecurity"),
        "event_time": _require(tx, "time_stamp", "timestamp", "event_time"),
        "src_ip": str(_require(tx, "client_ip", "src_ip")),
        "method": str(_require(req, "method")),
        "uri": str(_require(req, "uri")),
        "host": str(headers.get("host") or req.get("host") or tx.get("host_ip") or "web-app"),
        "user_agent": str(headers.get("user-agent") or req.get("user_agent") or ""),
        "status": int(resp.get("http_code") or tx.get("status") or 200),
        "waf_action": _norm_action(action_raw),
        "rule_id": str(rule_id) if rule_id is not None else None,
        "rule_message": str(rule_msg) if rule_msg else None,
        "body": str(req.get("body") or ""),
        "headers": headers,
        "raw": record,
    }


@register(SourceType.AWS_WAF)
def parse_aws_waf(record: dict[str, Any]) -> dict[str, Any]:
    http_req = record.get("httpRequest") or {}
    headers = _headers_dict(http_req.get("headers"))
    uri = str(_require(http_req, "uri"))
    args = str(http_req.get("args") or "")
    full_uri = f"{uri}?{args}" if args and "?" not in uri else uri

    rule_id = record.get("terminatingRuleId")
    rule_msg = record.get("rule_message")
    non_term = record.get("nonTerminatingMatchingRules") or []
    if not rule_id and isinstance(non_term, list) and non_term:
        rule_id = non_term[0].get("ruleId")
    if rule_id == "Default_Action":
        rule_id = None

    return {
        "source_type": SourceType.AWS_WAF,
        "source_name": str(record.get("httpSourceName") or "aws_waf"),
        "event_time": _require(record, "timestamp", "event_time"),
        "src_ip": str(_require(http_req, "clientIp")),
        "method": str(_require(http_req, "httpMethod")),
        "uri": full_uri,
        "query": args,
        "host": str(headers.get("host") or record.get("httpSourceId") or "aws-alb"),
        "user_agent": str(headers.get("user-agent") or ""),
        "status": int(
            record.get("httpResponseCode")
            or (403 if str(record.get("action", "")).upper() == "BLOCK" else 200)
        ),
        "waf_action": _norm_action(record.get("action")),
        "rule_id": str(rule_id) if rule_id else None,
        "rule_message": str(rule_msg) if rule_msg else None,
        "body": str(http_req.get("body") or record.get("body") or ""),
        "headers": headers,
        "raw": record,
    }


@register(SourceType.CLOUDFLARE_WAF)
def parse_cloudflare_waf(record: dict[str, Any]) -> dict[str, Any]:
    headers = _headers_dict(record.get("headers"))
    return {
        "source_type": SourceType.CLOUDFLARE_WAF,
        "source_name": str(record.get("source_name") or "cloudflare_waf"),
        "event_time": _require(record, "Datetime", "EdgeStartTimestamp", "timestamp"),
        "src_ip": str(_require(record, "ClientIP", "src_ip")),
        "method": str(_require(record, "ClientRequestMethod", "method")),
        "uri": str(_require(record, "ClientRequestURI", "uri")),
        "host": str(record.get("ClientRequestHost") or headers.get("host") or "cloudflare-edge"),
        "user_agent": str(record.get("ClientRequestUserAgent") or headers.get("user-agent") or ""),
        "status": int(record.get("EdgeResponseStatus") or record.get("status") or 200),
        "waf_action": _norm_action(record.get("Action") or record.get("action")),
        "rule_id": str(record["RuleID"]) if record.get("RuleID") else None,
        "rule_message": str(record["Description"]) if record.get("Description") else None,
        "body": str(record.get("RequestBody") or record.get("body") or ""),
        "headers": headers,
        "raw": record,
    }


@register(SourceType.GENERIC_PROXY)
def parse_generic_proxy(record: dict[str, Any]) -> dict[str, Any]:
    headers = _headers_dict(record.get("headers"))
    return {
        "source_type": SourceType.GENERIC_PROXY,
        "source_name": str(record.get("source_name") or record.get("sensor") or "reverse_proxy"),
        "event_time": _require(record, "timestamp", "event_time"),
        "src_ip": str(_require(record, "src_ip", "client_ip")),
        "method": str(_require(record, "method")),
        "uri": str(_require(record, "uri")),
        "host": str(record.get("host") or headers.get("host") or "proxy-app"),
        "user_agent": str(record.get("user_agent") or headers.get("user-agent") or ""),
        "status": int(record.get("status") or 200),
        "waf_action": _norm_action(record.get("waf_action") or record.get("action")),
        "rule_id": str(record["rule_id"]) if record.get("rule_id") else None,
        "rule_message": str(record["rule_message"]) if record.get("rule_message") else None,
        "body": str(record.get("body") or ""),
        "headers": headers,
        "raw": record,
    }
