import json

from wafsentinel.ingest.pipeline import ingest_file
from wafsentinel.schema.enums import SourceType, WafAction
from wafsentinel.storage import Store


def test_parse_all_four_waf_formats(tmp_path):
    store = Store(tmp_path / "waf.db")
    path = tmp_path / "logs.json"
    path.write_text(
        json.dumps(
            [
                {
                    "source": "modsecurity",
                    "record": {
                        "transaction": {
                            "time_stamp": "2026-12-15T10:00:00Z",
                            "client_ip": "203.0.113.10",
                            "action": "block",
                            "request": {
                                "method": "GET",
                                "uri": "/products?id=1",
                                "headers": {"Host": "shop.example", "User-Agent": "curl/8"},
                            },
                            "response": {"http_code": 403},
                            "messages": [{"message": "SQLi", "details": {"ruleId": "942100"}}],
                        }
                    },
                },
                {
                    "source": "aws_waf",
                    "record": {
                        "timestamp": 1797328860000,
                        "action": "ALLOW",
                        "terminatingRuleId": "Default_Action",
                        "httpSourceName": "ALB",
                        "httpRequest": {
                            "clientIp": "203.0.113.11",
                            "httpMethod": "POST",
                            "uri": "/api/orders",
                            "args": "a=1",
                            "headers": [{"name": "Host", "value": "api.example"}],
                        },
                    },
                },
                {
                    "source": "cloudflare_waf",
                    "record": {
                        "Datetime": "2026-12-15T10:02:00Z",
                        "ClientIP": "203.0.113.12",
                        "ClientRequestMethod": "GET",
                        "ClientRequestURI": "/search",
                        "ClientRequestHost": "edge.example",
                        "EdgeResponseStatus": 403,
                        "Action": "managed_challenge",
                        "RuleID": "cf-1",
                        "Description": "Bot challenge",
                    },
                },
                {
                    "source": "generic_proxy",
                    "record": {
                        "timestamp": "2026-12-15T10:03:00Z",
                        "src_ip": "203.0.113.13",
                        "method": "PUT",
                        "uri": "/profile",
                        "host": "app.example",
                        "status": 200,
                        "waf_action": "allow",
                    },
                },
            ]
        )
    )
    rep = ingest_file(path, store)
    events = store.load_events()
    store.close()

    assert rep.accepted == 4 and rep.rejected == 0
    assert events[0].source_type is SourceType.MODSECURITY
    assert events[0].waf_action is WafAction.BLOCK and events[0].rule_id == "942100"
    assert events[1].query == "a=1" and events[1].endpoint == "/api/orders"
    assert events[2].waf_action is WafAction.CHALLENGE
    assert events[3].method == "PUT"


def test_dedup_and_malformed_records(tmp_path):
    store = Store(tmp_path / "bad.db")
    p = tmp_path / "bad.jsonl"
    valid = json.dumps(
        {
            "source": "generic_proxy",
            "record": {
                "timestamp": "2026-12-15T10:00:00Z",
                "src_ip": "203.0.113.5",
                "method": "GET",
                "uri": "/",
                "host": "shop.example",
            },
        }
    )
    p.write_text(
        "\n".join(
            [
                valid,
                valid,
                "bad json",
                json.dumps({"source": "generic_proxy", "record": {"src_ip": "999.1.1.1"}}),
                json.dumps({"record": {"uri": "/"}}),
            ]
        )
        + "\n"
    )
    rep = ingest_file(p, store)
    store.close()
    assert rep.accepted == 1 and rep.duplicates == 1 and rep.rejected == 3
