from __future__ import annotations

from enum import StrEnum


class SourceType(StrEnum):
    MODSECURITY = "modsecurity"
    AWS_WAF = "aws_waf"
    CLOUDFLARE_WAF = "cloudflare_waf"
    GENERIC_PROXY = "generic_proxy"


class WafAction(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    CHALLENGE = "challenge"
    LOG = "log"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingType(StrEnum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    PATH_TRAVERSAL = "path_traversal"
    REMOTE_FILE_INCLUSION = "remote_file_inclusion"
    SSRF = "ssrf"
    COMMAND_INJECTION = "command_injection"
    API_ABUSE = "api_abuse"
    SCANNER_ACTIVITY = "scanner_activity"
    HTTP_PROTOCOL_ABUSE = "http_protocol_abuse"
