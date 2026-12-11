from __future__ import annotations

from enum import StrEnum


class AuthResult(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"


class AuthMethod(StrEnum):
    PASSWORD = "password"
    SSH_KEY = "ssh_key"
    KERBEROS = "kerberos"
    NTLM = "ntlm"
    MFA = "mfa"
    UNKNOWN = "unknown"


class SourceType(StrEnum):
    WINDOWS_SECURITY = "windows_security"
    SSH_LOG = "ssh_log"
    WEB_IDP = "web_idp"
    JSON_GENERIC = "json_generic"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingType(StrEnum):
    BRUTE_FORCE = "brute_force"
    PASSWORD_SPRAY = "password_spray"
    SUCCESS_AFTER_FAILURES = "success_after_failures"
    IMPOSSIBLE_TRAVEL = "impossible_travel"
    UNUSUAL_TIME = "unusual_time"
    NEW_DEVICE = "new_device"
    NEW_IP = "new_ip"
    UNUSUAL_COUNTRY = "unusual_country"
