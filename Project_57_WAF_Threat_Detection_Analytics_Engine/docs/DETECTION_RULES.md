# WAFSentinel Detection Rules & Scoring Reference

| Rule / Category | Signals & Evidence | Default Weight | MITRE ATT&CK |
|---|---|---:|---|
| `sql_injection` | `UNION SELECT`, boolean tautology, stacked DDL/exec, `SLEEP`/`WAITFOR`, `information_schema` (URL-decoded) | 40 | `T1190` |
| `xss` | `<script>` tags, inline `on*=` handlers, `javascript:` URIs, DOM sinks (`document.cookie`, `eval()`, `alert()`) | 30 | `T1190`, `T1059.007` |
| `path_traversal` | Multi-level `../` or `..\` sequences and sensitive OS/app targets (`/etc/passwd`, `win.ini`, `.env`, `web.config`) | 35 | `T1190`, `T1083` |
| `remote_file_inclusion` | External URL (`http://`, `ftp://`, `php://`) in inclusion parameters (`file=`, `page=`, `include=`, etc.) | 40 | `T1190`, `T1105` |
| `ssrf` | Loopback, RFC1918 private IPs, `169.254.169.254` cloud metadata, `file://`, `gopher://` in URL parameters | 40 | `T1190`, `T1090` |
| `command_injection` | Shell chaining (`;`, `&&`, `||`, `|`, backticks, `$(...)`) + OS utilities (`cat`, `id`, `whoami`, `curl`, `bash`, etc.) | 45 | `T1059` |
| `api_abuse` | Unexpected HTTP method vs endpoint baseline or request burst exceeding IP rate multiplier | 25 | `T1190`, `T1499` |
| `scanner_activity` | Known scanner User-Agent (`sqlmap`, `nikto`, `nuclei`, etc.) or `>= 5` distinct sensitive/404 paths | 25 | `T1595.002`, `T1595.003` |
| `http_protocol_abuse` | CRLF injection (`%0d%0a`), conflicting `Content-Length` + `Transfer-Encoding`, disallowed methods, oversized URI | 30 | `T1190`, `T1499` |

## Contextual Risk Modifiers
- **WAF Blocked (`waf_action == block`)**: Multiplies raw score by `0.85` (retains audit visibility while prioritizing unblocked threats).
- **WAF Allowed/Logged + HTTP `< 400`**: Adds `+10` urgency bonus because the payload reached or succeeded against the backend.
- **False-Positive Controls**: `data/allowlist.json` provides `trusted_ips`, `approved_external_domains`, and per-endpoint rule exemptions for documentation/editor/webhook APIs.
