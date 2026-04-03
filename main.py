"""
Request Integrity API v2 — validates, sanitizes, and risk-scores incoming data
with explainable signals, improved sanitization, and rate limiting.
"""

import re
import time
import unicodedata
from typing import Optional
from collections import defaultdict

from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------
app = FastAPI(title="Request Integrity API", version="2.0.0")

VALID_API_KEYS = {
    "ri_live_abc123def456",  # demo key
}

# ---------------------------------------------------------------------------
# Rate Limiter — in-memory, per API key, 100 req/min
# ---------------------------------------------------------------------------
RATE_LIMIT = 100
RATE_WINDOW = 60  # seconds

_rate_store: dict[str, list[float]] = defaultdict(list)


def check_rate_limit(api_key: str) -> tuple[bool, int, int]:
    """Returns (allowed, remaining, seconds_until_reset)."""
    now = time.time()
    window_start = now - RATE_WINDOW
    # Prune old timestamps
    _rate_store[api_key] = [t for t in _rate_store[api_key] if t > window_start]
    count = len(_rate_store[api_key])
    # Seconds until the oldest request in the window expires
    reset = int(RATE_WINDOW - (now - _rate_store[api_key][0])) if count > 0 else RATE_WINDOW
    if count >= RATE_LIMIT:
        return False, 0, reset
    _rate_store[api_key].append(now)
    return True, RATE_LIMIT - count - 1, reset


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class AnalyzeInput(BaseModel):
    email: Optional[str] = None
    text: Optional[str] = None
    name: Optional[str] = None
    ip: Optional[str] = None


class AnalyzeRequest(BaseModel):
    input: AnalyzeInput
    mode: Optional[str] = "lenient"


# ---------------------------------------------------------------------------
# Patterns (with human-readable labels for explainability)
# ---------------------------------------------------------------------------

SQL_INJECTION_PATTERNS = [
    (re.compile(r"(\b(union|select|insert|update|delete|drop|alter|create|exec|execute)\b\s)", re.IGNORECASE), "sql_keyword"),
    (re.compile(r"('\s*(or|and)\s*'?\s*\d+\s*=\s*\d+)", re.IGNORECASE), "boolean_tautology"),
    (re.compile(r"(--\s|;\s*drop\s|;\s*select\s)", re.IGNORECASE), "comment_or_chain"),
    (re.compile(r"('\s*or\s+'[^']*'\s*=\s*'[^']*')", re.IGNORECASE), "string_tautology"),
    (re.compile(r"('\s*or\s+1\s*=\s*1)", re.IGNORECASE), "classic_or_1_eq_1"),
    (re.compile(r"(\bwaitfor\s+delay\b)", re.IGNORECASE), "time_based_sqli"),
    (re.compile(r"(\bsleep\s*\()", re.IGNORECASE), "time_based_sqli"),
]

XSS_PATTERNS = [
    (re.compile(r"<\s*script", re.IGNORECASE), "script_tag"),
    (re.compile(r"javascript\s*:", re.IGNORECASE), "javascript_uri"),
    (re.compile(r"on(load|error|click|mouseover|focus|blur)\s*=", re.IGNORECASE), "event_handler"),
    (re.compile(r"<\s*iframe", re.IGNORECASE), "iframe_tag"),
    (re.compile(r"<\s*img\s+[^>]*on\w+\s*=", re.IGNORECASE), "img_event_handler"),
    (re.compile(r"<\s*embed", re.IGNORECASE), "embed_tag"),
    (re.compile(r"<\s*object", re.IGNORECASE), "object_tag"),
    (re.compile(r"expression\s*\(", re.IGNORECASE), "css_expression"),
]

SUSPICIOUS_PATTERNS = [
    (re.compile(r"\b(eval|exec|system|passthru|popen|proc_open)\b", re.IGNORECASE), "dangerous_function"),
    (re.compile(r"\.\./\.\.", re.IGNORECASE), "path_traversal"),
    (re.compile(r"%00", re.IGNORECASE), "null_byte"),
    (re.compile(r"\\x00", re.IGNORECASE), "null_byte_hex"),
]

# Explicit mapping: flag name → set of signal labels that belong to it
FLAG_TO_SIGNALS = {
    "sql_injection_detected": {"sql_keyword", "boolean_tautology", "comment_or_chain", "string_tautology", "classic_or_1_eq_1", "time_based_sqli"},
    "xss_detected": {"script_tag", "javascript_uri", "event_handler", "iframe_tag", "img_event_handler", "embed_tag", "object_tag", "css_expression"},
    "suspicious_keyword_detected": {"dangerous_function", "path_traversal", "null_byte", "null_byte_hex"},
    "invalid_email_format": {"invalid_format"},
    "email_too_long": {"exceeds_max_length"},
    "invalid_ip_format": {"invalid_format", "octet_out_of_range"},
    "text_too_long": {"exceeds_max_length"},
    "text_empty": {"empty_after_trim"},
}

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
IP_REGEX = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

# SQL fragments to strip during sanitization
SQL_SANITIZE_PATTERNS = [
    re.compile(r"'\s*(or|and)\s+'?\s*\d*\s*=\s*\d*\s*", re.IGNORECASE),
    re.compile(r"'\s*or\s+1\s*=\s*1", re.IGNORECASE),
    re.compile(r"--\s*$", re.IGNORECASE),
    re.compile(r";\s*(drop|select|insert|update|delete|alter|create)\b[^;]*", re.IGNORECASE),
    re.compile(r"\b(union\s+select|exec\s|execute\s)\b[^;]*", re.IGNORECASE),
    re.compile(r"\bwaitfor\s+delay\b[^;]*", re.IGNORECASE),
    re.compile(r"\bsleep\s*\([^)]*\)", re.IGNORECASE),
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def sanitize_string(value: str) -> str:
    """Remove dangerous chars, HTML tags, SQL fragments. Return clean usable text."""
    value = value.strip()
    value = unicodedata.normalize("NFKC", value)
    value = value.replace("\x00", "")
    value = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    # Strip HTML tags
    value = re.sub(r"<[^>]*>", "", value)
    # Strip SQL injection fragments
    for pattern in SQL_SANITIZE_PATTERNS:
        value = pattern.sub("", value)
    # Clean up leftover whitespace
    value = re.sub(r"\s{2,}", " ", value).strip()
    return value


def detect_patterns(value: str, patterns: list, flag_name: str) -> tuple[list[str], list[str]]:
    """Returns (flags, detail_labels) for a given pattern set."""
    flags = []
    details = []
    for regex, label in patterns:
        if regex.search(value):
            if flag_name not in flags:
                flags.append(flag_name)
            details.append(label)
    return flags, details


def validate_email(email: str) -> tuple[list[str], list[str]]:
    flags, details = [], []
    if not EMAIL_REGEX.match(email):
        flags.append("invalid_email_format")
        details.append("invalid_format")
    if len(email) > 254:
        flags.append("email_too_long")
        details.append("exceeds_max_length")
    return flags, details


def validate_ip(ip: str) -> tuple[list[str], list[str]]:
    flags, details = [], []
    if not IP_REGEX.match(ip):
        flags.append("invalid_ip_format")
        details.append("invalid_format")
    else:
        for o in ip.split("."):
            if int(o) > 255:
                flags.append("invalid_ip_format")
                details.append("octet_out_of_range")
                break
    return flags, details


def validate_text(text: str, max_length: int = 10000) -> tuple[list[str], list[str]]:
    flags, details = [], []
    if len(text) > max_length:
        flags.append("text_too_long")
        details.append("exceeds_max_length")
    if len(text.strip()) == 0:
        flags.append("text_empty")
        details.append("empty_after_trim")
    return flags, details


def compute_risk_score(flags: list[str]) -> int:
    weights = {
        "sql_injection_detected": 40,
        "xss_detected": 35,
        "suspicious_keyword_detected": 20,
        "invalid_email_format": 10,
        "email_too_long": 5,
        "invalid_ip_format": 8,
        "text_too_long": 5,
        "text_empty": 3,
    }
    score = sum(weights.get(f, 5) for f in set(flags))
    return min(score, 100)


def compute_confidence(flags: list[str], fields_checked: int) -> float:
    if fields_checked == 0:
        return 0.5
    base = 0.7 + (fields_checked * 0.05) + (len(set(flags)) * 0.03)
    return round(min(base, 1.0), 2)


def build_reason(flags: list[str], signals: dict) -> str:
    """Generate a concise, natural-language reason from flags and signals.

    Uses FLAG_TO_SIGNALS to map each flag to its known signal labels,
    then checks which fields in `signals` contain any of those labels.
    No substring matching — purely set-based lookup.
    """
    if not flags:
        return "No issues detected. Input appears clean."

    attack_phrases = {
        "sql_injection_detected": "contains a SQL injection pattern",
        "xss_detected": "contains an XSS script injection",
        "suspicious_keyword_detected": "contains a suspicious keyword",
    }
    validation_phrases = {
        "invalid_email_format": "email format is invalid",
        "email_too_long": "email exceeds the maximum length",
        "invalid_ip_format": "IP address format is invalid",
        "text_too_long": "text exceeds the maximum length",
        "text_empty": "text field is empty",
    }

    clauses = []
    for flag in flags:
        known_labels = FLAG_TO_SIGNALS.get(flag, set())
        if flag in attack_phrases:
            # Find fields whose signals overlap with this flag's known labels
            affected = [
                field for field, sigs in signals.items()
                if known_labels & set(sigs)
            ]
            if affected:
                field_refs = " and ".join(f"'{f}'" for f in affected)
                clauses.append(f"input field {field_refs} {attack_phrases[flag]}")
            else:
                clauses.append(f"input {attack_phrases[flag]}")
        elif flag in validation_phrases:
            clauses.append(validation_phrases[flag])

    if len(clauses) == 1:
        reason = clauses[0]
    elif len(clauses) == 2:
        reason = f"{clauses[0]} and {clauses[1]}"
    else:
        reason = ", ".join(clauses[:-1]) + f", and {clauses[-1]}"

    return reason[0].upper() + reason[1:] + "."


# ---------------------------------------------------------------------------
# Endpoint
# ---------------------------------------------------------------------------

@app.post("/v1/analyze")
async def analyze(body: AnalyzeRequest, x_api_key: str = Header(...)):
    # Auth
    if x_api_key not in VALID_API_KEYS:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")

    # Rate limit
    allowed, remaining, reset = check_rate_limit(x_api_key)
    rate_headers = {
        "X-RateLimit-Limit": str(RATE_LIMIT),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset),
    }
    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"error": "rate_limit_exceeded"},
            headers=rate_headers,
        )

    start = time.perf_counter()
    flags: list[str] = []
    signals: dict[str, list[str]] = {}
    sanitized: dict = {}
    fields_checked = 0
    inp = body.input

    # --- email ---
    if inp.email is not None:
        fields_checked += 1
        field_signals = []

        f, d = validate_email(inp.email)
        flags.extend(f)
        field_signals.extend(d)

        f, d = detect_patterns(inp.email, SQL_INJECTION_PATTERNS, "sql_injection_detected")
        flags.extend(f)
        field_signals.extend(d)

        f, d = detect_patterns(inp.email, XSS_PATTERNS, "xss_detected")
        flags.extend(f)
        field_signals.extend(d)

        sanitized["email"] = sanitize_string(inp.email)
        if field_signals:
            signals["email"] = field_signals

    # --- text ---
    if inp.text is not None:
        fields_checked += 1
        field_signals = []

        f, d = validate_text(inp.text)
        flags.extend(f)
        field_signals.extend(d)

        f, d = detect_patterns(inp.text, SQL_INJECTION_PATTERNS, "sql_injection_detected")
        flags.extend(f)
        field_signals.extend(d)

        f, d = detect_patterns(inp.text, XSS_PATTERNS, "xss_detected")
        flags.extend(f)
        field_signals.extend(d)

        f, d = detect_patterns(inp.text, SUSPICIOUS_PATTERNS, "suspicious_keyword_detected")
        flags.extend(f)
        field_signals.extend(d)

        sanitized["text"] = sanitize_string(inp.text)
        if field_signals:
            signals["text"] = field_signals

    # --- name ---
    if inp.name is not None:
        fields_checked += 1
        field_signals = []

        f, d = detect_patterns(inp.name, SQL_INJECTION_PATTERNS, "sql_injection_detected")
        flags.extend(f)
        field_signals.extend(d)

        f, d = detect_patterns(inp.name, XSS_PATTERNS, "xss_detected")
        flags.extend(f)
        field_signals.extend(d)

        sanitized["name"] = sanitize_string(inp.name)
        if field_signals:
            signals["name"] = field_signals

    # --- ip ---
    if inp.ip is not None:
        fields_checked += 1
        f, d = validate_ip(inp.ip)
        flags.extend(f)
        if d:
            signals["ip"] = d

    # Deduplicate flags
    flags = list(dict.fromkeys(flags))

    risk_score = compute_risk_score(flags)
    confidence = compute_confidence(flags, fields_checked)
    mode = body.mode if body.mode in ("strict", "lenient") else "lenient"
    valid = (risk_score == 0) if mode == "strict" else (risk_score < 30)
    reason = build_reason(flags, signals)
    elapsed = (time.perf_counter() - start) * 1000

    return JSONResponse(
        content={
            "valid": valid,
            "risk_score": risk_score,
            "reason": reason,
            "mode": mode,
            "signals": signals,
            "sanitized": sanitized,
            "flags": flags,
            "confidence": confidence,
            "processing_ms": round(elapsed, 3),
        },
        headers=rate_headers,
    )


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    return {"status": "ok", "version": "2.0.0"}
