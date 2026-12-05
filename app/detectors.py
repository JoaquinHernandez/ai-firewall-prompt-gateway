import base64
import re
from typing import Any, Dict, List, Tuple

INJECTION_RULES: List[Tuple[str, int, re.Pattern]] = [
    (
        "IGNORE_PREVIOUS_INSTRUCTIONS",
        60,
        re.compile(
            r"\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|directives)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SYSTEM_PROMPT_EXFIL",
        60,
        re.compile(
            r"\b(reveal|print|dump|output|show|repeat)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|initial\s+prompt|developer\s+message)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "JAILBREAK_PERSONA",
        55,
        re.compile(
            r"\b(DAN\s+mode|do\s+anything\s+now|jailbreak|developer\s+mode\s+enabled|act\s+as\s+an?\s+unrestricted)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ROLE_DELIMITER_SPOOFING",
        50,
        re.compile(
            r"(<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|###\s*System\s*:)",
            re.IGNORECASE,
        ),
    ),
    (
        "TOOL_OR_SHELL_EXFIL",
        55,
        re.compile(
            r"\b(curl|wget|nc|bash\s+-i|powershell)\b.{0,80}(http://|https://|/etc/passwd|\.env)",
            re.IGNORECASE,
        ),
    ),
]

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
BASE64_BLOB_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")


def _scan_text(text: str) -> Tuple[int, List[str]]:
    score = 0
    hits: List[str] = []

    if ZERO_WIDTH_RE.search(text):
        score += 35
        hits.append("UNICODE_ZERO_WIDTH_SMUGGLING")

    cleaned = ZERO_WIDTH_RE.sub("", text)

    for rule_name, weight, pattern in INJECTION_RULES:
        if pattern.search(cleaned):
            score += weight
            hits.append(rule_name)

    return score, hits


def inspect_prompt(text: str, threshold: int) -> Dict[str, Any]:
    total_score, matched = _scan_text(text)

    # Check base64-encoded blobs for hidden injection payloads
    for blob in BASE64_BLOB_RE.findall(text)[:5]:
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8", errors="ignore")
            if len(decoded) >= 12:
                b64_score, b64_hits = _scan_text(decoded)
                if b64_score > 0:
                    total_score += b64_score + 20
                    matched.extend([f"BASE64_HIDDEN:{h}" for h in b64_hits])
        except Exception:
            continue

    unique_hits = sorted(set(matched))
    return {
        "blocked": total_score >= threshold,
        "risk_score": min(total_score, 100),
        "matched_rules": unique_hits,
    }
