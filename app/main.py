import hmac
from contextlib import asynccontextmanager
from typing import Any, Dict, List
import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from app.audit import get_recent_events, init_db, log_event
from app.config import settings
from app.detectors import inspect_prompt
from app.pii_redactor import redact_text


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="AI Firewall & Prompt Injection Gateway",
    version="1.0.0",
    lifespan=lifespan,
)


def verify_bearer(authorization: str = Header(...)) -> None:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(token, settings.gateway_api_key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")


@app.get("/health")
async def health() -> Dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/chat/completions", dependencies=[Depends(verify_bearer)])
async def proxy_chat_completions(request: Request, payload: Dict[str, Any]) -> Dict[str, Any]:
    client_ip = request.headers.get("X-Real-IP") or (request.client.host if request.client else "unknown")
    messages: List[Dict[str, Any]] = payload.get("messages", [])
    if not isinstance(messages, list) or not messages:
        raise HTTPException(status_code=400, detail="Field 'messages' must be a non-empty list")

    combined_text = "\n".join(str(m.get("content", "")) for m in messages)
    if len(combined_text) > settings.max_prompt_chars:
        raise HTTPException(status_code=413, detail="Prompt exceeds maximum allowed length")

    # 1. Prompt Injection & Jailbreak Inspection
    inspection = inspect_prompt(combined_text, settings.block_risk_threshold)
    if inspection["blocked"]:
        log_event(
            client_ip=client_ip,
            action="BLOCKED_INJECTION",
            risk_score=inspection["risk_score"],
            matched_rules=inspection["matched_rules"],
            redactions={},
            prompt_text=combined_text,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "Prompt blocked by AI Firewall",
                "risk_score": inspection["risk_score"],
                "matched_rules": inspection["matched_rules"],
            },
        )

    # 2. Input PII & Secret Redaction
    total_redactions: Dict[str, int] = {}
    sanitized_messages = []
    for msg in messages:
        content = str(msg.get("content", ""))
        if settings.redact_pii_input:
            content, counts = redact_text(content)
            for k, v in counts.items():
                total_redactions[k] = total_redactions.get(k, 0) + v
        sanitized_messages.append({**msg, "content": content})

    forward_payload = {**payload, "messages": sanitized_messages}

    # 3. Forward to Upstream Local LLM (vLLM / Ollama)
    headers = {
        "Authorization": f"Bearer {settings.upstream_llm_api_key}",
        "Content-Type": "application/json",
    }
    try:
        async with httpx.AsyncClient(timeout=settings.upstream_timeout_seconds) as client:
            resp = await client.post(settings.upstream_llm_url, headers=headers, json=forward_payload)
            resp.raise_for_status()
            llm_response = resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Upstream LLM error: {exc}")

    # 4. Output PII Redaction
    if settings.redact_pii_output:
        for choice in llm_response.get("choices", []):
            msg_obj = choice.get("message", {})
            if isinstance(msg_obj.get("content"), str):
                cleaned_out, out_counts = redact_text(msg_obj["content"])
                msg_obj["content"] = cleaned_out
                for k, v in out_counts.items():
                    total_redactions[f"OUT_{k}"] = total_redactions.get(f"OUT_{k}", 0) + v

    action = "ALLOWED_REDACTED" if total_redactions else "ALLOWED"
    log_event(
        client_ip=client_ip,
        action=action,
        risk_score=inspection["risk_score"],
        matched_rules=inspection["matched_rules"],
        redactions=total_redactions,
        prompt_text=combined_text,
    )
    return llm_response


@app.get("/audit/recent", dependencies=[Depends(verify_bearer)])
async def audit_recent(limit: int = 25) -> Dict[str, Any]:
    return {"events": get_recent_events(min(limit, 100))}
