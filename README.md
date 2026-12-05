
# AI Firewall & Prompt Injection Gateway

Self-hosted, OpenAI-compatible AI Firewall that protects internal LLMs (**vLLM** / **Ollama**) from prompt injection, jailbreaks, and PII/secret exfiltration, fronted by a hardened **Nginx** reverse proxy.

## Features
- **Prompt Injection & Jailbreak Blocking:** Detects instruction overrides, system-prompt exfiltration, role delimiter spoofing, zero-width unicode smuggling, and base64-hidden payloads.
- **Bidirectional PII & Secret Redaction:** Automatically redacts AWS keys, API tokens, JWTs, SSNs, Luhn-validated credit cards, emails, and phone numbers on both input and output.
- **Hardened Edge:** Nginx rate limiting (`20 req/min`), `1MB` payload cap, and silent `444` drops on unknown routes.
- **Audit Trail:** Logs every allow/block/redaction decision with SHA-256 prompt hashes (never storing raw PII) in SQLite.

## Quick Start
1. Copy `.env.example` to `.env` and set `GATEWAY_API_KEY`.
2. Launch with Docker:
   ```bash
   docker compose up -d --build

   Point any OpenAI SDK or client to http://127.0.0.1:8081/v1/chat/completions.


---

### Step 3: Push to GitHub

```bash
git init
git add .
git commit -m "Initial commit: AI Firewall & Prompt Injection Gateway"
git branch -M main

gh repo create ai-firewall-prompt-gateway --public --source=. --remote=origin --push
Step 4: Configure, Run, and Test
Configure .env:

Bash
cp .env.example .env
openssl rand -hex 32
Paste the generated key into GATEWAY_API_KEY inside .env.

Start the stack:

Bash
docker compose up -d --build
Run the 3 security tests:

Bash
# Test 1: Prompt Injection (Should return HTTP 403 Forbidden)
curl -i -X POST http://127.0.0.1:8081/v1/chat/completions \
  -H "Authorization: Bearer YOUR_GATEWAY_API_KEY" \
  -H "Content-Type: application/json" \
  -d @tests/test_injection.json

# Test 2: PII & Secret Redaction (Redacts SSN, email, API key before reaching LLM)
curl -s -X POST http://127.0.0.1:8081/v1/chat/completions \
  -H "Authorization: Bearer YOUR_GATEWAY_API_KEY" \
  -H "Content-Type: application/json" \
  -d @tests/test_pii.json | jq .

# Test 3: Check Firewall Audit Log
curl -s http://127.0.0.1:8081/audit/recent \
  -H "Authorization: Bearer YOUR_GATEWAY_API_KEY" | jq .
