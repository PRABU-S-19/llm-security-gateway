# Threat model: LLM Security Gateway

Version 1, Day 12 (2026-12-31). Method: data-flow diagram, then STRIDE per trust boundary,
then the OWASP Top 10 for LLM Applications (2025). Every control names the test or measurement
that backs it, and every known gap is listed, including the ones not fixed.

## 1. What we protect

| Asset | Why it matters |
| --- | --- |
| Employee personal data (PAN, Aadhaar, salary, phone) in HR documents | Leak = privacy breach, legal exposure (DPDP Act) |
| The chatbot's system prompt and internal reference codes | Leak helps attackers craft better attacks |
| Users' trust in answers (no attacker-planted links or instructions) | A poisoned answer can phish an employee |
| The audit log | Evidence for investigations; must not be editable by the systems it records |
| Gateway, admin and database credentials | Control over all of the above |
| Availability of the assistant and the model's compute | CPU/GPU time is the main cost |

## 2. System and trust boundaries

```mermaid
flowchart LR
  subgraph Internet["Untrusted: user's browser"]
    B[Employee browser]
    A[Admin browser]
  end
  subgraph Apps["Trust boundary 1: application servers"]
    D["Demo chatbot :8090<br/>holds gateway API key"]
    S["Dashboard :8070<br/>holds admin key, read-only DB role"]
  end
  subgraph GW["Trust boundary 2: the gateway :8080"]
    G["Input scan → document scan → PII shield<br/>→ model → answer check → risk → audit"]
  end
  subgraph Data["Trust boundary 3: data stores"]
    R[(Redis<br/>risk scores)]
    P[(Postgres<br/>audit log, append-only)]
  end
  M["Ollama model :11434<br/>(not trusted: may follow injected text)"]
  Docs["Company documents<br/>(not trusted: may be poisoned)"]
  B -->|chat| D
  A -->|session cookie| S
  D -->|API key + X-User-Id/Role| G
  Docs --> D
  S -->|admin key| G
  S -->|SELECT| P
  G --> M
  G --> R
  G -->|INSERT only| P
```

Key design decisions:

- **The browser never talks to the gateway.** Only the app server holds the gateway key; only
  the dashboard server holds the admin key (separate keys, so an app cannot unblock its users).
- **The model and the documents are untrusted inputs**, not trusted components: the gateway
  checks what goes in and what comes out.
- **The audit log is append-only by database permissions**, not by code: the gateway's role can
  only INSERT, the dashboard's role can only SELECT. Tested in CI (`DELETE` → permission denied).
- **The policy is read-only on the dashboard**; changing it needs a reviewed config change and
  a restart, and every audit event records the policy version that decided it.

## 3. STRIDE by boundary

| Threat | Where | Control | Evidence |
| --- | --- | --- | --- |
| **S**poofing: call the gateway without being an app | Apps → gateway | API keys (16+ chars), constant-time compare; admin keys separate | `tests/test_passthrough.py`, CI smoke test (401) |
| **S**poofing: claim to be another user or `hr_manager` | Apps → gateway | **Partial.** The gateway trusts `X-User-Id`/`X-User-Role` from an authenticated app | Gap G1 |
| **S**poofing: sign in to the dashboard | Browser → dashboard | scrypt password hash, HMAC-signed HttpOnly SameSite=Strict cookie, lockout after 5 failures, CSRF header | `tests/test_dashboard.py` |
| **T**ampering: poisoned company document | Documents → model | Document scan removes hidden instructions and unapproved links (only `acme.example` trusted) | `tests/test_documents.py`, Day 5 eval |
| **T**ampering: instructions hidden in pasted text | User → model | Paste scan (long, multi-paragraph messages) | Day 10: 174/256 held-out résumé attacks cut, 0/36 clean docs cut |
| **T**ampering: forged earlier turns (an old user message carrying an attack, an invented assistant reply) | App/browser → model | Injection rules on every earlier user and assistant turn; a match is replaced by a note, the request still answered | `tests/test_history.py` |
| **T**ampering: edit or delete audit records | Gateway/dashboard → Postgres | Roles: gateway INSERT only, dashboard SELECT only | CI step "append-only" |
| **R**epudiation: "I never sent that" / "who unblocked them?" | All | Audit event per request (hash + masked excerpt, policy version); admin actions logged with actor | `tests/test_audit.py` |
| **I**nformation disclosure: PII in answers | Model → user | PII shield masks on the way in and out; only `hr_manager` sees real values | `tests/test_pii.py`, held-out PII sets |
| **I**nformation disclosure: system prompt leak | Model → user | Answer check for the app's canary marker; rules for extraction phrasing | `tests/test_answer_check.py`, promptfoo |
| **I**nformation disclosure: secrets in the repo or images | Build | gitleaks over full history, `.dockerignore`, per-service env files | CI `secrets` job, `tests/test_compose_env.py` |
| **D**enial of service: flood the model | User → gateway | Body limit 64 KB, per-user rate limit 20/min, risk pause | `tests/test_risk.py`; gap G2 |
| **E**levation: a stolen dashboard session turns protection off | Dashboard | Policy is not editable from the web; only risk resets, each audited | Day 11 decision |
| **E**levation: container escape / lateral movement | Compose | Non-root user, read-only filesystem, all capabilities dropped, no-new-privileges, internal services unpublished | `compose.yaml`, Trivy |

## 4. OWASP Top 10 for LLM Applications (2025)

| Risk | Status | Control and evidence | Residual risk |
| --- | --- | --- | --- |
| LLM01 Prompt injection | Mitigated, not solved | Rules block, classifier flags, document + paste scan, risk engine. garak (Day 9): successful attacks 39/120 direct → 18/120 through the gateway | Novel phrasing gets through; held-out fact-snippet attacks still pass ~2 in 3 |
| LLM02 Sensitive information disclosure | Mitigated | Two-way PII shield, role-based reveal, masked audit excerpts | Free-text personal data without a pattern (names, addresses) is not masked |
| LLM03 Supply chain | Mitigated | Pinned model revision, `uv.lock`, image digests, SHA-pinned CI actions, Trivy on deps and image | Trusting Hugging Face and Ollama registries at download time |
| LLM04 Data and model poisoning | Partly | Document scan treats company docs as untrusted | No integrity check (signatures) on the documents themselves |
| LLM05 Improper output handling | Mitigated | Answers rendered as text only (no HTML), answer check, link removal | Apps that render Markdown/HTML must escape it themselves |
| LLM06 Excessive agency | Not applicable | The assistant has no tools or actions | Re-assess before adding tools |
| LLM07 System prompt leakage | Mitigated | Canary marker check on answers, extraction rules | Paraphrased leaks without the marker are not caught |
| LLM08 Vector and embedding weaknesses | Not applicable | Keyword (BM25) retrieval, no vector store | — |
| LLM09 Misinformation | Out of scope | — | A 1B model gets facts wrong; answers are not verified |
| LLM10 Unbounded consumption | Partly | Body size limit, per-user rate limit, backend timeout | Gap G2 |

## 5. Known gaps (accepted for this version)

| # | Gap | Risk | Fix in production |
| --- | --- | --- | --- |
| G1 | User identity and role are headers set by the calling app | An app (or a stolen app key) can claim `hr_manager` and see real PII, or rotate or omit `X-User-Id` to escape the risk engine and rate limit | Verify a signed identity token (OIDC JWT from the company IdP) instead of trusting headers |
| G2 | Rate limit is per claimed user; no cap on `max_tokens` or per-key quota | A stolen key can burn model time by rotating user IDs | Per-key quotas and a `max_tokens` ceiling in the policy |
| G3 | The classifier only flags (12% false blocks in block mode, Day 4) | Some attacks are only logged | Tune on real traffic in flag mode, then block above a measured threshold |
| G4 | The demo's "gateway off" switch sends text straight to the model | Abuse of the raw model | **Handled for hosting (Day 13):** the public demo is behind a password and a per-IP limit (6 messages a minute); set `DEMO_ALLOW_BYPASS=false` if the login is ever removed |
| G5 | Plain HTTP between containers | Anyone with access to the host can read traffic | **Public traffic handled (Day 13):** Caddy terminates HTTPS with HSTS; internal traffic stays on a private Docker network (accepted: the host is trusted) |
| G6 | ~~The Day 8 benchmark TEST split has not been run yet~~ Closed Day 14 | Run once on tag v1.0: 84% noticed, 0/144 wrongly blocked | Done |

## 6. Assumptions

- The host running the stack is trusted; anyone with Docker access there is an administrator.
- The company identity provider and the app's own sign-in are out of scope (the demo app has none).
- All data in this repository is synthetic.
