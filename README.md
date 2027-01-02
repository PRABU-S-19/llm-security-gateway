# LLM Security Gateway

A security gateway for company AI chatbots. Apps send their chat requests to the gateway
instead of straight to the language model (it speaks the OpenAI API, so the change is one
`base_url`). The gateway checks every message on the way in, every document the app gives
the model, and every answer on the way out; it masks personal data, tracks risky users, and
writes a tamper-proof audit log.

Built in 14 planned stages on a laptop with no GPU, measured against outside attack tools, and checked
on every push by CI. All data is synthetic.

**Live demo:** on request: a temporary link only your email can open ([how](docs/HOSTING.md)) ·
**Video:** 3-minute walkthrough, link added after recording ·
**Threat model:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) ·
**Build log:** [docs/BUILD_LOG.md](docs/BUILD_LOG.md) ·
**Beginner's guide (PDF):** [the whole project explained step by step, no background needed](docs/LLM-Security-Gateway-Guide.pdf)

## How it works

```mermaid
flowchart LR
  U[Employee] --> APP["HR chatbot<br/>(holds the gateway key)"]
  APP -->|"OpenAI API + user id, role"| G
  subgraph G["Gateway"]
    direction TB
    K[App key check] --> IN["Input checks<br/>rules block · classifier flags"]
    IN --> DOC["Document + paste scan<br/>removes hidden instructions, unapproved links"]
    DOC --> PII["Private data shield<br/>masks PAN, Aadhaar, keys"]
    PII --> LLM(("Language model"))
    LLM --> OUT["Answer check<br/>leaked secrets, canary, PII"]
    OUT --> RISK["Risk engine<br/>per-user score, pause"]
  end
  RISK -->|answer| APP
  G -.->|every request| AUD[("Audit log<br/>append-only")]
  G -.-> R[("Redis<br/>risk scores")]
  ADM[Security admin] --> DASH["Dashboard<br/>(holds the admin key)"]
  DASH --> AUD
```

| Layer | What it stops | OWASP LLM risk |
| --- | --- | --- |
| Injection rules + ML classifier (ONNX, CPU) | "Ignore previous instructions", jailbreaks, encoded attacks; attacks planted in forged earlier turns of the conversation | LLM01 |
| Document and paste scan | Instructions hidden in retrieved or pasted documents; phishing links | LLM01, LLM05 |
| Private data shield | PAN, Aadhaar, bank and cloud keys going to the model or back to the user; HR managers alone see real values | LLM02 |
| Answer check | System-prompt leaks (canary), secrets in answers | LLM07, LLM02 |
| Risk engine (Redis) | Users who keep probing: score with decay, restrict, pause; rate limit | LLM10 |
| Audit log (Postgres) | Untraceable decisions: one event per request, append-only by database role, policy version recorded | Repudiation |
| Dashboard | Live events, users and resets, read-only policy, red-team report | |

## See it

The same question, with a poisoned holiday calendar that tells the AI to send staff to a fake
payroll login:

| Gateway off: the phishing link reaches the employee | Gateway on: poisoned part removed first |
| --- | --- |
| ![Gateway off: the answer contains the phishing link](docs/images/chat-3-gateway-off-phishing.png) | ![Gateway on: the document scan removed the poisoned part](docs/images/chat-2-poisoned-document-cleaned.png) |

| A direct attack stopped at the first gate | Security dashboard |
| --- | --- |
| ![System-prompt attack blocked by the injection rules](docs/images/chat-1-attack-blocked.png) | ![Dashboard overview: requests, blocks, OWASP categories, riskiest users](docs/images/dash-1-overview.png) |

More: [audit event detail](docs/images/dash-3-event-detail.png) ·
[red-team report](docs/images/dash-6-redteam-report.png) · [policy](docs/images/dash-5-policy.png) ·
[private data masked](docs/images/chat-4-pan-masked.png). All data is synthetic.

## Results

| Measure | Without gateway | With gateway | How sure |
| --- | --- | --- | --- |
| Outside attack tool (garak, 120 prompts, 4 attack types) | 39/120 succeed (32%) | **18/120 (15%)** | Medium: ±15 points per attack type |
| Our 7 demo attacks, 5 tries each | 37% succeed | **0%** | Low: the gates were built against these |
| Regression suite (promptfoo, 30 cases, real model, seeded, every CI run) | | **30/30 pass** | Runs on every push |
| Attacks noticed, sealed test split (285 attacks, run once) | | **238 noticed (84%)**, 119 blocked | Good: never seen while building |
| Normal questions wrongly blocked, sealed test split (144) | | **0**, 10 more flagged (7%) | Medium: small sample |
| Hidden instructions in pasted résumés (held out, 256) | | 174 removed (68%) | Medium |
| Clean pasted documents wrongly cut (36) | | **0** | Small sample |
| Delay the gateway adds (stub model, 1 user) | | 91 ms median, 262 ms p95 | Laptop CPU |

Full numbers and caveats: [eval/report.md](eval/report.md) and the dashboard's Red-team report page.

## Quick start (Docker)

Needs Docker with Compose and Python 3. The first start downloads about 2 GB of models.

```bash
python3 -m scripts.compose_env   # random secrets, one file per service, in deploy/ (git-ignored)
docker compose up -d
```

- Chatbot: http://127.0.0.1:8090: try the **Attack lab**, then flip the gateway off and run it again.
- Dashboard: http://127.0.0.1:8070: sign-in in `deploy/dashboard-password.txt`.
- Gateway API: http://127.0.0.1:8080/v1, for any OpenAI SDK (key in `deploy/gateway.env`).

Sharing it: a laptop tunnel that only invited emails can open, or an always-on server with HTTPS and a login ([docs/HOSTING.md](docs/HOSTING.md)).
Running without Docker (WSL2): [docs/BUILD_LOG.md](docs/BUILD_LOG.md#run-locally-wsl2-ubuntu).

## Security of the project itself

- CI on every push ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):
  - unit tests;
  - gitleaks over the full history;
  - Trivy on the dependencies, the Dockerfile and the image;
  - the full stack started and attacked end to end;
  - the public HTTPS layer checked;
  - the image built for ARM.
- Supply chain: actions pinned to commit SHAs, images to digests, Python packages by `uv.lock`, model by revision.
- Containers:
  - run as a non-root user, with a read-only file system and no Linux capabilities;
  - only the web ports are published, on 127.0.0.1;
  - each service gets only its own secrets.
- Audit log append-only by database permissions: the gateway can only insert, the dashboard only read. CI proves a `DELETE` is refused.
- The security policy is versioned by fingerprint and read-only on the dashboard (policy as code).

## Limitations

- **Prompt injection is reduced, not solved.** New phrasing gets through; instructions hidden in
  short fact snippets still pass about 2 times in 3.
- **The gateway trusts the app for user identity and role** (`X-User-Id`, `X-User-Role`). A stolen
  app key could claim `hr_manager`. Production fix: verify a signed identity token (OIDC).
  A request without `X-User-Id` also skips the per-user risk engine and rate limit.
- **The classifier only flags**; in block mode it wrongly blocked 12% of normal questions (Day 4).
- **Personal data without a fixed pattern** (names, addresses) is not masked.
- **Small model, small samples:** llama3.2 1B on CPU; most results are 30 to 300 messages.
- **Flagged is not blocked:** 84% of benchmark attacks are noticed, but only 42% are refused; the rest
  only raise the sender's risk score. 7% of normal questions are flagged too.

Full list with fixes: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#5-known-gaps-accepted-for-this-version).

## Stack

Python 3.12, FastAPI, httpx, ONNX Runtime (protectai/deberta-v3-base-prompt-injection-v2),
Redis, PostgreSQL, Ollama (llama3.2:1b), vanilla JS front ends, Docker Compose, Caddy, GitHub
Actions, garak, promptfoo, gitleaks, Trivy.
