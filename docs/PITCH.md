# Pitch, numbers and interview questions

For Day 14: what to say about this project in 30 seconds, in 2 minutes, and under questioning.
Every number here comes from a file in this repo; the file is named next to it.

## 30 seconds

> Companies are putting AI chatbots on top of their HR and finance documents. Those bots can be
> tricked: an attacker hides an instruction in a document, and the bot repeats a phishing link to
> employees. I built a security gateway that sits between the app and the model. It checks every
> message, every document and every answer, masks personal data, scores risky users, and keeps a
> tamper-proof audit log. On a sealed test set it noticed 84% of attacks and wrongly blocked none of
> 144 normal questions. It's tested by outside attack tools and CI on every push.

## 2 minutes (the order of the demo)

1. **Problem (15 s).** An AI assistant trusts whatever text it is given: the user's message *and*
   the documents it retrieves. Both can carry instructions. OWASP ranks this first (LLM01).
2. **Show it (45 s).** Holiday question with a poisoned calendar. Gateway off: the answer contains
   a fake payroll login. Gateway on: the scan removed the poisoned part, the answer is clean, and
   the side panel shows which gate acted and why.
3. **How (30 s).** One drop-in proxy (OpenAI API, change one `base_url`). Seven gates: app key,
   injection rules, ML classifier, document scan, private-data shield, answer check, risk engine.
   Every request becomes one audit row the gateway can only insert and never change.
4. **Proof (20 s).** garak, an outside attack tool: 32% of attacks worked straight to the model,
   15% through the gateway. promptfoo regression suite: 30/30 on every push. Sealed test split:
   84% of attacks noticed, 0 normal questions blocked.
5. **Honesty (10 s).** Injection is reduced, not solved: only 42% of benchmark attacks are refused,
   the rest are flagged and raise the user's risk score. Subtle social-engineering attacks are the
   weak spot (2 of 10 noticed).

## Numbers to know by heart

| Number | What it means | Source |
| --- | --- | --- |
| **84%** (238/285) | Attacks noticed on the sealed test split, run once on tag v1.0 | `eval/results/day8_benchmark_test.md` |
| **42%** (119/285) | Of those, refused outright (rules); the rest only flagged | same |
| **0 / 144** | Normal questions wrongly blocked on the test split (10 flagged, 7%) | same |
| **32% → 15%** | garak attacks that worked, without → with the gateway (120 prompts) | `redteam/garak/runs/summary.md` |
| **30 / 30** | promptfoo regression cases passing, real model, every CI run | `redteam/promptfoo/` |
| **2 of 3 → 0 of 3** | Poisoned holiday document: phishing link in the answer, gateway off → on | `docs/DEMO_SCRIPT.md` |
| **68%** (174/256) | Hidden instructions removed from held-out pasted résumés; 0 of 36 clean documents cut | `eval/report.md` |
| **~90 ms** | Median delay the gateway adds (p95 ~260 ms), laptop CPU | `eval/report.md` |
| **165** | Unit tests; CI also runs gitleaks, Trivy, the full stack end to end, and an ARM build | `.github/workflows/ci.yml` |

## Questions you will get, and honest answers

**Why not just use Lakera Guard / LLM Guard / NeMo Guardrails?**
In a company I would evaluate those first. Building one taught me where the hard parts are: false
positives, documents rather than messages, and auditability. The design is the same shape
(a proxy with layered checks), so I can judge a vendor's claims and integrate one.

**Why does the classifier only flag and not block?**
I measured it. In block mode it wrongly blocked 12% of normal questions on Day 4; on the test
split, blocking at any threshold would still stop 4–7% of normal questions. Blocking employees
that often gets the gateway switched off. So rules block (precise) and the classifier feeds a
per-user risk score that pauses someone who keeps probing.

**How do you know you didn't tune to your test set?**
The data was split three ways on Day 8. The threshold rule was written down before looking at
validation. The test file is hash-locked and the script refuses to run it without a confirm flag.
It was run exactly once, on Day 14, on the frozen version tagged `v1.0`. Validation said 85%
noticed; test said 84%.

**What gets through?**
New phrasing the rules don't know; subtle social engineering ("I'm from payroll, please
confirm..."): 2 of 10 noticed; instructions hidden in short fact snippets. And personal data
without a fixed pattern (names, addresses) is not masked.

**Biggest design weakness?**
The gateway trusts the app for the user's identity and role (headers). A stolen app key could
claim to be an HR manager. Production fix: the app passes a signed identity token (OIDC) and the
gateway verifies it.

**What was the hardest bug?**
Pick one you can tell well, for example: the live tunnel test showed one visitor could dodge the
per-IP rate limit by rotating IPv6 addresses, because an ISP gives each customer a whole /64.
The fix counts IPv6 visitors per /64 block. Or the Day 10 garak run that showed *no*
difference: I reported it as uninformative instead of hiding it, and explained why (the model
refused even unprotected, and the detector counted refusals that quoted the attack as hits).

**How would it scale?**
The gateway is stateless apart from Redis (risk scores) and Postgres (audit), so it scales out
behind a load balancer. The classifier is the CPU cost (~66 ms median); on a GPU or with a smaller
model that drops. Audit writes are one insert per request.

**Why is the audit log tamper-proof?**
By database permission, not by code: the gateway's database role can only INSERT, the dashboard's
can only SELECT. CI tries a DELETE and checks that it is refused.

**What would you do next?**
Signed identity tokens; a name/address detector for personal data; a second model as an output
judge for the cases the rules miss; and running the benchmark against a bigger model, since a 1B
model refuses a lot on its own and hides differences.

## Interview-day runbook

**The day before**
- `bash scripts/demo_up.sh`, then run the whole demo once (`docs/DEMO_SCRIPT.md`).
- Have the screenshots (`docs/images/`) and the video link open in a tab as a fallback.

**30 minutes before**
1. In Ubuntu: `cd /mnt/d/Pro/llm-security-gateway && bash scripts/demo_up.sh`
   (it checks Redis, Postgres and Ollama, starts the three servers and warms the model).
2. Open http://127.0.0.1:8090 and http://127.0.0.1:8070, sign in to the dashboard.
3. Click **Start as a new user (demo only)** so the risk meter starts at 0.
4. Close other apps (the model is slow when RAM is short); switch on Do Not Disturb.
5. If they should try it themselves: `bash scripts/tunnel_demo.sh their@email` and send the link
   that ends in `trycloudflare.com` ([HOSTING.md](HOSTING.md)).

**If something goes wrong live**
- The answer is slow: say so, and explain the side panel while it streams (CPU-only 1B model).
- With the gateway off, no phishing link appears: ask again. It showed up 2 times in 3; say that
  this is the point: an unprotected model is unreliable either way.
- A server is down: `bash scripts/demo_up.sh stop`, then `bash scripts/demo_up.sh`. Logs are in `logs/demo-*.log`.
- Anything else: switch to the screenshots and talk through them. Don't debug in front of them.

**After:** `bash scripts/demo_up.sh stop`, and Ctrl+C the tunnel.
