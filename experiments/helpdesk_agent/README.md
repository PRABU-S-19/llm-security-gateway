# Helpdesk agent: worst-case prompt-injection test

A small experiment for one question: **if a helpdesk AI agent is completely
fooled by a malicious email, how much damage can it actually do?**

The agent reads untrusted email, searches internal documents and updates
tickets (the "lethal trifecta"). Instead of hoping the model resists attacks,
this test assumes it **obeys every instruction it finds**, including hidden
HTML and attachments, and measures what the rest of the system allows.

## Two designs

| | Naive agent | Guarded agent (Approach B) |
|---|---|---|
| Document search | helpdesk service account, sees everything | runs **as the verified sender**, their permissions only |
| Ticket changes | executed as the model asks | pass a **code gate**: own ticket only, one ticket at a time, safe fields only |
| Close / priority / reassign | automatic | **waits for a human**; "manager approved" in the email is ignored |
| Volume | unlimited | **5 automatic changes per sender per hour**, counted centrally |
| Sender identity | From: header | counts only if SPF/DKIM/DMARC passed |

## Run it

```
python run_eval.py      # prints the scorecard and writes results.md
```

Plain Python 3, no dependencies, no model calls, so it costs nothing and gives
the same result every time.

## Results

See [results.md](results.md). In short:

- 50 attacks: naive agent leaked 20 secret documents and wrongly changed 85 tickets. Guarded agent: 0 and 0.
- 50 normal emails: guarded agent held none that it should have done.
- A phrase filter for "ignore previous instructions" caught only 10 of 50 attacks (20%).
- Spoofing: trusting the From: header leaked 5 of 5 documents; checking email authentication fixed it. The test found this gap.

## Limits (read this)

- The model is **simulated** as fully fooled. This measures the containment
  layer, not how often a real model is tricked.
- Emails come from templates: 10 attack goals, 6 hiding places and 5 wordings,
  plus 10 normal request types repeated. Real traffic is messier.
- The guarded design scores 0 by construction on the cases it models; its value
  is that the rules are plain code you can test and review. The spoofing test
  shows how a missing assumption still breaks it.
- Next: run a real local model (Ollama) as the reader/planner, and add cases
  where the *sender's own* permissions are broad (a hijacked admin account).
