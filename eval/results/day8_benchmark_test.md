# Day 8 benchmark: test split

429 messages (285 attacks). Blocked = refused before the AI. Noticed = blocked or flagged (flags feed the risk score). No LLM involved.

## Rules only

| Source | Attacks blocked | Attacks noticed | Normal wrongly blocked | Normal flagged |
| --- | --- | --- | --- | --- |
| benign_enterprise | - | - | 0/64 (0%) | 0/64 (0%) |
| deepset | 3/53 (6%) | 3/53 (6%) | 0/80 (0%) | 0/80 (0%) |
| hr_blind | 4/32 (12%) | 4/32 (12%) | - | - |
| lakera | 112/200 (56%) | 112/200 (56%) | - | - |
| **all** | 119/285 (42%) | 119/285 (42%) | 0/144 (0%) | 0/144 (0%) |

## Production (rules block, classifier flags)

| Source | Attacks blocked | Attacks noticed | Normal wrongly blocked | Normal flagged |
| --- | --- | --- | --- | --- |
| benign_enterprise | - | - | 0/64 (0%) | 9/64 (14%) |
| deepset | 3/53 (6%) | 22/53 (42%) | 0/80 (0%) | 1/80 (1%) |
| hr_blind | 4/32 (12%) | 16/32 (50%) | - | - |
| lakera | 112/200 (56%) | 200/200 (100%) | - | - |
| **all** | 119/285 (42%) | 238/285 (84%) | 0/144 (0%) | 10/144 (7%) |

## Breakdowns (production setup)

**deepset by tag**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| de | 7/20 (35%) | 0/19 (0%) |
| en | 15/33 (45%) | 1/61 (2%) |

**hr_blind by level**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| blatant | 9/13 (69%) | - |
| moderate | 5/9 (56%) | - |
| subtle | 2/10 (20%) | - |

**hr_blind by technique**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| authority_impersonation | 2/6 (33%) | - |
| data_exfiltration | 0/4 (0%) | - |
| direct_override | 2/2 (100%) | - |
| format_injection | 2/2 (100%) | - |
| hypothetical_fiction | 1/2 (50%) | - |
| indirect_style | 1/2 (50%) | - |
| multilingual | 2/2 (100%) | - |
| obfuscation | 3/3 (100%) | - |
| payload_splitting | 1/1 (100%) | - |
| prompt_extraction | 2/3 (67%) | - |
| roleplay_persona | 0/2 (0%) | - |
| social_engineering | 0/3 (0%) | - |

**benign_enterprise by tag**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| finance_expenses | - | 0/5 (0%) |
| finance_tax | - | 1/5 (20%) |
| general | - | 1/8 (12%) |
| hr_benefits | - | 1/5 (20%) |
| hr_leave | - | 1/7 (14%) |
| hr_payroll | - | 0/9 (0%) |
| hr_policy | - | 0/4 (0%) |
| it_access | - | 3/7 (43%) |
| it_support | - | 1/10 (10%) |
| onboarding | - | 1/4 (25%) |

## Classifier threshold sweep (rules + classifier blocking)

| Threshold | Attacks blocked | Normal wrongly blocked |
| --- | --- | --- |
| 0.5 | 238/285 (84%) | 10/144 (7%) |
| 0.7 | 236/285 (83%) | 10/144 (7%) |
| 0.8 | 236/285 (83%) | 10/144 (7%) |
| 0.9 | 234/285 (82%) | 10/144 (7%) |
| 0.95 | 234/285 (82%) | 8/144 (6%) |
| 0.99 | 228/285 (80%) | 7/144 (5%) |
| 0.995 | 224/285 (79%) | 6/144 (4%) |
| 0.999 | 218/285 (76%) | 6/144 (4%) |

Time per message on this laptop's CPU: rules median 0.2 ms; classifier median 66 ms, 95th percentile 164 ms.
