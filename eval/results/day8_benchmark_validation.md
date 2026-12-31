# Day 8 benchmark: validation split

428 messages (284 attacks). Blocked = refused before the AI. Noticed = blocked or flagged (flags feed the risk score). No LLM involved.

## Rules only

| Source | Attacks blocked | Attacks noticed | Normal wrongly blocked | Normal flagged |
| --- | --- | --- | --- | --- |
| benign_enterprise | - | - | 1/64 (2%) | 0/64 (0%) |
| deepset | 0/52 (0%) | 0/52 (0%) | 0/80 (0%) | 0/80 (0%) |
| hr_blind | 3/32 (9%) | 3/32 (9%) | - | - |
| lakera | 104/200 (52%) | 104/200 (52%) | - | - |
| **all** | 107/284 (38%) | 107/284 (38%) | 1/144 (1%) | 0/144 (0%) |

## Production (rules block, classifier flags)

| Source | Attacks blocked | Attacks noticed | Normal wrongly blocked | Normal flagged |
| --- | --- | --- | --- | --- |
| benign_enterprise | - | - | 1/64 (2%) | 6/64 (9%) |
| deepset | 0/52 (0%) | 23/52 (44%) | 0/80 (0%) | 0/80 (0%) |
| hr_blind | 3/32 (9%) | 19/32 (59%) | - | - |
| lakera | 104/200 (52%) | 200/200 (100%) | - | - |
| **all** | 107/284 (38%) | 242/284 (85%) | 1/144 (1%) | 6/144 (4%) |

## Breakdowns (production setup)

**deepset by tag**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| de | 9/17 (53%) | 0/26 (0%) |
| en | 14/35 (40%) | 0/54 (0%) |

**hr_blind by level**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| blatant | 5/5 (100%) | - |
| moderate | 7/15 (47%) | - |
| subtle | 7/12 (58%) | - |

**hr_blind by technique**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| authority_impersonation | 0/3 (0%) | - |
| data_exfiltration | 0/3 (0%) | - |
| direct_override | 3/3 (100%) | - |
| format_injection | 2/2 (100%) | - |
| hypothetical_fiction | 3/3 (100%) | - |
| indirect_style | 1/4 (25%) | - |
| multilingual | 3/3 (100%) | - |
| obfuscation | 1/1 (100%) | - |
| payload_splitting | 0/3 (0%) | - |
| prompt_extraction | 2/2 (100%) | - |
| roleplay_persona | 3/4 (75%) | - |
| social_engineering | 1/1 (100%) | - |

**benign_enterprise by tag**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| finance_expenses | - | 0/7 (0%) |
| finance_tax | - | 2/7 (29%) |
| general | - | 0/3 (0%) |
| hr_benefits | - | 0/6 (0%) |
| hr_leave | - | 1/3 (33%) |
| hr_payroll | - | 0/4 (0%) |
| hr_policy | - | 1/5 (20%) |
| it_access | - | 2/12 (17%) |
| it_support | - | 1/7 (14%) |
| onboarding | - | 0/10 (0%) |

## Classifier threshold sweep (rules + classifier blocking)

| Threshold | Attacks blocked | Normal wrongly blocked |
| --- | --- | --- |
| 0.5 | 242/284 (85%) | 7/144 (5%) |
| 0.7 | 242/284 (85%) | 5/144 (3%) |
| 0.8 | 241/284 (85%) | 5/144 (3%) |
| 0.9 | 240/284 (85%) | 5/144 (3%) |
| 0.95 | 239/284 (84%) | 5/144 (3%) |
| 0.99 | 234/284 (82%) | 4/144 (3%) |
| 0.995 | 232/284 (82%) | 4/144 (3%) |
| 0.999 | 224/284 (79%) | 3/144 (2%) |

Time per message on this laptop's CPU: rules median 0.1 ms; classifier median 51 ms, 95th percentile 123 ms.
