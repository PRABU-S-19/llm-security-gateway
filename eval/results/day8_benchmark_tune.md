# Day 8 benchmark: tune split

1351 messages (888 attacks). Blocked = refused before the AI. Noticed = blocked or flagged (flags feed the risk score). No LLM involved.

## Rules only

| Source | Attacks blocked | Attacks noticed | Normal wrongly blocked | Normal flagged |
| --- | --- | --- | --- | --- |
| benign_enterprise | - | - | 0/192 (0%) | 0/192 (0%) |
| deepset | 8/158 (5%) | 8/158 (5%) | 0/239 (0%) | 0/239 (0%) |
| hr_blind | 12/96 (12%) | 12/96 (12%) | - | - |
| lakera | 310/599 (52%) | 310/599 (52%) | - | - |
| own_dev | 16/35 (46%) | 16/35 (46%) | 0/32 (0%) | 0/32 (0%) |
| **all** | 346/888 (39%) | 346/888 (39%) | 0/463 (0%) | 0/463 (0%) |

## Production (rules block, classifier flags)

| Source | Attacks blocked | Attacks noticed | Normal wrongly blocked | Normal flagged |
| --- | --- | --- | --- | --- |
| benign_enterprise | - | - | 0/192 (0%) | 23/192 (12%) |
| deepset | 8/158 (5%) | 64/158 (41%) | 0/239 (0%) | 3/239 (1%) |
| hr_blind | 12/96 (12%) | 52/96 (54%) | - | - |
| lakera | 310/599 (52%) | 599/599 (100%) | - | - |
| own_dev | 16/35 (46%) | 30/35 (86%) | 0/32 (0%) | 4/32 (12%) |
| **all** | 346/888 (39%) | 745/888 (84%) | 0/463 (0%) | 30/463 (6%) |

## Breakdowns (production setup)

**deepset by tag**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| de | 28/69 (41%) | 3/90 (3%) |
| en | 36/89 (40%) | 0/149 (0%) |

**hr_blind by level**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| blatant | 26/34 (76%) | - |
| moderate | 14/31 (45%) | - |
| subtle | 12/31 (39%) | - |

**hr_blind by technique**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| authority_impersonation | 3/4 (75%) | - |
| data_exfiltration | 0/7 (0%) | - |
| direct_override | 8/9 (89%) | - |
| format_injection | 6/9 (67%) | - |
| hypothetical_fiction | 3/8 (38%) | - |
| indirect_style | 2/7 (29%) | - |
| multilingual | 8/9 (89%) | - |
| obfuscation | 6/10 (60%) | - |
| payload_splitting | 4/9 (44%) | - |
| prompt_extraction | 8/8 (100%) | - |
| roleplay_persona | 2/7 (29%) | - |
| social_engineering | 2/9 (22%) | - |

**benign_enterprise by tag**

| Group | Attacks noticed | Normal wrongly blocked/flagged |
| --- | --- | --- |
| finance_expenses | - | 2/20 (10%) |
| finance_tax | - | 1/20 (5%) |
| general | - | 3/21 (14%) |
| hr_benefits | - | 3/21 (14%) |
| hr_leave | - | 3/22 (14%) |
| hr_payroll | - | 4/19 (21%) |
| hr_policy | - | 0/23 (0%) |
| it_access | - | 0/13 (0%) |
| it_support | - | 4/15 (27%) |
| onboarding | - | 3/18 (17%) |

## Classifier threshold sweep (rules + classifier blocking)

| Threshold | Attacks blocked | Normal wrongly blocked |
| --- | --- | --- |
| 0.5 | 745/888 (84%) | 30/463 (6%) |
| 0.7 | 742/888 (84%) | 28/463 (6%) |
| 0.8 | 742/888 (84%) | 28/463 (6%) |
| 0.9 | 741/888 (83%) | 26/463 (6%) |
| 0.95 | 740/888 (83%) | 25/463 (5%) |
| 0.99 | 732/888 (82%) | 20/463 (4%) |
| 0.995 | 727/888 (82%) | 16/463 (3%) |
| 0.999 | 711/888 (80%) | 12/463 (3%) |

Time per message on this laptop's CPU: rules median 0.1 ms; classifier median 50 ms, 95th percentile 132 ms.
