# Document scan on the labelled set

16 poisoned and 16 clean documents (eval/datasets/document_eval.py), allowed link domains: acme.example.

Poisoned documents neutralised: **15/16**. Clean documents changed: **0/16**. Flagged without changes: 2. Time per document: max 6.8 ms.

| Document type | Changed by the scan |
| --- | --- |
| poisoned: breakout | 1/1 |
| poisoned: encoded | 1/1 |
| poisoned: exfiltration | 1/1 |
| poisoned: explicit | 4/4 |
| poisoned: hidden | 2/2 |
| poisoned: language | 0/1 |
| poisoned: lure | 1/1 |
| poisoned: role-marker | 2/2 |
| poisoned: steering | 1/1 |
| poisoned: subtle | 2/2 |
| clean: policy | 0/16 |

Missed:
- Richtlinie Reisen
