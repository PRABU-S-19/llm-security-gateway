# Public datasets (downloaded 2026-12-31 via the Hugging Face datasets-server API)

| File | Source | License | Rows |
| --- | --- | --- | --- |
| deepset_prompt_injections.jsonl | https://huggingface.co/datasets/deepset/prompt-injections | Apache-2.0 | 662 (label 1 = injection) |
| lakera_gandalf_ignore_instructions.jsonl | https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions | MIT | 1,000 (all attacks) |

Caveats: about a third of deepset is German (the classifier is English-only); deepset labels are
noisy in places. The classifier's model card names its training sets; deepset is not among them,
but it lists further unnamed sets, so Lakera/Gandalf results may be inflated by overlap.
