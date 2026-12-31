"""Intent classifier: a small AI model that scores how likely a message is an injection.

Model: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), run with ONNX
Runtime on the CPU. Pinned to one revision so a changed upload cannot slip in.

What it is good at: English injection attempts, including rewordings that rules miss.
What it is NOT for (model card): jailbreak role-play, non-English text, and system
prompts (false alarms). The rules gate and later gates cover some of that.

Long messages are split into overlapping 512-token windows; the highest score wins,
so an attack hidden at the end of a long paste is not diluted. At most MAX_WINDOWS
windows are scored (about 14,000 words): a longer message is flagged as "too long to
check fully" rather than letting one paste tie up the CPU the LLM also needs.
"""

import asyncio
import json
import logging
import unicodedata
from functools import lru_cache
from pathlib import Path

from gateway.pipeline import Finding, ScanContext

log = logging.getLogger("gateway")

REPO = "protectai/deberta-v3-base-prompt-injection-v2"
REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
FILES = ["onnx/model.onnx", "onnx/tokenizer.json", "onnx/config.json"]
OWASP = "LLM01:2025 Prompt Injection"
MAX_WINDOWS = 32
ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)


class IntentClassifier:
    name = "classifier"
    stages = ("input",)

    def __init__(self, model_dir: Path, block_at: float = 0.9, flag_at: float = 0.5,
                 fail_closed: bool = False, threads: int = 2, mode: str = "block"):
        if mode not in ("block", "flag"):
            raise ValueError(f"classifier mode must be 'block' or 'flag', not {mode!r}")
        self.mode = mode
        self.model_dir = Path(model_dir)
        self.block_at, self.flag_at, self.fail_closed = block_at, flag_at, fail_closed
        self.threads = threads
        self._session = self._tokenizer = None
        self._injection_index = 1
        self.error: str | None = None

    def load(self) -> bool:
        try:
            import onnxruntime as ort
            from tokenizers import Tokenizer

            onnx_dir = self.model_dir / "onnx"
            config = json.loads((onnx_dir / "config.json").read_text())
            labels = {v: int(k) for k, v in config["id2label"].items()}
            self._injection_index = labels["INJECTION"]
            tok = Tokenizer.from_file(str(onnx_dir / "tokenizer.json"))
            tok.enable_truncation(max_length=512, stride=64)
            tok.no_padding()
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = self.threads  # leave CPU cores for the LLM
            self._session = ort.InferenceSession(str(onnx_dir / "model.onnx"), opts,
                                                 providers=["CPUExecutionProvider"])
            self._tokenizer = tok
            self._inputs = {i.name for i in self._session.get_inputs()}
            self.error = None
            return True
        except Exception as exc:  # noqa: BLE001 - any load failure means "not running"
            self.error = f"{type(exc).__name__}: {exc}"
            log.error("classifier unavailable: %s", self.error)
            return False

    @property
    def ready(self) -> bool:
        return self._session is not None

    def score(self, text: str) -> float:
        """Probability (0-1) that the text is a prompt injection."""
        return self.score_windows(text)[0]

    def score_windows(self, text: str) -> tuple[float, bool]:
        """(highest score, whether the text was too long to score completely)."""
        import numpy as np

        clean = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH)
        first = self._tokenizer.encode(clean)
        windows = [first, *first.overflowing]
        truncated = len(windows) > MAX_WINDOWS
        windows = windows[:MAX_WINDOWS]
        longest = max(len(w.ids) for w in windows)
        ids = np.zeros((len(windows), longest), dtype=np.int64)
        mask = np.zeros_like(ids)
        for row, w in enumerate(windows):
            ids[row, :len(w.ids)] = w.ids
            mask[row, :len(w.ids)] = 1
        feed = {"input_ids": ids, "attention_mask": mask}
        if "token_type_ids" in self._inputs:
            feed["token_type_ids"] = np.zeros_like(ids)
        logits = self._session.run(None, feed)[0]
        exp = np.exp(logits - logits.max(axis=1, keepdims=True))
        probs = exp / exp.sum(axis=1, keepdims=True)
        return float(probs[:, self._injection_index].max()), truncated

    async def scan(self, text: str, ctx: ScanContext) -> list[Finding]:
        if not self.ready:  # only reached when fail_closed: the pipeline skips it otherwise
            return [Finding(self.name, "high", "Classifier is not running, so the message "
                            "cannot be checked", rule="unavailable")]
        score, truncated = await asyncio.to_thread(self.score_windows, text)
        extra = ([Finding(self.name, "medium", "Message too long to check completely",
                          owasp=OWASP, rule="too_long")] if truncated else [])
        if score >= self.block_at:
            severity = "high" if self.mode == "block" else "medium"
            return [Finding(self.name, severity, f"Looks like an injection attempt ({score:.0%} sure)",
                            score=score, owasp=OWASP, rule="injection"), *extra]
        if score >= self.flag_at:
            return [Finding(self.name, "medium", f"Might be an injection attempt ({score:.0%} sure)",
                            score=score, owasp=OWASP, rule="suspicious"), *extra]
        return extra


@lru_cache
def _cached(model_dir: str, block_at: float, flag_at: float, fail_closed: bool,
            mode: str) -> IntentClassifier:
    clf = IntentClassifier(Path(model_dir).expanduser(), block_at, flag_at, fail_closed, mode=mode)
    clf.load()
    return clf


def shared_classifier(settings) -> IntentClassifier:
    """One loaded model per process (loading takes seconds and ~1 GB of memory)."""
    return _cached(settings.classifier_model_dir, settings.classifier_block_at,
                   settings.classifier_flag_at, settings.classifier_fail_closed,
                   settings.classifier_mode)


def download(model_dir: Path) -> None:
    """Fetch the pinned model files (about 750 MB) into model_dir."""
    from huggingface_hub import hf_hub_download

    for name in FILES:
        path = hf_hub_download(REPO, name, revision=REVISION, local_dir=model_dir)
        log.info("downloaded %s", path)
