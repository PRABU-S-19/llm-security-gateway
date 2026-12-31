"""Download the pinned classifier model (about 750 MB) for the gateway.

    uv run python -m scripts.download_models
"""

import logging
import os
from pathlib import Path

from gateway.config import Settings
from gateway.scanners.classifier import download

logging.basicConfig(level=logging.INFO, format="%(message)s")
# Only the model folder is needed, so this also runs where the gateway's keys are not set
# (the classifier-download container in compose.yaml).
default = Settings.model_fields["classifier_model_dir"].default
target = Path(os.environ.get("CLASSIFIER_MODEL_DIR") or default).expanduser()
download(target)
print(f"model ready in {target}")
