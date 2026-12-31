"""Download the pinned classifier model (about 750 MB) for the gateway.

    uv run python scripts/download_models.py
"""

import logging
from pathlib import Path

from gateway.config import get_settings
from gateway.scanners.classifier import download

logging.basicConfig(level=logging.INFO, format="%(message)s")
target = Path(get_settings().classifier_model_dir).expanduser()
download(target)
print(f"model ready in {target}")
