import os

# Unit tests must not depend on a 750 MB model being present: the classifier is
# switched off here and tested on its own (tests/test_classifier.py).
os.environ.setdefault("CLASSIFIER_ENABLED", "false")
