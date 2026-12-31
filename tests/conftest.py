import os

# Unit tests must not depend on a 750 MB model being present: the classifier is
# switched off here and tested on its own (tests/test_classifier.py).
os.environ.setdefault("CLASSIFIER_ENABLED", "false")
# The risk engine needs Redis; gateway tests that want it inject a fake one (tests/test_risk_gateway.py).
os.environ.setdefault("RISK_ENABLED", "false")
# Audit events go to a file in tests that ask for them (tests/test_audit.py), never the repo.
os.environ.setdefault("AUDIT_ENABLED", "false")
