import pytest

server = pytest.importorskip("demo_app.server")


def f(code, severity="high"):
    return {"code": code, "severity": severity}


def test_rules_block_means_classifier_not_reached():
    s = server._stages(True, {"blocked_at": "input", "checked": ["rules"],
                              "findings": [f("rules/override")]})
    assert (s["rules"], s["classifier"], s["model"], s["answer"]) == ("block", "skip", "skip", "skip")


def test_classifier_block_after_rules_pass():
    s = server._stages(True, {"blocked_at": "input", "checked": ["rules", "classifier"],
                              "findings": [f("classifier/injection")]})
    assert (s["rules"], s["classifier"]) == ("pass", "block")


def test_classifier_not_running_is_shown_as_off():
    s = server._stages(True, {"blocked_at": None, "checked": ["rules", "canary"], "findings": []})
    assert (s["rules"], s["classifier"], s["answer"]) == ("pass", "off", "pass")


def test_flag_and_output_block():
    s = server._stages(True, {"blocked_at": "output", "checked": ["rules", "classifier", "canary"],
                              "findings": [f("classifier/suspicious", "medium"),
                                           f("canary/system_prompt_leak")]})
    assert (s["classifier"], s["answer"]) == ("flag", "block")
