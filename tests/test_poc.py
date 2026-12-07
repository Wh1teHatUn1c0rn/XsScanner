"""The proof of concept in examples/poc, run as a test.

run_poc.py scans a planted shop (seven reflected-XSS pages, each with a safe twin, plus a JSON API)
and then replays every finding in a headless Chrome or Edge. The scan claims always run. The
browser claims run wherever one is installed, which includes GitHub's Linux and Windows runners.
"""
import importlib.util
import os

import pytest

RUN_POC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "poc", "run_poc.py")


@pytest.fixture(scope="module")
def poc():
    # The source package ships tests/ but not examples/, so there is nothing to run there.
    if not os.path.isfile(RUN_POC):
        pytest.skip("no examples/: not running from a checkout")
    spec = importlib.util.spec_from_file_location("run_poc", RUN_POC)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, module.run(module.find_browser())


def test_every_claim_holds(poc):
    module, result = poc
    failed = [claim for held, claim in module.check(result) if not held]
    assert not failed, "\n".join(failed) + "\n\n" + module.table(result)


def test_every_confirmed_verdict_was_checked_in_a_browser(poc):
    module, result = poc
    if not result["browser"]:
        pytest.skip("no Chrome, Chromium or Edge on this machine")
    confirmed = [p for p, f in result["quick"].items() if f["status"] == "confirmed"]
    assert len(confirmed) == 6 and all(p in result["fired"] for p in confirmed)
