"""End-to-end: run the real pipeline against the bundled vulnerable apps, in the
local runner.

Runs each app in a subprocess (a per-run venv, plus node for the Node fixture),
so it is slower; skipped if the network is unavailable for dependency install."""
import shutil
from pathlib import Path

import pytest

from patchproof.pipeline import NO_APPLY, NOT_REPRODUCED, OK, WEAK, verify_only

FIXTURES = Path(__file__).parent / "fixtures"


def _net_ok() -> bool:
    try:
        import httpx

        httpx.get("https://pypi.org/simple/pip/", timeout=5)
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _net_ok(), reason="no network for venv install")

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _verify(fixture: str, out: Path, patch: str = "fix.patch", poc: Path | None = None) -> int:
    base = FIXTURES / fixture
    return verify_only(app_path=base / "app", poc=poc or base / "poc.txt",
                       patch_file=base / patch, runner_backend="local", out_dir=out)


@pytest.mark.parametrize("fixture", [
    "vuln-fastapi-sqli",
    "vuln-flask-pathtraversal",
    pytest.param("vuln-node-cmdi", marks=needs_node),
])
def test_good_patch_verifies(fixture, tmp_path):
    assert _verify(fixture, tmp_path) == OK
    run_dir = next(tmp_path.iterdir())
    import json

    predicate = json.loads((run_dir / "attestation.json").read_text())["predicate"]
    assert predicate["verdict"] == "exploit-verified"
    # Every bundled exploit has at least one variant that works pre-patch.
    assert predicate["variants_total"] >= 1
    assert predicate["variants_blocked"] == predicate["variants_total"]


def test_overfitted_patch_is_reported_weak(tmp_path):
    # Blocks the literal " OR " payload; the case-flipped and comment-spliced variants still leak.
    assert _verify("vuln-fastapi-sqli", tmp_path, patch="overfit.patch") == WEAK


def test_patch_that_does_not_apply(tmp_path):
    assert _verify("vuln-flask-pathtraversal", tmp_path / "a",
                   patch="../vuln-fastapi-sqli/fix.patch") == NO_APPLY


def test_poc_that_does_not_reproduce_fails_the_gate(tmp_path):
    harmless = tmp_path / "poc.txt"
    harmless.write_text("curl http://localhost:8000/?id=1")
    assert _verify("vuln-fastapi-sqli", tmp_path / "out", poc=harmless) == NOT_REPRODUCED
