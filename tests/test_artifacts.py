"""The regression artifacts a green run emits must replay the real request."""
from pathlib import Path

from patchproof.ingest.normalize import load_poc
from patchproof.pipeline import Pipeline


def test_emitted_artifacts_replay_the_original_request(tmp_path):
    src = tmp_path / "poc.txt"
    src.write_text("curl -X POST \"http://victim:8000/login?next=/a\" -H 'X-A: b' -d \"u=' OR 1=1\"")
    poc = load_poc(src)
    (tmp_path / "artifacts").mkdir()

    Pipeline(app_path=tmp_path, poc=src)._emit_regression_artifacts(tmp_path, poc)

    # The Nuclei template is itself a valid PoC carrying the same request.
    again = load_poc(tmp_path / "artifacts" / "patchproof-regression.yaml")
    assert again.kind == "nuclei"
    assert again.payload == poc.payload

    test_src = (tmp_path / "artifacts" / "test_patchproof_regression.py").read_text()
    scope: dict = {}
    exec(compile(test_src.replace("import httpx", ""), "regression", "exec"), scope)
    assert scope["REQUEST"] == poc.payload


def test_script_pocs_emit_no_http_artifacts(tmp_path):
    src = tmp_path / "poc.py"
    src.write_text("print('EXPLOIT_OK')")
    (tmp_path / "artifacts").mkdir()
    Pipeline(app_path=tmp_path, poc=src)._emit_regression_artifacts(tmp_path, load_poc(src))
    assert list(Path(tmp_path / "artifacts").iterdir()) == []
