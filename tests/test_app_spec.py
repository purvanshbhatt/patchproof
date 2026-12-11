from pathlib import Path

from patchproof.config import load
from patchproof.sandbox.app_spec import detect_app_spec

FIXTURES = Path(__file__).parent / "fixtures"


def test_detect_fastapi_entry():
    spec = detect_app_spec(FIXTURES / "vuln-fastapi-sqli" / "app")
    assert spec.runtime == "python"
    assert spec.framework == "fastapi"
    assert spec.entry_file == "main.py"
    assert spec.app_var == "app"
    assert spec.asgi is True


def test_detect_flask_entry():
    spec = detect_app_spec(FIXTURES / "vuln-flask-pathtraversal" / "app")
    assert spec.framework == "flask"
    assert spec.port == 5000
    assert spec.asgi is False


def test_config_load(tmp_path):
    (tmp_path / "patchproof.toml").write_text(
        "[patch]\nmax_attempts = 7\nmodel = \"anthropic/claude-x\"\n[sandbox]\nrunner = \"local\"\n"
    )
    cfg = load(tmp_path)
    assert cfg["max_attempts"] == 7
    assert cfg["model"] == "anthropic/claude-x"
    assert cfg["runner"] == "local"


def test_config_absent(tmp_path):
    assert load(tmp_path) == {}


def test_detect_node_entry_and_test_script():
    spec = detect_app_spec(FIXTURES / "vuln-node-cmdi" / "app")
    assert spec.runtime == "node"
    assert spec.entry_file == "server.js"
    assert spec.test_cmd  # package.json declares a test script


def test_python_entry_in_a_package_becomes_a_dotted_module(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "web.py").write_text("import flask\nserver = flask.Flask(__name__)\n")
    spec = detect_app_spec(tmp_path)
    assert (spec.framework, spec.app_var, spec.module) == ("flask", "server", "src.web")
