from pathlib import Path

from patchproof.ingest.normalize import Oracle, load_poc


def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "poc.txt"
    p.write_text(text)
    return p


def test_parse_curl_with_nested_quotes(tmp_path):
    poc = load_poc(_write(tmp_path, "curl \"http://h/?id=' OR '1'='1'\""))
    assert poc.kind == "curl"
    assert poc.payload["method"] == "GET"
    # The host is dropped: a PoC is only ever replayed against the sandbox.
    assert poc.payload["url"] == "/?id=' OR '1'='1'"


def test_parse_curl_post_with_header_and_body(tmp_path):
    poc = load_poc(_write(tmp_path, "curl -X POST http://h/login -H 'Content-Type: application/json' -d '{\"a\":1}'"))
    assert poc.payload["method"] == "POST"
    assert poc.payload["headers"]["Content-Type"] == "application/json"
    assert poc.payload["body"] == '{"a":1}'


def test_parse_raw_http(tmp_path):
    poc = load_poc(_write(tmp_path, "GET /admin?debug=1 HTTP/1.1\nHost: x\n"))
    assert poc.kind == "http"
    assert poc.payload["url"] == "/admin?debug=1"


def test_oracle_signals():
    o = Oracle()
    assert o.judge(200, "nope EXPLOIT_LEAK here") is True
    assert o.judge(500, "server error") is True
    assert o.judge(200, "all good") is False


def test_directive_overrides_marker(tmp_path):
    poc = load_poc(_write(tmp_path, "#patchproof: marker=PWNED no-crash\ncurl http://h/?x=1"))
    assert poc.oracle.markers == ("PWNED",)
    assert poc.oracle.crash_is_success is False


def test_variants_generated_for_query():
    poc = load_poc_from_text("curl \"http://h/?id=' OR '1'='1'\"")
    labels = {v.label for v in poc.variants()}
    assert "url-encoded-quote" in labels
    assert "case-flip" in labels


def load_poc_from_text(text):
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write(text)
        name = f.name
    return load_poc(Path(name))


def test_abs_url_rehost():
    poc = load_poc_from_text("curl http://example.com:9/path?x=1")
    assert poc._abs_url("http://127.0.0.1:5000") == "http://127.0.0.1:5000/path?x=1"


def test_curl_flags_with_values_and_continuations():
    poc = load_poc_from_text(
        "curl localhost:8000/a?x=1 \\\n  -b 'sid=abc' -u admin:pw -o out.txt --json '{\"a\":1}'")
    assert poc.payload["url"] == "/a?x=1"
    assert poc.payload["method"] == "POST"
    assert poc.payload["body"] == '{"a":1}'
    assert poc.payload["headers"] == {
        "Cookie": "sid=abc",
        "Authorization": "Basic YWRtaW46cHc=",
        "Content-Type": "application/json",
    }


def test_curl_data_defaults_to_form_content_type():
    poc = load_poc_from_text("curl -XPUT http://h/a -d 'a=1'")
    assert poc.payload["method"] == "PUT"
    assert poc.payload["headers"]["Content-Type"] == "application/x-www-form-urlencoded"


def test_raw_http_drops_stale_framing_headers():
    poc = load_poc_from_text("POST /login HTTP/1.1\nHost: x\nContent-Length: 999\n\na=1")
    assert "Content-Length" not in poc.payload["headers"]
    assert poc.payload["body"] == "a=1"


def test_modern_nuclei_template_is_detected():
    poc = load_poc_from_text(
        "id: demo\ninfo:\n  name: demo\nhttp:\n  - method: GET\n    path:\n"
        "      - \"{{BaseURL}}/?id=1\"\n    matchers:\n      - type: word\n        words: [secret]\n")
    assert poc.kind == "nuclei"
    assert poc.payload["url"] == "/?id=1"
    assert poc.oracle.markers == ("secret",)


def test_variants_mutate_values_not_parameter_names():
    poc = load_poc_from_text("curl 'http://h/read?file=/etc/passwd&mode=Raw'")
    urls = {v.label: v.payload["url"] for v in poc.variants()}
    assert urls["case-flip"] == "/read?file=/ETC/PASSWD&mode=rAW"
    assert urls["double-slash"] == "/read?file=//etc//passwd&mode=Raw"
    assert urls["dot-segment"] == "/read?file=/./etc/./passwd&mode=Raw"
