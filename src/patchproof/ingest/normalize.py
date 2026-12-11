"""PoC ingestion, normalization, and variant generation.

A PoC is treated as *untrusted data*. Its text is never injected verbatim into
an LLM prompt (see patch.llm) and is never executed as a shell command on the
host. HTTP/curl/nuclei PoCs are replayed over the wire. Python PoCs are code:
the docker runner executes them inside the container, the local runner executes
them on the host with a scrubbed environment (see SECURITY.md).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

import httpx
import yaml

# Markers that, if present in a response body, indicate a successful exploit
# for the bundled fixtures and common leak-style PoCs. Case-insensitive. Each is
# content only a real leak produces; strings an attacker sends (e.g. the path
# "/etc/passwd") are excluded because apps echo input back in error pages.
DEFAULT_LEAK_MARKERS = ("EXPLOIT_LEAK", "admin_password", "root:x:0:0")


@dataclass
class Oracle:
    """Decides whether a response proves the exploit worked.

    An exploit "succeeds" when ANY configured signal fires:
      - status code >= 500 (unhandled crash), when crash_is_success
      - status code equals an explicit expected_status
      - any marker string is present in the body
    """

    markers: tuple[str, ...] = DEFAULT_LEAK_MARKERS
    expected_status: int | None = None
    crash_is_success: bool = True

    def judge(self, status: int, body: str) -> bool:
        if self.expected_status is not None and status == self.expected_status:
            return True
        if self.crash_is_success and status >= 500:
            return True
        low = body.lower()
        return any(m.lower() in low for m in self.markers)


@dataclass
class ExploitResult:
    request: dict
    status: int
    body: str
    headers: dict
    succeeded: bool
    note: str = ""

    @property
    def raw_response(self) -> str:
        head = "\n".join(f"{k}: {v}" for k, v in self.headers.items())
        return f"HTTP {self.status}\n{head}\n\n{self.body}"

    def as_json(self) -> str:
        return json.dumps(
            {
                "request": self.request,
                "status": self.status,
                "body": self.body[:4000],
                "headers": dict(self.headers),
                "succeeded": self.succeeded,
                "note": self.note,
            },
            indent=2,
            sort_keys=True,
        )


@dataclass
class PoC:
    kind: str  # "http" | "curl" | "nuclei" | "python"
    payload: dict = field(default_factory=dict)
    oracle: Oracle = field(default_factory=Oracle)
    label: str = "base"

    def sha256(self) -> str:
        return hashlib.sha256(
            json.dumps({"kind": self.kind, "payload": self.payload}, sort_keys=True).encode()
        ).hexdigest()

    def _abs_url(self, base_url: str) -> str:
        return base_url.rstrip("/") + _path_only(self.payload.get("url", "/"))

    def run_http(self, base_url: str, timeout: float = 10.0) -> ExploitResult:
        url = self._abs_url(base_url)
        method = self.payload.get("method", "GET").upper()
        headers = self.payload.get("headers", {})
        body = self.payload.get("body")
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True) as client:
                resp = client.request(method, url, headers=headers, content=body)
            succeeded = self.oracle.judge(resp.status_code, resp.text)
            return ExploitResult(
                request={"method": method, "url": url, "headers": headers, "body": body},
                status=resp.status_code,
                body=resp.text,
                headers=dict(resp.headers),
                succeeded=succeeded,
            )
        except httpx.RequestError as e:
            # A connection error is NOT a successful exploit; report it.
            return ExploitResult(
                request={"method": method, "url": url, "headers": headers, "body": body},
                status=0,
                body=str(e),
                headers={},
                succeeded=False,
                note="request_error",
            )

    def variants(self) -> list[PoC]:
        """Generate cheap payload variants (AIxCC-style variant PoVs) that a
        correct fix must also block. Over-fitted string blocks pass the base
        PoC but fail these. Only query-string *values* are mutated, never
        parameter names. A variant is evidence only if it also reproduces
        before the patch; the pipeline filters on that.
        """
        url = self.payload.get("url", "/")
        if self.kind == "python" or "?" not in url:
            return []
        path, _, query = url.partition("?")
        pairs = [kv.partition("=") for kv in query.split("&")]
        out: list[PoC] = []
        for label, mutate in (
            ("case-flip", str.swapcase),
            ("url-encoded-quote", lambda v: v.replace("'", "%27")),
            ("comment-splice", lambda v: re.sub(r"(?i) (or|and|union|select) ", r"/**/\1/**/", v)),
            ("double-slash", lambda v: v.replace("/", "//")),
            ("dot-segment", lambda v: re.sub(r"/(?=[^/])", "/./", v)),
        ):
            new_query = "&".join(k + sep + mutate(v) for k, sep, v in pairs)
            if new_query != query:
                payload = dict(self.payload, url=f"{path}?{new_query}")
                out.append(PoC(kind=self.kind, payload=payload, oracle=self.oracle, label=label))
        return out


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
def _split_curl_args(text: str) -> list[str]:
    return re.findall(r"""'[^']*'|"[^"]*"|\S+""", text)


def _strip(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "'\"":
        return tok[1:-1]
    return tok


def _path_only(url: str) -> str:
    """Reduce any URL form to path?query. The PoC is replayed against the
    sandbox, never against the host it names."""
    if "://" not in url and not url.startswith("/"):
        url = "http://" + url  # curl treats a scheme-less argument as a host
    if "://" in url:
        parts = urlsplit(url)
        url = urlunsplit(("", "", parts.path or "/", parts.query, ""))
    return url


# curl flags whose value is irrelevant to replay; consuming the value keeps it
# from being mistaken for the URL.
_CURL_SKIP = {"-o", "--output", "-m", "--max-time", "--connect-timeout", "-x", "--proxy",
              "-w", "--write-out", "--retry", "-c", "--cookie-jar", "--resolve"}
_CURL_HEADER = {"-b": "Cookie", "--cookie": "Cookie", "-A": "User-Agent",
                "--user-agent": "User-Agent", "-e": "Referer", "--referer": "Referer"}
_CURL_DATA = {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--json"}


def _parse_curl(text: str) -> dict:
    args = [_strip(a) for a in _split_curl_args(text.replace("\\\n", " "))]
    if args and args[0] == "curl":
        args = args[1:]
    method, url, body, ctype = "", "", None, ""
    headers: dict[str, str] = {}
    it = iter(args)
    for a in it:
        if a in ("-X", "--request"):
            method = next(it, "")
        elif a.startswith("-X") and len(a) > 2:
            method = a[2:]
        elif a in ("-H", "--header"):
            k, sep, v = next(it, "").partition(":")
            if sep:
                headers[k.strip()] = v.strip()
        elif a in _CURL_HEADER:
            headers[_CURL_HEADER[a]] = next(it, "")
        elif a in ("-u", "--user"):
            headers["Authorization"] = "Basic " + base64.b64encode(next(it, "").encode()).decode()
        elif a in _CURL_DATA:
            # shortcut: one body only, --data-urlencode sent as written; join/encode if a PoC needs it.
            body = next(it, "")
            ctype = "application/json" if a == "--json" else "application/x-www-form-urlencoded"
        elif a in _CURL_SKIP:
            next(it, None)
        elif not a.startswith("-"):
            url = a
    if body is not None and not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = ctype  # curl's own default for a data flag
    return {"method": method or ("POST" if body is not None else "GET"),
            "url": url, "headers": headers, "body": body}


def _parse_raw_http(text: str) -> dict:
    lines = text.splitlines()
    method, path, *_ = (lines[0].split(" ") + ["", ""])[:3]
    headers: dict[str, str] = {}
    body_lines: list[str] = []
    in_body = False
    for line in lines[1:]:
        if in_body:
            body_lines.append(line)
        elif not line.strip():
            in_body = True
        elif ":" in line:
            k, v = line.split(":", 1)
            # The client recomputes framing headers; a stale value corrupts the request.
            if k.strip().lower() not in ("content-length", "transfer-encoding"):
                headers[k.strip()] = v.strip()
    body = "\n".join(body_lines) if body_lines else None
    return {"method": method.upper(), "url": path, "headers": headers, "body": body}


def _parse_nuclei(text: str) -> tuple[dict, Oracle]:
    """Coarse Nuclei YAML/JSON parse: first request + first matcher."""
    data = yaml.safe_load(text)
    reqs = data.get("http") or data.get("requests") or []
    payload = {"method": "GET", "url": "/", "headers": {}, "body": None}
    oracle = Oracle()
    if reqs:
        r0 = reqs[0]
        payload["method"] = (r0.get("method") or "GET").upper()
        if "path" not in r0:
            raise ValueError("Nuclei template has no http[0].path (raw requests are not supported)")
        paths = r0["path"]
        raw = paths[0] if isinstance(paths, list) else paths
        payload["url"] = raw.replace("{{BaseURL}}", "").replace("{{Hostname}}", "") or "/"
        payload["headers"] = dict(r0.get("headers") or {})
        payload["body"] = r0.get("body")
        markers: list[str] = []
        status: int | None = None
        for m in r0.get("matchers", []):
            if m.get("type") == "word":
                markers += m.get("words", [])
            elif m.get("type") == "status":
                codes = m.get("status", [])
                if codes:
                    status = int(codes[0])
        if markers:
            oracle = Oracle(markers=tuple(markers), expected_status=status)
        elif status is not None:
            oracle = Oracle(markers=(), expected_status=status, crash_is_success=False)
    return payload, oracle


def load_poc(path) -> PoC:
    """Load a PoC file and normalize it. Auto-detects curl / raw HTTP / nuclei /
    python. A leading `#patchproof:` directive line may override the oracle, e.g.

        #patchproof: marker=EXPLOIT_LEAK status=500
    """
    text = _read(path)
    oracle_override = _parse_directive(text)

    stripped = _strip_directive(text).strip()
    first = stripped.split("\n", 1)[0].strip()

    if first.startswith("curl"):
        kind, payload, oracle = "curl", _parse_curl(stripped), Oracle()
    elif re.match(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) ", first):
        kind, payload, oracle = "http", _parse_raw_http(stripped), Oracle()
    elif re.search(r"^id:", stripped, re.M) and re.search(r"^(http|requests):", stripped, re.M):
        try:
            payload, oracle = _parse_nuclei(stripped)
        except yaml.YAMLError as e:
            raise ValueError(f"invalid Nuclei template: {e}") from e
        kind = "nuclei"
    else:
        return PoC("python", {"script": stripped}, oracle_override or Oracle())
    payload["url"] = _path_only(payload["url"])
    return PoC(kind, payload, oracle_override or oracle)


def _read(path) -> str:
    try:
        return path.read_text()
    except AttributeError:
        with open(path) as f:
            return f.read()


_DIRECTIVE = re.compile(r"^#patchproof:\s*(.+)$", re.MULTILINE)


def _parse_directive(text: str) -> Oracle | None:
    m = _DIRECTIVE.search(text)
    if not m:
        return None
    markers: list[str] = []
    status: int | None = None
    crash = True
    for tok in m.group(1).split():
        if tok.startswith("marker="):
            markers.append(tok[len("marker="):])
        elif tok.startswith("status="):
            status = int(tok[len("status="):])
        elif tok == "no-crash":
            crash = False
    return Oracle(
        markers=tuple(markers) if markers else DEFAULT_LEAK_MARKERS,
        expected_status=status,
        crash_is_success=crash,
    )


def _strip_directive(text: str) -> str:
    return _DIRECTIVE.sub("", text)
