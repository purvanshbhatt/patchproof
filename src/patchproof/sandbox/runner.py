"""Sandbox runners: serve a target app, replay PoCs, run regression tests.

Two backends share one interface:

  LocalRunner  - a subprocess in a per-run venv (plus `npm install` for Node
                 targets). No isolation; used for CI and machines without
                 Docker. Credential-looking environment variables are withheld
                 from the target and from script PoCs.
  DockerRunner - an ephemeral container for Python targets. Isolation for
                 untrusted targets: --network none (no egress), no Docker
                 socket, the working copy bind-mounted at /app.

Both operate on a *working copy* of the app (never the user's source tree), so
patches are applied and rolled back without touching the original.
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from ..ingest.normalize import ExploitResult, PoC
from .app_spec import AppSpec


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


_SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL", re.IGNORECASE)


def _child_env(**extra: str) -> dict[str, str]:
    """Host environment for the target app, its tests, and script PoCs, minus
    anything that looks like a credential: none of them need the user's keys."""
    env = {k: v for k, v in os.environ.items() if not _SECRET_NAME.search(k)}
    env.update(PYTHONUNBUFFERED="1", PYTHONDONTWRITEBYTECODE="1", **extra)
    return env


def _checked(cmd: list[str], what: str, **kwargs) -> None:
    """Run a setup command; on failure raise with its output instead of a bare exit status."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, **kwargs)
    except FileNotFoundError as e:
        raise RuntimeError(f"{what} failed: {cmd[0]} is not installed") from e
    if proc.returncode != 0:
        raise RuntimeError(f"{what} failed:\n{(proc.stdout + proc.stderr)[-1500:]}")


def docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        subprocess.run(["docker", "info"], check=True, capture_output=True, timeout=15)
        return True
    except Exception:
        return False


@dataclass
class _Base:
    workdir: Path  # working copy of the app
    spec: AppSpec
    host: str = "127.0.0.1"
    port: int = 0

    def __post_init__(self) -> None:
        self.workdir = Path(self.workdir).resolve()
        if not self.port:
            self.port = free_port()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def run_poc(self, poc: PoC) -> ExploitResult:
        if poc.kind == "python":
            return self._run_python_poc(poc)
        return poc.run_http(self.base_url)

    def _wait_ready(self, timeout: float = 60.0) -> None:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            if not self._proc_alive():
                raise RuntimeError(f"app process exited early:\n{self._logs()}")
            try:
                httpx.get(self.base_url, timeout=2.0)
                return  # any HTTP response means it is serving; "/" may legitimately 404 or 500
            except httpx.HTTPError as e:
                last = e
            time.sleep(0.5)
        raise RuntimeError(f"app did not become ready in {timeout}s: {last}\n{self._logs()}")

    # Subclass hooks ------------------------------------------------------- #
    def up(self) -> None: ...
    def reload(self) -> None: ...
    def down(self) -> None: ...
    def run_tests(self) -> tuple[bool, str]: ...
    def _run_python_poc(self, poc: PoC) -> ExploitResult: ...
    def _proc_alive(self) -> bool:
        return True
    def _logs(self) -> str:
        return ""


# --------------------------------------------------------------------------- #
@dataclass
class LocalRunner(_Base):
    _venv: Path | None = field(default=None, init=False)
    _proc: subprocess.Popen | None = field(default=None, init=False)
    _log_path: Path | None = field(default=None, init=False)

    def _py(self) -> str:
        bindir = "Scripts" if os.name == "nt" else "bin"
        return str(self._venv / bindir / "python")

    def up(self) -> None:
        self._venv = self.workdir.parent / "venv"
        if not self._venv.exists():
            _checked([sys.executable, "-m", "venv", str(self._venv)], "creating the virtualenv")
        reqs = self.workdir / "requirements.txt"
        pip = [self._py(), "-m", "pip", "install", "--disable-pip-version-check", "-q"]
        if reqs.exists():
            _checked([*pip, "-r", str(reqs)], "installing the app's requirements.txt")
        # Needed by the app's tests and by script PoCs, whatever the target runtime.
        _checked([*pip, "pytest", "httpx"], "installing pytest and httpx")
        if self.spec.runtime == "node":
            _checked(["npm", "install", "--silent", "--no-audit", "--no-fund"],
                     "npm install", cwd=str(self.workdir))
        self._start()
        self._wait_ready()

    def _start(self) -> None:
        cmd = self.spec.local_run_cmd(self.host, self.port)
        if cmd[0] == "python":
            cmd[0] = self._py()
        self._log_path = self.workdir.parent / "server.log"
        # PORT/HOST: the convention for entrypoints that take no CLI flags (node, plain python).
        env = _child_env(PORT=str(self.port), HOST=self.host)
        try:
            with open(self._log_path, "wb") as logf:
                self._proc = subprocess.Popen(cmd, cwd=str(self.workdir), stdout=logf,
                                              stderr=subprocess.STDOUT, env=env)
        except FileNotFoundError as e:
            raise RuntimeError(f"cannot start the app: {cmd[0]} is not installed") from e

    def reload(self) -> None:
        self._stop_proc()
        self._start()
        self._wait_ready()

    def _stop_proc(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None

    def run_tests(self) -> tuple[bool, str]:
        if self.spec.runtime == "node":
            cmd = ["npm", "test", "--silent"] if self.spec.test_cmd else None
        else:
            has_tests = any(self.workdir.rglob("test_*.py")) or any(self.workdir.rglob("*_test.py"))
            cmd = [self._py(), "-m", "pytest", "-q", "-p", "no:cacheprovider"] if has_tests else None
        if cmd is None:
            return True, "no tests found (skipped)"
        try:
            proc = subprocess.run(cmd, cwd=str(self.workdir), capture_output=True, text=True,
                                  env=_child_env(PATCHPROOF_BASE_URL=self.base_url), timeout=180)
        except subprocess.TimeoutExpired:
            return False, "regression tests timed out after 180s"
        return proc.returncode == 0, (proc.stdout + proc.stderr)[-4000:]

    def _run_python_poc(self, poc: PoC) -> ExploitResult:
        script = poc.payload.get("script", "")
        try:
            # No container here: the script runs on the host, with credentials withheld.
            proc = subprocess.run([self._py(), "-c", script], capture_output=True, text=True,
                                  env=_child_env(PATCHPROOF_BASE_URL=self.base_url), timeout=30)
            out = proc.stdout + proc.stderr
            # Explicit protocol: script prints EXPLOIT_OK / EXPLOIT_FAIL.
            if "EXPLOIT_OK" in out:
                ok = True
            elif "EXPLOIT_FAIL" in out:
                ok = False
            else:
                ok = poc.oracle.judge(0, out)
            return ExploitResult({"script": script[:200]}, 0, out, {}, ok)
        except subprocess.TimeoutExpired:
            return ExploitResult({"script": script[:200]}, 0, "timeout", {}, False, "timeout")

    def _proc_alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _logs(self) -> str:
        try:
            return self._log_path.read_text()[-2000:] if self._log_path else ""
        except Exception:
            return ""

    def down(self) -> None:
        self._stop_proc()


# --------------------------------------------------------------------------- #
DOCKERFILE = """FROM {base_image}
WORKDIR /app
COPY . /app
RUN {install_cmd} || true
RUN pip install --no-cache-dir pytest httpx || true
EXPOSE {port}
CMD {run_cmd}
"""


# A constant program, run inside the container, that issues one HTTP request to
# the app on container-localhost. Request fields arrive via env vars (never
# interpolated into the command) so an untrusted PoC cannot inject shell.
_INCONTAINER_HTTP = (
    "import os,json,httpx\n"
    "m=os.environ['PP_METHOD'];u=os.environ['PP_URL']\n"
    "h=json.loads(os.environ.get('PP_HEADERS') or '{}')\n"
    "b=os.environ.get('PP_BODY') or None\n"
    "try:\n"
    "    r=httpx.request(m,u,headers=h,content=b,timeout=10,follow_redirects=True)\n"
    "    print('PPJSON'+json.dumps({'status':r.status_code,'body':r.text,'headers':dict(r.headers)}))\n"
    "except Exception as e:\n"
    "    print('PPJSON'+json.dumps({'status':0,'body':str(e),'headers':{}}))\n"
)


@dataclass
class DockerRunner(_Base):
    """Isolated container runner. No host port is published and the network is
    `none`: the app is unreachable from the host and cannot egress. PoCs run
    inside the container against container-localhost."""

    image: str = field(default="", init=False)
    name: str = field(default="", init=False)

    def __post_init__(self) -> None:
        super().__post_init__()
        self.image = f"patchproof-img-{uuid.uuid4().hex[:8]}"
        self.name = f"patchproof-{uuid.uuid4().hex[:8]}"

    @property
    def _internal_base(self) -> str:
        return f"http://127.0.0.1:{self.spec.port}"

    @property
    def base_url(self) -> str:  # for display only
        return f"{self._internal_base} (in container {self.name})"

    def up(self) -> None:
        if not docker_available():
            raise RuntimeError("docker is not available; start the daemon or use --runner local")
        if self.spec.runtime != "python":
            # PoCs are replayed by a Python client inside the container.
            raise RuntimeError("the docker runner supports Python targets only; use --runner local")
        self._build()
        self._run_container()
        self._wait_ready()

    def _wait_ready(self, timeout: float = 60.0) -> None:
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            if not self._proc_alive():
                raise RuntimeError(f"container exited early:\n{self._logs()}")
            probe = f"import httpx;httpx.get('{self._internal_base}',timeout=2)"  # any response = up
            r = subprocess.run(
                ["docker", "exec", self.name, "python", "-c", probe],
                capture_output=True, text=True)
            if r.returncode == 0:
                return
            last = (r.stderr or r.stdout)[-200:]
            time.sleep(0.5)
        raise RuntimeError(f"app did not become ready in {timeout}s: {last}\n{self._logs()}")

    def run_poc(self, poc: PoC) -> ExploitResult:
        if poc.kind == "python":
            return self._run_python_poc(poc)
        return self._exec_http(poc)

    def _exec_http(self, poc: PoC) -> ExploitResult:
        url = poc._abs_url(self._internal_base)
        import json as _json
        env_flags = [
            "-e", f"PP_METHOD={poc.payload.get('method','GET').upper()}",
            "-e", f"PP_URL={url}",
            "-e", f"PP_HEADERS={_json.dumps(poc.payload.get('headers',{}))}",
        ]
        if poc.payload.get("body"):
            env_flags += ["-e", f"PP_BODY={poc.payload['body']}"]
        proc = subprocess.run(
            ["docker", "exec", *env_flags, self.name, "python", "-c", _INCONTAINER_HTTP],
            capture_output=True, text=True, timeout=30)
        out = proc.stdout
        marker = out.rfind("PPJSON")
        if marker < 0:
            return ExploitResult({"url": url}, 0, proc.stderr[-500:], {}, False, "exec_error")
        data = _json.loads(out[marker + len("PPJSON"):].splitlines()[0])
        succeeded = poc.oracle.judge(data["status"], data["body"])
        return ExploitResult(
            {"method": poc.payload.get("method", "GET"), "url": url},
            data["status"], data["body"], data.get("headers", {}), succeeded)

    def _build(self) -> None:
        run_cmd = self.spec.container_run_cmd(self.spec.port)
        inst = self.spec.install_cmd if self.spec.runtime == "python" and (self.workdir / "requirements.txt").exists() else (
            self.spec.install_cmd if self.spec.runtime == "node" else "true"
        )
        dockerfile = DOCKERFILE.format(
            base_image=self.spec.base_image, install_cmd=inst,
            port=self.spec.port, run_cmd=run_cmd,
        )
        # Kept outside the working copy so it never shows up as a tree change.
        dockerfile_path = self.workdir.parent / "Dockerfile.patchproof"
        dockerfile_path.write_text(dockerfile)
        _checked(["docker", "build", "-q", "-f", str(dockerfile_path), "-t", self.image, "."],
                 "docker build", cwd=str(self.workdir))

    def _run_container(self) -> None:
        # No published port, no network: app is not reachable from the host and
        # cannot egress. Working copy is bind-mounted so reloads see patches.
        _checked(
            ["docker", "run", "-d", "--rm", "--name", self.name,
             "--network", "none",
             "-v", f"{self.workdir.resolve()}:/app",
             "-e", "PYTHONDONTWRITEBYTECODE=1",  # no root-owned .pyc in the bind mount
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             self.image],
            "docker run")

    def reload(self) -> None:
        subprocess.run(["docker", "restart", self.name], check=False, capture_output=True)
        self._wait_ready()

    def run_tests(self) -> tuple[bool, str]:
        has_tests = any(self.workdir.rglob("test_*.py")) or any(self.workdir.rglob("*_test.py"))
        if self.spec.runtime == "python" and not has_tests:
            return True, "no tests found (skipped)"
        try:
            proc = subprocess.run(
                ["docker", "exec", "-e", f"PATCHPROOF_BASE_URL=http://127.0.0.1:{self.spec.port}",
                 self.name, "sh", "-c", self.spec.test_cmd],
                capture_output=True, text=True, timeout=180,
            )
        except subprocess.TimeoutExpired:
            return False, "regression tests timed out after 180s"
        return proc.returncode == 0, (proc.stdout + proc.stderr)[-4000:]

    def _run_python_poc(self, poc: PoC) -> ExploitResult:
        script = poc.payload.get("script", "")
        proc = subprocess.run(
            ["docker", "exec", "-e", "PATCHPROOF_BASE_URL=http://127.0.0.1:" + str(self.spec.port),
             self.name, "python", "-c", script],
            capture_output=True, text=True, timeout=30,
        )
        out = proc.stdout + proc.stderr
        ok = "EXPLOIT_OK" in out or (("EXPLOIT_FAIL" not in out) and poc.oracle.judge(0, out))
        return ExploitResult({"script": script[:200]}, 0, out, {}, ok)

    def _proc_alive(self) -> bool:
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", self.name],
                           capture_output=True, text=True)
        return r.stdout.strip() == "true"

    def _logs(self) -> str:
        r = subprocess.run(["docker", "logs", "--tail", "40", self.name], capture_output=True, text=True)
        return (r.stdout + r.stderr)[-2000:]

    def down(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.name], check=False, capture_output=True)
        subprocess.run(["docker", "rmi", "-f", self.image], check=False, capture_output=True)


def make_runner(backend: str, workdir: Path, spec: AppSpec) -> _Base:
    """backend: 'auto' | 'local' | 'docker'."""
    if backend == "auto":
        backend = "docker" if spec.runtime == "python" and docker_available() else "local"
    if backend == "docker":
        return DockerRunner(workdir=workdir, spec=spec)
    if backend == "local":
        return LocalRunner(workdir=workdir, spec=spec)
    raise ValueError(f"unknown runner backend: {backend!r} (use auto, local or docker)")
