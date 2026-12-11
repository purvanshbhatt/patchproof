"""Top-level orchestration: ingest -> sandbox -> red -> patch -> green -> attest.

Exit codes (also the return value of run()/verify_only()):
  0  green (exploit-verified patch); for `run`, also "not exploitable"
  1  tool error (bad input, sandbox failed to start, LLM call failed)
  2  still red (exploit survives every attempt)
  3  patch broke regression tests
  4  patch did not apply
  5  weak patch (base blocked but a variant still succeeds)
  6  `verify` only: the PoC did not reproduce, so nothing was verified
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import yaml
from rich.console import Console

from . import __version__
from .ingest.normalize import PoC, load_poc
from .patch.apply import WorkCopy, apply_diff, diff_against_baseline, rollback
from .report.attestation import (
    Attestation,
    ExploitVerifiedPredicate,
    VariantOutcome,
    now_iso,
    tree_sha256,
    write_attestation,
    write_openvex,
)
from .report.tui import LiveDisplay, Verdict
from .sandbox.app_spec import detect_app_spec
from .sandbox.runner import make_runner

console = Console(emoji=False)  # output quotes untrusted text such as root:x:0:0

OK, STILL_RED, REGRESSION, NO_APPLY, WEAK, NOT_REPRODUCED = 0, 2, 3, 4, 5, 6


@dataclass
class Pipeline:
    app_path: Path
    poc: Path
    max_attempts: int = 5
    model: str = "anthropic/claude-sonnet-4-5"
    out_dir: Path = Path("patchproof-out")
    hardcoded_patch: Path | None = None
    runner_backend: str = "auto"
    check_variants: bool = True
    vuln_id: str = "PATCHPROOF-UNSPECIFIED"
    emit_vex: bool = False
    # verify mode: a gate that cannot reproduce the exploit has verified nothing.
    require_repro: bool = False

    def run(self) -> int:
        run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        out_dir = Path(self.out_dir) / run_id
        (out_dir / "evidence").mkdir(parents=True, exist_ok=True)
        (out_dir / "artifacts").mkdir(parents=True, exist_ok=True)

        d = LiveDisplay(console)
        d.banner(run_id, str(self.app_path), str(self.poc), self.runner_backend)

        d.stage("ingest")
        poc = load_poc(Path(self.poc))
        d.info(f"poc kind: {poc.kind}  oracle markers: {list(poc.oracle.markers)[:3]}")

        d.stage("workcopy")
        workdir = WorkCopy(src=Path(self.app_path), dest=out_dir / "workcopy").setup()
        spec = detect_app_spec(workdir)
        d.info(f"detected {spec.runtime}/{spec.framework} entry={spec.entry_file} app={spec.app_var}")

        d.stage("sandbox")
        runner = make_runner(self.runner_backend, workdir, spec)
        try:
            runner.up()
            d.info(f"serving at {runner.base_url}")

            # --- RED baseline ---
            d.stage("red")
            red = runner.run_poc(poc)
            (out_dir / "evidence" / "red.json").write_text(red.as_json())
            if not red.succeeded:
                d.info(f"status={red.status} {red.note}")
                d.verdict(Verdict.NOT_EXPLOITABLE)
                return NOT_REPRODUCED if self.require_repro else OK
            d.verdict(Verdict.RED)

            # A variant only counts as evidence if it also works before the patch.
            variants: list[PoC] = []
            if self.check_variants:
                candidates = poc.variants()
                variants = [v for v in candidates if runner.run_poc(v).succeeded]
                d.info(f"{len(variants)} of {len(candidates)} variant PoCs reproduce pre-patch")

            # --- Patch loop ---
            d.stage("patch")
            attempts, rc = self._obtain_patch(d, runner, poc, variants, red, workdir, out_dir)
            if rc != OK:
                d.verdict({NO_APPLY: Verdict.NO_APPLY, WEAK: Verdict.VARIANTS_FAILED}.get(
                    rc, Verdict.STILL_RED))
                return rc
            self._write_fix(out_dir, workdir)

            # --- GREEN: base exploit must be blocked ---
            green = runner.run_poc(poc)
            (out_dir / "evidence" / "green.json").write_text(green.as_json())
            if green.succeeded:
                d.verdict(Verdict.STILL_RED)
                return STILL_RED

            def attest(verdict: str, reg_ok: bool, reg_note: str) -> None:
                self._attest(out_dir, workdir, poc, attempts, variant_results, verdict=verdict,
                             reg_ok=reg_ok, reg_note=reg_note, runner_name=type(runner).__name__)

            # --- Variant replay (over-fitting / WAF-string guard) ---
            variant_results = [VariantOutcome(v.label, blocked=not runner.run_poc(v).succeeded)
                               for v in variants]
            if variant_results:
                d.stage("variants")
                d.variant_table([(v.label, v.blocked) for v in variant_results])
            if any(not v.blocked for v in variant_results):
                d.verdict(Verdict.VARIANTS_FAILED)
                attest("weak-patch", False, "not run (weak patch)")
                return WEAK

            # --- Regression ---
            d.stage("regression")
            reg_ok, reg_note = runner.run_tests()
            d.info(reg_note.strip().splitlines()[-1] if reg_note.strip() else "")
            if not reg_ok:
                d.verdict(Verdict.REGRESSION)
                console.print(reg_note, markup=False, highlight=False)
                attest("regression", False, reg_note)
                return REGRESSION

            # --- Artifacts + attestation ---
            d.stage("attest")
            self._emit_regression_artifacts(out_dir, poc)
            attest("exploit-verified", True, reg_note)
            d.verdict(Verdict.GREEN)
            console.print(f"[bold green]Done.[/bold green] artifacts in [cyan]{out_dir}[/cyan]")
            return OK
        finally:
            runner.down()

    # ------------------------------------------------------------------ #
    def _obtain_patch(self, d, runner, poc, variants, red, workdir, out_dir) -> tuple[int, int]:
        """Return (attempts, OK | NO_APPLY | STILL_RED | WEAK).

        A supplied patch is applied as-is and judged by the caller. A generated
        patch is only accepted once it blocks the exploit and every variant;
        otherwise it is rolled back and the model is told why."""
        if self.hardcoded_patch is not None:
            d.info("applying supplied patch (no LLM)")
            if not apply_diff(workdir, Path(self.hardcoded_patch).read_text()):
                return 1, NO_APPLY
            runner.reload()
            return 1, OK

        from .patch.llm import generate_patch
        from .patch.locator import locate

        feedback, rc = "", STILL_RED
        for i in range(1, self.max_attempts + 1):
            d.attempt(i, self.max_attempts)
            diff = generate_patch(targets=locate(red, workdir), poc=poc, red=red,
                                  model=self.model, feedback=feedback)
            (out_dir / "evidence" / f"attempt_{i}.diff").write_text(diff)
            if not apply_diff(workdir, diff):
                d.warn("model diff did not apply; retrying")
                feedback = ("Your previous diff did not apply. Copy context lines exactly "
                            "from the source shown and use paths relative to the app root.")
                continue
            runner.reload()
            if runner.run_poc(poc).succeeded:
                rc = STILL_RED
                d.warn("exploit still succeeds; rolling back")
                feedback = ("Your previous diff applied but the exploit still succeeded. "
                            "Fix the root cause at the sink, not the payload string.")
            elif any(runner.run_poc(v).succeeded for v in variants):
                rc = WEAK
                d.warn("a variant of the exploit still succeeds (over-fitted); rolling back")
                feedback = ("Your previous diff blocked the reported payload but a re-encoded "
                            "variant of it still succeeded. Do not filter payload strings; "
                            "fix the root cause at the sink.")
            else:
                return i, OK
            rollback(workdir)
            runner.reload()
        return self.max_attempts, rc

    def _write_fix(self, out_dir, workdir) -> None:
        (out_dir / "fix.patch").write_text(diff_against_baseline(workdir))

    def _emit_regression_artifacts(self, out_dir, poc: PoC) -> None:
        if poc.kind == "python":
            return  # a script PoC is already its own replayable regression test
        req, oracle = poc.payload, poc.oracle
        art = out_dir / "artifacts"
        # pytest replay (dev team re-runs it); mirrors Oracle.judge.
        (art / "test_patchproof_regression.py").write_text(
            '"""Replays an exploit PatchProof verified as blocked; fails if it works again.\n\n'
            "Run: PATCHPROOF_BASE_URL=http://host:port pytest test_patchproof_regression.py\n"
            '"""\n'
            "import os\n\nimport httpx\n\n"
            f"REQUEST = {req!r}\n"
            f"MARKERS = {list(oracle.markers)!r}\n"
            f"EXPECTED_STATUS = {oracle.expected_status!r}\n"
            f"CRASH_IS_SUCCESS = {oracle.crash_is_success!r}\n\n\n"
            "def test_exploit_blocked():\n"
            "    base = os.environ['PATCHPROOF_BASE_URL'].rstrip('/')\n"
            "    r = httpx.request(REQUEST['method'], base + REQUEST['url'], headers=REQUEST['headers'],\n"
            "                      content=REQUEST['body'], timeout=10, follow_redirects=True)\n"
            "    assert r.status_code != EXPECTED_STATUS, 'exploit status returned'\n"
            "    assert not (CRASH_IS_SUCCESS and r.status_code >= 500), 'app crashed'\n"
            "    for marker in MARKERS:\n"
            "        assert marker.lower() not in r.text.lower(), f'leak marker present: {marker}'\n"
        )
        # Nuclei template (security team re-runs it in CI); a match means the exploit is back.
        matchers: list[dict] = []
        if oracle.crash_is_success:
            matchers.append({"type": "status", "status": [500]})
        if oracle.expected_status is not None:
            matchers.append({"type": "status", "status": [oracle.expected_status]})
        if oracle.markers:
            matchers.append({"type": "word", "words": list(oracle.markers), "case-insensitive": True})
        request: dict = {"method": req["method"], "path": ["{{BaseURL}}" + req["url"]]}
        if req.get("headers"):
            request["headers"] = req["headers"]
        if req.get("body"):
            request["body"] = req["body"]
        request.update({"matchers-condition": "or", "matchers": matchers})
        template = {
            "id": "patchproof-regression",
            "info": {"name": "PatchProof regression: exploit must stay blocked",
                     "author": "patchproof", "severity": "high"},
            "http": [request],
        }
        (art / "patchproof-regression.yaml").write_text(yaml.safe_dump(template, sort_keys=False))

    def _attest(self, out_dir, workdir, poc, attempts, variant_results, *,
                verdict, reg_ok, reg_note, runner_name) -> None:
        pred = ExploitVerifiedPredicate(
            tool="patchproof", tool_version=__version__, timestamp=now_iso(),
            verdict=verdict,
            poc_sha256=poc.sha256(), poc_kind=poc.kind,
            pre_patch_exploit_succeeded=True,
            post_patch_exploit_blocked=True,
            variants_total=len(variant_results),
            variants_blocked=sum(1 for v in variant_results if v.blocked),
            variant_results=variant_results,
            regression_passed=reg_ok,
            regression_note=(reg_note or "")[:500],
            runner=runner_name,
            model=self.model if self.hardcoded_patch is None else "supplied-patch",
            attempts=attempts,
        )
        att = Attestation(
            subject_name=str(self.app_path),
            subject_sha256=tree_sha256(workdir),
            predicate=pred,
        )
        write_attestation(att, out_dir / "attestation.json")
        if self.emit_vex and reg_ok:
            write_openvex(path=out_dir / "openvex.json", vuln_id=self.vuln_id,
                          product=str(self.app_path))


def verify_only(*, app_path: Path, poc: Path, patch_file: Path, runner_backend: str = "auto",
                check_variants: bool = True, out_dir: Path = Path("patchproof-out")) -> int:
    """CI mode: reproduce the exploit, apply the supplied patch, require the
    exploit and its variants blocked and the tests still passing. No LLM."""
    return Pipeline(app_path=app_path, poc=poc, hardcoded_patch=patch_file, out_dir=out_dir,
                    runner_backend=runner_backend, check_variants=check_variants,
                    require_repro=True).run()
