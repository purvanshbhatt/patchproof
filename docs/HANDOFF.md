# Handoff
_Updated by the last agent session. Keep under 40 lines._

## Current state
- Branch `rebuild-exploit-verified-engine`, PR #1 into `main`. v0.2.0 engine.
- `ruff check src tests` clean; `pytest` 32 passed (needs network; Docker and
  node enable the e2e cases). Three real-vuln fixtures: FastAPI SQLi, Flask
  path traversal, Node command injection.

## What changed last session (2026-12-11, full test-and-fix pass)
- Distribution name is `patchproof-repro` again. `patchproof` on PyPI/npm is an
  unrelated project; never write `pip install patchproof` anywhere.
- `verify` now runs the same pipeline as `run` (attestation + evidence written).
  New exit codes: 1 tool error, 6 PoC did not reproduce (`verify` only);
  a supplied patch that does not apply is 4 in both commands.
- Variants mutate query values only and count only if they reproduce pre-patch.
  The LLM loop rejects over-fitted patches and feeds back a fixed reason.
- Oracle: `/etc/passwd` removed from default leak markers (echoed input caused
  false positives). LLM prompt carries no payload text at all.
- Emitted regression pytest/Nuclei template fixed (they passed on unpatched
  apps before). Nuclei detection handles modern `http:` templates.
- curl parser: continuations, cookies, basic auth, `--json`, value flags,
  scheme-less URLs, default form content type.
- Local runner: Node support (`npm install`, `PORT` env), credential env vars
  withheld. Docker runner: image removed on exit, Python targets only.
- Removed `examples/` (depended on a report format nothing produces) and unused
  dependencies (docker, pydantic, tree-sitter). `.gitattributes` forces LF.

## Next steps
- Release 0.2.0 to PyPI/npm as `patchproof-repro` (docs install from git until then).
- Attestations are unsigned; v0.1.0 advertised ed25519 signing. Decide: restore
  it or adopt DSSE/Sigstore (ROADMAP item).
- LLM path was tested with a stubbed model only (no API key on this machine).

## Open questions / gotchas
- Exit code 2 means both "usage error" (Typer) and "still red".
- Docker runner cannot serve Node targets (bind mount hides `node_modules`,
  in-container PoC client is Python).
- Windows: fixtures read `/etc/passwd`; integration tests are Linux-only.
- `.venv` is uv-managed: `uv pip install -e '.[dev]' --python .venv/bin/python`.
