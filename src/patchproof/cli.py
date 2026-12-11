from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from . import __version__, config

app = typer.Typer(
    name="patchproof",
    help="Exploit-verified patch engine: reproduce, patch, re-exploit, attest.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console(emoji=False)

AppOpt = typer.Option(None, "--app", help="Path to target app source (or [app].path in patchproof.toml).")
PocOpt = typer.Option(None, "--poc", help="PoC file: curl | raw HTTP | nuclei | python (or [poc].path).")
RunnerOpt = typer.Option(None, "--runner", help="Sandbox backend: auto|local|docker. Default: auto.")
OutOpt = typer.Option(Path("patchproof-out"), "--out", help="Output directory.")


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"patchproof {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool | None = typer.Option(
        None, "--version", callback=_version_callback, is_eager=True,
        help="Show version and exit."),
) -> None:
    """PatchProof CLI."""


def _target(app_path: Path | None, poc: Path | None, cfg: dict) -> tuple[Path, Path]:
    """CLI flags win; patchproof.toml in the current directory fills the gaps."""
    app_path = app_path or cfg.get("app")
    poc = poc or cfg.get("poc")
    if not app_path or not poc:
        raise typer.BadParameter("--app and --poc are required (or set them in patchproof.toml)")
    for label, path in (("--app", app_path), ("--poc", poc)):
        if not Path(path).exists():
            raise typer.BadParameter(f"{label}: no such path: {path}")
    return Path(app_path), Path(poc)


def _exit_with(fn: Callable[[], int]) -> None:
    """Run the pipeline; report expected failures as one line (exit 1), not a traceback."""
    try:
        rc = fn()
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
        console.print(f"[red]error:[/red] {escape(str(e))}")
        rc = 1
    raise typer.Exit(code=rc)


@app.command()
def run(
    app_path: Path | None = AppOpt,
    poc: Path | None = PocOpt,
    max_attempts: int | None = typer.Option(None, "--max-attempts", help="Max LLM patch iterations. Default: 5."),
    model: str | None = typer.Option(
        None, "--model", help="LiteLLM model id. Default: anthropic/claude-sonnet-4-5."),
    out: Path = OutOpt,
    runner: str | None = RunnerOpt,
    no_variants: bool = typer.Option(False, "--no-variants", help="Skip variant-PoC replay."),
    emit_vex: bool = typer.Option(False, "--emit-vex", help="Also write an OpenVEX document."),
    vuln_id: str = typer.Option("PATCHPROOF-UNSPECIFIED", "--vuln-id", help="CVE/ID for VEX."),
    hardcoded_patch: Path | None = typer.Option(
        None, "--hardcoded-patch", help="Apply this diff instead of calling the LLM."),
) -> None:
    """Run the full red -> patch -> green -> regression -> attest loop."""
    from .pipeline import Pipeline

    cfg = config.load(Path("."))
    app_path, poc = _target(app_path, poc, cfg)
    _exit_with(Pipeline(
        app_path=app_path, poc=poc, out_dir=out, hardcoded_patch=hardcoded_patch,
        max_attempts=max_attempts or cfg.get("max_attempts", 5),
        model=model or cfg.get("model", "anthropic/claude-sonnet-4-5"),
        runner_backend=runner or cfg.get("runner", "auto"),
        check_variants=not no_variants, vuln_id=vuln_id, emit_vex=emit_vex,
    ).run)


@app.command()
def verify(
    app_path: Path | None = AppOpt,
    poc: Path | None = PocOpt,
    patch_file: Path = typer.Option(..., "--patch", help="Unified diff to verify."),
    out: Path = OutOpt,
    runner: str | None = RunnerOpt,
    no_variants: bool = typer.Option(False, "--no-variants", help="Skip variant-PoC replay."),
) -> None:
    """CI mode: apply a patch, re-run the exploit + variants, run tests. No LLM.

    Exit 0 only if the exploit reproduced, the patch blocks it and its variants,
    and tests pass."""
    from .pipeline import verify_only

    cfg = config.load(Path("."))
    app_path, poc = _target(app_path, poc, cfg)
    _exit_with(lambda: verify_only(
        app_path=app_path, poc=poc, patch_file=patch_file, out_dir=out,
        runner_backend=runner or cfg.get("runner", "auto"), check_variants=not no_variants))


@app.command()
def init(directory: Path = typer.Argument(Path("."))) -> None:
    """Scaffold a patchproof.toml in the target directory."""
    from .init_cmd import scaffold

    scaffold(directory)


if __name__ == "__main__":
    app()
