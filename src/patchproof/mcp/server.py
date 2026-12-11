"""PatchProof MCP server.

Exposes two tools so MCP-aware editors (Cursor, Claude Code) can drive the
engine: ``patchproof_run`` executes the full red->green loop (optionally
generating the patch with an LLM), and ``patchproof_verify`` checks a committed
patch. Both run the exploit by execution and write their evidence, attestation,
and regression artifacts under ``patchproof-out/<run-id>/``.

Run standalone:
    python -m patchproof.mcp.server

Configure in your MCP client:
    {
      "mcpServers": {
        "patchproof": {
          "command": "python",
          "args": ["-m", "patchproof.mcp.server"],
          "cwd": "<path to your patchproof checkout>"
        }
      }
    }
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

SERVER_NAME = "patchproof"
SERVER_VERSION = "0.2.0"

# Maps a pipeline exit code to a human-readable verdict. These mirror the exit
# codes documented in patchproof.pipeline and surfaced by the CLI.
_VERDICTS = {
    0: "exploit-verified (exploit and variants blocked, tests pass); for patchproof_run, also not exploitable",
    1: "tool error (bad input, sandbox failed to start, or LLM call failed)",
    2: "failed to patch (exploit still succeeds)",
    3: "patch broke regression tests",
    4: "patch did not apply",
    5: "weak patch (base blocked, but a variant still succeeds)",
    6: "PoC did not reproduce; nothing was verified",
}


def _tool_definitions() -> list[dict]:
    return [
        {
            "name": "patchproof_run",
            "description": (
                "Run the PatchProof red->green loop against an app path and PoC. "
                "Returns the exit code and verdict; evidence, the patch, the "
                "attestation, and regression artifacts are written under "
                "patchproof-out/<run-id>/."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_path": {"type": "string", "description": "Path to target app source."},
                    "poc_path": {"type": "string", "description": "Path to PoC exploit file."},
                    "hardcoded_patch": {
                        "type": "string",
                        "description": "Optional diff to verify without an LLM.",
                    },
                    "max_attempts": {"type": "integer", "default": 5},
                    "model": {"type": "string", "default": "anthropic/claude-sonnet-4-5"},
                    "runner": {
                        "type": "string",
                        "enum": ["auto", "local", "docker"],
                        "default": "auto",
                        "description": "Sandbox backend for serving the app and replaying the PoC.",
                    },
                },
                "required": ["app_path", "poc_path"],
            },
        },
        {
            "name": "patchproof_verify",
            "description": "Apply a committed patch and verify it blocks the PoC and its variants without regressions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_path": {"type": "string"},
                    "poc_path": {"type": "string"},
                    "patch_path": {"type": "string"},
                },
                "required": ["app_path", "poc_path", "patch_path"],
            },
        },
    ]


async def _dispatch(name: str, arguments: dict) -> dict:
    from ..pipeline import Pipeline, verify_only

    if name == "patchproof_run":
        pipeline = Pipeline(
            app_path=Path(arguments["app_path"]),
            poc=Path(arguments["poc_path"]),
            hardcoded_patch=(
                Path(arguments["hardcoded_patch"])
                if arguments.get("hardcoded_patch")
                else None
            ),
            max_attempts=int(arguments.get("max_attempts", 5)),
            model=arguments.get("model", "anthropic/claude-sonnet-4-5"),
            runner_backend=arguments.get("runner", "auto"),
        )
        rc = pipeline.run()
        return {
            "returncode": rc,
            "verdict": _VERDICTS.get(rc, "unknown"),
            "out_dir": str(pipeline.out_dir),
        }
    if name == "patchproof_verify":
        rc = verify_only(
            app_path=Path(arguments["app_path"]),
            poc=Path(arguments["poc_path"]),
            patch_file=Path(arguments["patch_path"]),
        )
        return {"returncode": rc, "verdict": _VERDICTS.get(rc, "unknown")}
    raise ValueError(f"unknown tool: {name}")


async def _serve_stdio() -> None:  # pragma: no cover - requires `mcp` extra
    try:
        from mcp import types  # type: ignore
        from mcp.server import Server  # type: ignore
        from mcp.server.stdio import stdio_server  # type: ignore
    except ImportError:
        sys.stderr.write("install the [mcp] extra: pip install 'patchproof-repro[mcp]'\n")
        sys.exit(2)

    server = Server(SERVER_NAME)

    @server.list_tools()
    async def _list() -> list[Any]:
        return _tool_definitions()

    @server.call_tool()
    async def _call(name: str, arguments: dict) -> list[Any]:
        result = await _dispatch(name, arguments)
        return [types.TextContent(type="text", text=json.dumps(result, indent=2))]

    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def main() -> None:
    asyncio.run(_serve_stdio())


if __name__ == "__main__":
    main()
