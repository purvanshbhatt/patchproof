# Demo

## Recording the README GIF

```bash
# 1. Install VHS (https://github.com/charmbracelet/vhs)
winget install charmbracelet.vhs   # or: brew install vhs

# 2. Start Docker, then record
vhs demo/demo.tape
```

`demo/demo.tape` types the command, waits through each pipeline stage
(sandbox → red → patch loop → green), and writes `demo/demo.gif`.

Commit the GIF after recording and embed it at the top of the main README:

```bash
git add demo/demo.gif && git commit -m "docs: record demo GIF" && git push
```

## What viewers see

1. **Sandbox** — the vulnerable FastAPI app is served in a container (or a local subprocess without Docker).
2. **RED** — `curl "?id=' OR '1'='1"` dumps every row, including `admin_password=supersecret`.
3. **Patch** — diff applied to a throwaway working copy, app restarted.
4. **GREEN** — same PoC and its three variants now return `not found`; regression suite passes;
   `attestation.json` + `fix.patch` land in `patchproof-out/<run-id>/`.
