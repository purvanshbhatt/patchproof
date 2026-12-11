# Knowledge Graph

```mermaid
graph LR
  "file:s://github.com"["s://github.com"]:::file
  "file:src/patchproof/ingest/normalize.py"["src/patchproof/ingest/normalize.py"]:::file
  "file:src/patchproof/sandbox/runner.py"["src/patchproof/sandbox/runner.py"]:::file
  "file:src/patchproof/patch/apply.py"["src/patchproof/patch/apply.py"]:::file
  "file:src/patchproof/pipeline.py"["src/patchproof/pipeline.py"]:::file
  "file:docs/example-github-action.yml"["docs/example-github-action.yml"]:::file
  "file:docs/HANDOFF.md"["docs/HANDOFF.md"]:::file
  "file:src/patchproof/report/attestation.py"["src/patchproof/report/attestation.py"]:::file
  "file:docs/POSITIONING.md"["docs/POSITIONING.md"]:::file
  "file:tests/test_ingest.py"["tests/test_ingest.py"]:::file
  "file:src/patchproof/cli.py"["src/patchproof/cli.py"]:::file
  "file:src/patchproof/patch/locator.py"["src/patchproof/patch/locator.py"]:::file
  "file:home/purvansh/Projects/patchproof/src/patchproof/sandbox/runner.py"["home/purvansh/Projects/patchproof/src/pa"]:::file
  "file:a/main.py"["a/main.py"]:::file
  "file:b/main.py"["b/main.py"]:::file
  "file:src/patchproof/patch/llm.py"["src/patchproof/patch/llm.py"]:::file
  "file:src/patchproof/sandbox/app_spec.py"["src/patchproof/sandbox/app_spec.py"]:::file
  "file:src/patchproof/__init__.py"["src/patchproof/__init__.py"]:::file
  "file:npm/package.json"["npm/package.json"]:::file
  "file:npm/README.md"["npm/README.md"]:::file
  "file:s://docs.pytest"["s://docs.pytest"]:::file
  "file:src/patchproof/init_cmd.py"["src/patchproof/init_cmd.py"]:::file
  "file:src/patchproof/report/tui.py"["src/patchproof/report/tui.py"]:::file
  "file:npm/bin/patchproof.js"["npm/bin/patchproof.js"]:::file
  "file:src/patchproof/sandbox/docker.py"["src/patchproof/sandbox/docker.py"]:::file
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192"["Check how good it is working and what pr"]:::session
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74"["Below is a conversation log from a Claud"]:::session
  "topic:patchproof"["patchproof"]:::topic
  "topic:claude"["claude"]:::topic
  "topic:main"["main"]:::topic
  "topic:user"["user"]:::topic
  "topic:session"["session"]:::topic
  "topic:tests"["tests"]:::topic
  "topic:patch"["patch"]:::topic
  "topic:base"["base"]:::topic
  "topic:next"["next"]:::topic
  "topic:branch"["branch"]:::topic
  "topic:summary"["summary"]:::topic
  "topic:origin"["origin"]:::topic
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x23| "file:s://github.com"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x10| "file:src/patchproof/cli.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x10| "file:src/patchproof/ingest/normalize.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x9| "file:src/patchproof/patch/locator.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x9| "file:home/purvansh/Projects/patchproof/src/patchproof/sandbox/runner.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x8| "file:a/main.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x8| "file:b/main.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x7| "file:src/patchproof/pipeline.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x7| "file:src/patchproof/sandbox/runner.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x7| "file:src/patchproof/patch/apply.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x7| "file:src/patchproof/patch/llm.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x7| "file:src/patchproof/sandbox/app_spec.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x6| "file:src/patchproof/__init__.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x6| "file:docs/example-github-action.yml"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x6| "file:npm/package.json"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x6| "file:npm/README.md"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x6| "file:docs/HANDOFF.md"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x5| "file:s://docs.pytest"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x5| "file:src/patchproof/init_cmd.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x5| "file:src/patchproof/report/attestation.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x5| "file:src/patchproof/report/tui.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x5| "file:npm/bin/patchproof.js"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x4| "file:src/patchproof/sandbox/docker.py"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched x4| "file:docs/POSITIONING.md"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|touched| "file:tests/test_ingest.py"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:s://github.com"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:src/patchproof/ingest/normalize.py"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:src/patchproof/sandbox/runner.py"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:src/patchproof/patch/apply.py"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:src/patchproof/report/attestation.py"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:src/patchproof/pipeline.py"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:tests/test_ingest.py"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:docs/POSITIONING.md"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:docs/example-github-action.yml"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|touched| "file:docs/HANDOFF.md"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:patchproof"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:patchproof"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:claude"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:claude"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:main"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:main"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:user"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:user"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:session"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:session"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:tests"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:tests"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:patch"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:patch"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:base"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:base"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:origin"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:next"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:next"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:branch"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:branch"
  "session:claude-code:ea7d46a9-8fe1-44e5-8cbe-03d2449b4c74" -->|discusses| "topic:summary"
  "session:claude-code:e1038840-cdc1-4b30-b70e-715de6294192" -->|discusses| "topic:summary"
  classDef session fill:#4a90d9,color:#fff
  classDef file fill:#7ab648,color:#fff
  classDef decision fill:#e67e22,color:#fff
  classDef topic fill:#9b59b6,color:#fff
```
