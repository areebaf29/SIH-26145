# Contributing to NexGuard AI

Read [AGENTS.md](AGENTS.md), the [architecture](docs/ARCHITECTURE.md), and the [progress log](docs/PROGRESS.md) before editing. Keep changes within the approved phase and explain how to verify any new behavior.

```bash
uv sync --locked
uv run --locked pytest
```

If a dependency changes, update `pyproject.toml` and regenerate `uv.lock` with `uv lock`. Commit both files. Use clearly labeled synthetic test fixtures and leave real captures, production telemetry, and credentials outside Git. Record actual test results and limitations in the progress log at phase close.
