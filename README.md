# Disinfect

Policy-driven Linux incident containment. Detect. Contain. Repair.

This repository contains the first audit-only implementation slice of the
[project specification](DISINFECT_PROJECT_SPEC.md). It validates strict YAML
policies, collects file facts, evaluates them deterministically, and emits
hash-chained JSON events. It does not modify the host.

## Development quick start

```console
uv sync --extra dev
uv run disinfect policy validate examples/policies/suspicious-tmp.yaml
uv run disinfect scan --policy examples/policies/suspicious-tmp.yaml
uv run pytest
```

The current evaluator supports the `file` and `file.hash` primitives. Other
primitives from the specification will be added incrementally.
