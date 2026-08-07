# Disinfect

Policy-driven Linux incident containment. Detect. Contain. Repair.

Disinfect monitors your Linux server for malware and unwanted changes, then
helps you contain and clean them up safely.

Disinfect is an audit-only Linux security tool that validates strict YAML
policies, discovers configured policy directories, collects file facts,
evaluates policies deterministically, and persists finding lifecycles and
hash-chained events in SQLite. It does not modify monitored resources.

## Development quick start

```console
uv sync --extra dev
uv run disinfect init --config .disinfect/config.yaml --state-dir .disinfect/state
cp examples/policies/suspicious-tmp.yaml .disinfect/policies.d/
uv run disinfect policy validate examples/policies/suspicious-tmp.yaml
uv run disinfect scan --config .disinfect/config.yaml
uv run disinfect findings list --config .disinfect/config.yaml
uv run disinfect events list --config .disinfect/config.yaml
uv run disinfect doctor --config .disinfect/config.yaml
uv run pytest
```

`scan` exits with status 1 when it finds policy violations, 0 when the scan is
clean, and 2 for configuration or evaluation errors. Repeated scans transition
findings through open, updated, resolved, and reopened states. A partial scan
only reconciles findings belonging to the policies included in that scan.

The current collector supports the `file` and `file.hash` primitives, including
bounded glob expansion. Other primitives and all host-mutating actions remain
intentionally unimplemented.

## Configuration

`disinfect init` writes an explicit audit-only configuration. Relative database
and policy paths are resolved from the configuration file's directory. The
configuration schema rejects unknown fields.

```yaml
apiVersion: disinfect.dev/v1alpha1
kind: AgentConfiguration
agent:
  mode: audit
policies:
  directories:
    - /etc/disinfect/policies.d
events:
  backend: sqlite
  database: /var/lib/disinfect/disinfect.db
  hashChain: true
```
