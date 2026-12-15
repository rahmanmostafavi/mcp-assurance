# Scan Policy Files

MCP Assurance supports versioned JSON policy files for repeatable CI/CD enforcement.

## Schema version 1

```json
{
  "schema_version": 1,
  "fail_on_severity": "high",
  "fail_on_rule_ids": []
}
```

- `schema_version`: required policy schema version; currently `1`.
- `fail_on_severity`: optional minimum blocking severity: `info`, `low`, `medium`, `high`, or `critical`.
- `fail_on_rule_ids`: optional list of exact rule identifiers that always fail the gate, regardless of severity.

A finding blocks the scan if it meets the severity threshold **or** its rule ID is explicitly listed. The report is written before the policy exit code is returned.

## Usage

```bash
mcp-assurance scan mcp-config.json --policy examples/policy.json
mcp-assurance scan mcp-config.json --format sarif --output report.sarif --policy examples/policy.json
```

Exit codes:
- `0`: no finding matched the policy.
- `1`: one or more findings matched the policy.
- `2`: invalid policy, unsupported policy version, invalid scan input, conflicting policy options, or report I/O error.

A policy file is limited to 64 KiB. Unknown properties, duplicate JSON properties, duplicate rule IDs, malformed rule IDs, and unsupported schema versions are rejected. The policy is read as data only; it does not execute expressions or load external references.

`--policy` and `--fail-on-severity` are mutually exclusive. Use a policy file when the same rules need to be reviewed, versioned, and shared across developer machines and CI workflows.
