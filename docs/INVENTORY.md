# Offline Inventory and Integrity Snapshots

MCP Assurance 0.3 begins with an offline, fixture-driven inventory contract. It does not connect to MCP servers, execute configured commands, read resource contents, or invoke tools.

## Input manifest

An inventory manifest is JSON with `schema_version: 1` and a `servers` array. Each server can declare a name, transport, boolean capabilities, and metadata arrays for tools, resources, and prompts.

Tool input/output schemas are canonicalized and represented only by SHA-256 digests in the resulting snapshot. Raw schema documents are not copied into snapshots. Resource and prompt contents are never accepted as inventory fields; only their names and descriptive metadata are recorded. Do not put credentials, tokens, private data, or runtime values in descriptions or names.

Example:

```json
{
  "schema_version": 1,
  "servers": [
    {
      "name": "example-server",
      "transport": "stdio",
      "capabilities": { "tools": true, "resources": false },
      "tools": [
        {
          "name": "lookup",
          "description": "Look up a public record",
          "input_schema": {
            "type": "object",
            "properties": { "query": { "type": "string" } }
          }
        }
      ],
      "resources": [],
      "prompts": []
    }
  ]
}
```

## Commands

Create a normalized snapshot:

```bash
mcp-assurance inventory inventory.json --output baseline.json
```

Compare two snapshots and save the report:

```bash
mcp-assurance diff baseline.json current.json --output drift.json
```

Use the diff command as a CI/CD security gate:

```bash
mcp-assurance diff baseline.json current.json --fail-on-drift
```

The `--fail-on-drift` option returns exit code **1** when any addition, removal, or metadata/schema change is detected. It returns **0** when no drift is detected. Input, validation, and report-writing errors retain exit code **2**. The JSON diff report is emitted or written before the drift exit code is returned, so CI logs or the output artifact retain the evidence. The option works with or without `--output`.

Example GitHub Actions step:

```yaml
- name: Check MCP inventory drift
  run: >-
    uv run mcp-assurance diff
    security/baseline.json security/current.json
    --output security/drift-report.json
    --fail-on-drift
```

The diff separates additions, removals, and metadata changes. Changed entries include field identifiers such as description, attributes.mime_type, input_schema, and output_schema; server changes identify transport and capabilities. Schema values are never included in the report: only component fingerprints are compared. A detected difference is evidence of drift, not proof of malicious activity. Whenever drift is present, the CLI prints an explicit review advisory before applying the optional CI failure gate. Review the affected server, category, name, and changed field identifiers; confirm whether the change was expected before treating it as an incident.

## Determinism and boundaries

- Object keys are sorted and JSON is serialized without insignificant whitespace before hashing.
- Servers and entries are sorted by stable names.
- Snapshot output has no generation timestamp, so identical input metadata yields identical output.
- Duplicate server names and duplicate names within a server/category are rejected.
- Duplicate JSON object keys are rejected at every nesting level in both input manifests and loaded snapshots, avoiding ambiguous last-value-wins parsing.
- Schema contents are hashed; raw schemas are not retained in snapshots. Separate input/output schema fingerprints identify which component changed without exposing its contents.
- changed_fields contains field identifiers only, never before/after values.
- The manifest is bounded to 2 MiB and non-standard JSON numeric constants are rejected.
- This stage is offline and fixture-driven. It does not discover live tools or verify a remote server's actual behavior.
- SHA-256 fingerprints provide change detection, not authenticity. Protect baseline snapshots and distribute them through a trusted channel.
