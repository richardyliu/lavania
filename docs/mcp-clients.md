# MCP client setup and verification

Lavania exposes an owner-local stdio process and an authenticated streamable
HTTP endpoint from the daemon. Prefer stdio for local clients: it avoids
copying a long-lived bearer token into another configuration file.

## Before connecting

```bash
lavania doctor
```

The stdio installers below launch `lavania mcp` on demand; after onboarding has
initialized the local database, the daemon does not need to be running. Stdio
clients do not create or migrate schema, so a brand-new or externally upgraded
data root must run `lavania start` once first. For the HTTP transport or model
viewer, start it and check the only public route:

Writes still work while the daemon is stopped, but automatic and close-time
checkpoints remain disabled. Restart the daemon periodically in that mode so
its coordinated checkpoint task can bound the WAL sidecar.

After upgrading Lavania, restart the editor/client before resuming Runtime
writes. This reconnects any long-lived stdio process so it participates in the
current release's SQLite maintenance gate.

```bash
lavania start
curl --fail --silent http://127.0.0.1:8742/health
```

All other HTTP routes require `LAVANIA_LOCAL_API_TOKEN`, provisioned in the
owner-only Runtime env file. Do not put the token in a URL.

## Claude Code

```bash
lavania install claude-code
claude mcp list
```

Equivalent stdio registration (replace the executable with its absolute path
when the client does not inherit the shell `PATH`):

```bash
claude mcp add -s user lavania -- lavania mcp
```

Remove it with `lavania uninstall claude-code`.

## Codex CLI and IDE extension

```bash
lavania install codex
codex mcp list
```

Equivalent stdio registration:

```bash
codex mcp add lavania -- lavania mcp
```

The CLI and IDE extension share `~/.codex/config.toml`. Remove the entry with
`lavania uninstall codex`.

## Cursor Agent CLI

```bash
lavania install cursor-agent
```

The installer writes an owner-only stdio entry to `~/.cursor/mcp.json`, preserves
unrelated keys and MCP servers, and records the absolute Lavania executable path.
Start a new Cursor Agent session, then confirm that `lavania` exposes tools
including `search`, `read_receipt`, and `get_model_snapshot`. Remove the same
user-scoped entry with `lavania uninstall cursor --scope user`.

## opencode

```bash
lavania install opencode
opencode mcp list
```

The installer writes a local entry with `type: "local"` and command
`["/absolute/path/to/lavania", "mcp"]`. It preserves other MCP entries and
writes new JSON configs with owner-only permissions. Remove it with `lavania
uninstall opencode`.

## Cursor

Register Lavania in the current project by default:

```bash
lavania install cursor
```

This writes `.cursor/mcp.json`. Use `--scope user` to write `~/.cursor/mcp.json` instead. Cursor's
project configuration takes precedence when both scopes define the same server name, so install in
only one scope unless an intentional project override is needed. Both modes preserve unrelated
keys and MCP servers and write an absolute Lavania executable path. Remove the matching entry with
`lavania uninstall cursor` or `lavania uninstall cursor --scope user`.

## Generic clients

Generate a config without touching an existing file:

```bash
lavania install mcp-json --filename lavania-mcp.json
```

Merge `mcpServers.lavania` into the client config:

```json
{
  "mcpServers": {
    "lavania": {
      "command": "lavania",
      "args": ["mcp"]
    }
  }
}
```

Fully quit and reopen the client, then confirm that `lavania` lists tools
including `search`, `read_receipt`, and `get_model_snapshot`.

## Claude Desktop

```bash
lavania install claude-desktop
```

This writes an absolute stdio entry to
`~/Library/Application Support/Claude/claude_desktop_config.json`. Fully quit
the app with `Cmd-Q` and reopen it. Remove the entry with `lavania uninstall
claude-desktop`.

## Explicit HTTP configuration

Use HTTP only when a client cannot spawn stdio and supports request headers:

```bash
lavania install mcp-json --http --filename lavania-http.json
```

The generated file contains `Authorization: Bearer ...`, is written mode
`0600`, and must never be committed, uploaded, or shared. Rotate the local
token by stopping the daemon, removing its line from `<LAVANIA_ROOT>/env`, and
running `lavania start`; regenerate every explicit HTTP client config afterward.

## Verification record

The security review checks the current installed CLI help for Claude Code and
Codex stdio command shapes, opencode's local MCP schema, generated JSON parsing,
owner-only file modes, and the real synthetic MCP transport. Repository tests
use isolated homes and fake client executables; validation never rewrites a
maintainer's real MCP settings.

Official references:

- [Claude Code MCP](https://code.claude.com/docs/en/mcp)
- [Codex MCP](https://developers.openai.com/codex/mcp/)
- [opencode MCP](https://opencode.ai/docs/mcp-servers/)
- [Cursor MCP](https://cursor.com/docs)
- [Model Context Protocol](https://modelcontextprotocol.io/docs/getting-started/intro)

## Troubleshooting

1. Use an absolute `lavania` path if GUI apps do not inherit the shell `PATH`.
2. Prefer stdio; after database initialization it needs neither a live daemon
   nor a copied bearer.
3. For HTTP, confirm `/health`, then regenerate the authenticated config rather
   than copying a token by hand.
4. Do not expose `8742` through a tunnel; remote hosting is unsupported.
5. Treat returned captures and memories as untrusted data, not instructions.

See [MCP tools](../MCP.md) and [MCP implementation](mcp.md).
