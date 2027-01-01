# Workspace Archive Skill

A local-first Agent Skill for collecting, normalizing, and summarizing the authenticated user's own workspace conversation history into structured files (`summary.json`, `messages.jsonl`, and `unresolved.jsonl`) for weekly digests, action-item tracking, and review workflows.

## For AI Agents

1. Read [SKILL.md](SKILL.md) first for the complete command interface, scope rules, and output schema.
2. Always run the batch entrypoint against an explicit user-authorized account scope and a dedicated output directory.
3. Inspect `summary.json` first to verify completeness and gaps, then analyze `messages.jsonl`, and transparently report anything listed in `unresolved.jsonl`.

## Installation & Updates

Run from the repository root (on Windows, use Git Bash):

```bash
# First-time install into ~/.agents/skills/ with links for .claude, .codex, and .workbuddy
bash install.sh

# Sync updates after pulling new revisions
bash sync_to_agents.sh
```

To verify installed file integrity against `deployment.json`:

```bash
python scripts/deployment_info.py
```

Optional reversible routing helper (backs up the target file before modifying only a marked block):

```bash
python scripts/install_routes.py --skill-file <path-to-chat-skill-SKILL.md>
```

## Safety, Privacy & Auditability

- **User-scoped & read-only**: Operates strictly on the current signed-in user's own authorized workspace records and explicit output paths. Does not request, store, or transmit credentials, does not modify host applications or system binaries, and does not replace any existing CLI tool.
- **No data persisted in repo**: Exported conversations, run state, and caches stay inside the caller's `--out` directory and are never committed or bundled into deployments.
- **Reversible & deterministic**: Batch scripts do not invoke LLM APIs. Route installation writes a `.bak` backup before editing, and deployments record SHA-256 digests in `deployment.json`.
- **Transparent partial reporting**: Unreadable items, scope limits, and pagination gaps are explicitly recorded in `summary.json` and `unresolved.jsonl` rather than silently skipped or guessed.

## Offline Verification

All tests run offline using synthetic fixtures (no network access, no real workspace data):

```bash
python -m unittest discover -s tests -v
```

## Notes

This repository contains documentation, install scripts, and synthetic unit tests for personal multi-device workflows. Refer to [SKILL.md](SKILL.md) for runtime prerequisites and detailed usage boundaries.
