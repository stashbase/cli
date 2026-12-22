# Dependency Security Hooks

The check itself runs on Stashbase, so it needs a [Stashbase account](https://stashbase.dev).

Block suspicious package installs before they run. Install hooks for Codex, Claude Code, or Cursor:

```bash
# Install in the current repository
stashbase agent hooks deps install codex
stashbase agent hooks deps install claude
stashbase agent hooks deps install cursor

# Install globally (all repositories)
stashbase agent hooks deps install codex --global
stashbase agent hooks deps install claude --global
stashbase agent hooks deps install cursor --global

# Check hook status (non-zero exit if missing)
stashbase agent hooks deps check claude
stashbase agent hooks deps check claude --global

# Remove hooks from current repository
stashbase agent hooks deps uninstall codex
stashbase agent hooks deps uninstall claude
stashbase agent hooks deps uninstall cursor

# Remove global hooks
stashbase agent hooks deps uninstall codex --global
stashbase agent hooks deps uninstall claude --global
stashbase agent hooks deps uninstall cursor --global

# Install, check or remove in the Docker sandbox's home (shared by every Docker agent run)
stashbase agent hooks deps install claude --docker
stashbase agent hooks deps check claude --docker
stashbase agent hooks deps uninstall claude --docker
```

In a `stashbase agent run` session, the hook needs `allow_hooks = ["dependency_check"]` in the agent profile. A Docker run can't see your global hooks: use per-repository hooks or `--docker`. See [Agent Profiles](agent-profiles.md#api-hooks).

Use `dependencies` as an alias for `deps`. The hook supports npm, Bun, pnpm, and Yarn. For package-specific installs, it sends only package names and versions to Stashbase. For project-wide installs like `npm ci`, it scans direct dependencies from `package.json` and uses versions from lockfiles when available. This is not a full dependency-tree audit; transitive dependencies are not scanned.
