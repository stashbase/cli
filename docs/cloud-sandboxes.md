# Cloud Sandboxes

Cloud sandboxes need a [Stashbase account](https://stashbase.dev).

Run an agent in a Stashbase cloud sandbox instead of on your machine. From a Git checkout, with an API key that has the **Manage sandboxes** permission:

```bash
stashbase agent run --cloud --profile coding -- claude
```

The CLI creates a sandbox, copies your checkout (tracked and new files, not ignored ones; deny rules respected) with your Git identity, and runs the agent there under the same profile, in tmux. Fetch its work back with `git fetch sandbox`. Choose a size with `--cloud-size 2gb|4gb` and a name with `--cloud-name`.

Manage sandboxes directly with `stashbase sandboxes` (alias `sbx`):

```bash
stashbase sandboxes create --size 2gb --name dev   # --repo <URL> to clone a repository
stashbase sandboxes list
stashbase sandboxes connect dev    # resumes a paused sandbox; tmux by default, or -- <command>
stashbase sandboxes ssh-config     # SSH entries for ssh, scp, rsync, VS Code and port forwarding
stashbase sandboxes rename dev api
stashbase sandboxes restart api
stashbase sandboxes delete api
```

`stashbase sandboxes` replaces the `stashbase vms` commands, which were removed in v0.30.0. See [Agent Profiles](agent-profiles.md#run-in-a-cloud-sandbox) for what a cloud run copies and which profile settings it needs.
