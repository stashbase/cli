# A Machine You Reach over SSH

Run agents on your own server or VM. To start an agent there from your laptop, see [Run on an SSH machine](agent-profiles.md#run-on-an-ssh-machine).

From your laptop, install and set up the CLI on a server or VM:

```bash
stashbase ssh install mybox        # a host from ~/.ssh/config, or user@host
stashbase ssh setup mybox          # run `stashbase setup` on the machine (API key, profile, output format), then check the key and Docker
stashbase ssh doctor mybox         # check the machine again: its CLI version, the key and Docker
stashbase ssh uninstall mybox      # remove the CLI, its config and stored API keys
stashbase ssh open mybox           # connect and attach to the machine's `stashbase` tmux session
stashbase ssh sessions list mybox  # list the tmux sessions on the machine that `ssh open --session` attaches to
```

These run your own `ssh`, so your SSH config, agent and jump hosts apply. `ssh install` checks the machine's platform and any existing install, asks before installing or updating (`--yes` skips the question), then runs the install script there; run it again to update the CLI. The machine needs `bash` and `curl` or `wget`, and must be x86_64 Linux for now.

`ssh setup` runs the machine's own interactive setup, so the API key is typed into that machine; the key this CLI uses is never copied over. Use a key meant for that machine, preferably one with narrow access such as an environment account. Afterwards, `stashbase ssh open mybox` (or plain `ssh mybox`) and use `stashbase` there as usual. `ssh doctor mybox` runs the same checks again at any time, for example after installing Docker, and says when the machine's CLI is older than yours, or when `ssh open` would miss tmux or your terminal there.

The agents themselves aren't installed by these commands. Install the one you use on the machine with its own installer and log in to it there, or use the Docker sandbox: its image (`stashbase agent docker build`) already includes Claude Code and Codex, so the machine only needs Docker. Log in to the agent once inside the sandbox (for example in `stashbase agent docker shell`); the login is kept for later runs.

`ssh uninstall` lists exactly what it will delete, including any global agent profiles, and asks first (`--yes` skips the question). Deleting a stored key doesn't invalidate it, so revoke it in the dashboard too.

`ssh open` runs `ssh -t mybox` and attaches to a tmux session named `stashbase`, creating it the first time, so agents keep running when you detach or the connection drops; open it again to get back to them. `--with screen|zellij` uses another multiplexer, `--with none` a plain shell. `--session work` attaches to (or creates) a session named `work` instead, for work you want kept apart; `stashbase ssh sessions list mybox` lists the sessions there (`--json` for scripts), and `stashbase ssh sessions close mybox work` closes one, stopping everything running in it (it asks first; `--yes` skips the question). If the machine doesn't know your terminal (such as Ghostty or kitty), `ssh open` falls back to `xterm-256color`; for full support, copy its description over once, e.g. `infocmp -x xterm-ghostty | ssh mybox -- tic -x -`. `--port 3000` makes a port on the machine, such as a dev server, reachable at `localhost:3000` on your computer while you're connected (repeatable; `8080:3000` picks a different local port). From a phone, set your SSH app's startup command to `tmux new -A -s stashbase` for the same session.

Using [herdr](https://herdr.dev)? Connect with `herdr machine add mybox` instead of `ssh open`. herdr then runs on the machine too, and your local herdr shows the state (idle, working, blocked) of the agents you run there, Docker-sandboxed ones included. Through `ssh open`, herdr only sees the local `ssh` process.

Use one machine per developer. A machine shared by several Linux users doesn't keep them apart: members of the `docker` group are effectively root, so they can read each other's keys and files.
