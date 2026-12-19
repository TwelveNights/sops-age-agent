# sops-age-agent

A lightweight, zero-dependency, cross-platform RAM-only TTL key cache for [SOPS](https://github.com/getsops/sops) `SOPS_AGE_KEY_CMD`.

When using `SOPS_AGE_KEY_CMD` with a password manager CLI (such as 1Password's `op read`), every `sops` invocation across separate shells or scripts can trigger repeated biometric or password prompts. `sops-age-agent` fetches your `age` private key once, holds it **strictly in process RAM** for a configurable TTL (default `30m`), serves it over an OS-enforced user-only IPC channel, and zeroes memory automatically on expiry or `lock`.

## Features

- **Zero external dependencies:** Pure Go standard library.
- **RAM-only storage:** Private keys are never written to disk, temp files, or the registry.
- **OS-enforced user-only IPC:**
  - **Windows:** Named Pipe (`\\.\pipe\sops-age-agent-<user>`) protected with a current-user-SID-only SDDL DACL (`D:P(A;;GA;;;<SID>)`) and `PIPE_REJECT_REMOTE_CLIENTS`.
  - **Linux / macOS:** Mode `0600` Unix domain socket inside `$XDG_RUNTIME_DIR` (or a `0700` per-UID temp directory).
- **Password-manager agnostic:** Works with 1Password (`op`), Bitwarden (`bw`/`rbw`), `pass`, AWS Secrets Manager, or any command that prints your `age` private key to stdout.
- **Auto-expiry & zeroing:** Background daemon zeroes the key buffer and exits automatically when the TTL expires or when `sops-age-agent lock` is called.

## Install

```sh
go install github.com/TwelveNights/sops-age-agent@latest
```

Or build from source:

```sh
git clone https://github.com/TwelveNights/sops-age-agent.git
cd sops-age-agent
go build -ldflags="-s -w" -o sops-age-agent .
```

## Usage with SOPS

Point `SOPS_AGE_KEY_CMD` to `sops-age-agent get` followed by `--` and your secret-fetch command:

### Windows (PowerShell)

```powershell
# Example with 1Password CLI (when sops-age-agent is on PATH)
[Environment]::SetEnvironmentVariable(
  "SOPS_AGE_KEY_CMD",
  "sops-age-agent get -- op read op://Vault/sops-age/private_key",
  "User"
)
```

> **Windows path note:** SOPS parses `SOPS_AGE_KEY_CMD` with POSIX-style `shlex`, which treats backslashes as escapes. If you specify a full executable path on Windows, use **forward slashes** (e.g., `C:/path/to/sops-age-agent.exe get -- ...`) or place `sops-age-agent.exe` on `PATH`.

### Linux / macOS (Bash / Zsh)

```sh
export SOPS_AGE_KEY_CMD="sops-age-agent get -- op read op://Vault/sops-age/private_key"
```

### Alternative Environment Variable Configuration

Instead of passing `-- <command>` every time, you can configure the fetch command once via environment variables:

| Variable | Description |
|---|---|
| `SOPS_AGE_AGENT_CMD` | Command to fetch the key (e.g. `op read "op://Vault/Item/field"` or `rbw get sops-age`) |
| `SOPS_AGE_OP_REF` | Shorthand for 1Password (`op://Vault/Item/field`); runs `op read <ref>` |
| `SOPS_AGE_AGENT_TTL` | Default cache duration (e.g. `15m`, `30m`, `1h`; default `30m`) |
| `SOPS_AGE_AGENT_ENDPOINT` | Override default Named Pipe / Unix socket path |

## Commands

```sh
sops-age-agent get [--ttl 30m] [-- <fetch-cmd...>]     # Return cached key, or fetch & cache it
sops-age-agent unlock [duration] [-- <fetch-cmd...>]   # Pre-warm cache for a custom duration (e.g. 1h)
sops-age-agent status                                  # Print remaining TTL ("unlocked (...)" or "locked")
sops-age-agent lock                                    # Immediately zero RAM and stop the daemon
```

## Security Model

- The cached key lives only inside the detached daemon process's memory and is overwritten with zeros upon `lock`, `SIGINT`/`SIGTERM`, or TTL expiration. *(As with any garbage-collected Go process, transient heap copies may exist until collected, and OS swap/hibernation is outside process control; the daemon exits cleanly upon lock/expiry so the OS reclaims its address space.)*
- Multi-line `age` key files (comments, public-key headers, or multiple identities) are preserved intact via base64 IPC framing.
- Any process running as your **same OS user** can request the key while the agent is unlocked (the same trust boundary as `ssh-agent` or `gpg-agent`). Other local OS users and remote network clients are denied access by the OS IPC ACL.
- Choose a short TTL (e.g. `15m`–`30m`) and run `sops-age-agent lock` when finished with sensitive work.

## License

MIT
