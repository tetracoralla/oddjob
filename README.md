# Oddjob

English | [简体中文](README.zh-CN.md)

Native macOS (**Swift 6 / SwiftUI, zero third-party dependencies**) and zero-dependency cross-platform Node 22+ (**Windows / Linux / macOS**, `portable/oddjob.mjs`) cross-shell headless coding agent CLI supervisor and read-only menu-bar radar. Delegate heavy work locally or across networks with zero-account E2EE pairing (`oj1:` + `OJE1`, automatic LAN-first to blind-relay failover) into isolated Git worktrees across heterogeneous coding CLIs (**Claude Code, Codex, DeepSeek Harness, Antigravity CLI, OpenCode, Kimi Code, MiniMax Code, ZCode**), wait with kernel-level zero-polling `flock` barriers, and auto-repair failed checks with 0 parent tokens.

> *Swarm it across coding CLIs — without burning 50× context or melting your Mac.*

<p align="center">
  <img src="docs/images/monitor-active-light.png" alt="Oddjob active monitor window" width="720" />
</p>

<details>
<summary>More screenshots (expanded commit timeline &amp; read-only menu-bar popover)</summary>

<p align="center">
  <img src="docs/images/monitor-expanded-light.png" alt="Oddjob expanded job detail and commits" width="720" />
</p>
<p align="center">
  <img src="docs/images/menubar-dropdown-light.png" alt="Oddjob read-only menu-bar popover" width="396" />
</p>

</details>

---

## Install as an Agent Shell Plugin / Skill

Oddjob ships a single authoritative skill ([`skills/oddjob/SKILL.md`](skills/oddjob/SKILL.md)) packaged for all major coding agent shells so your main agent knows how to delegate, barrier-wait, and verify without polling:

| Agent Shell | Install Command |
| --- | --- |
| **Claude Code** | `/plugin marketplace add tetracoralla/oddjob` then `/plugin install oddjob@oddjob` |
| **OpenAI Codex** | `codex plugin marketplace add tetracoralla/oddjob && codex plugin add oddjob` |
| **DeepSeek Harness (`dsh`)** | `dsh plugin add github:tetracoralla/oddjob` (repo is also tagged `dsh-plugin` for community market crawlers) |
| **Universal (`npx skills`)** | `npx skills add tetracoralla/oddjob` (installs `skills/oddjob/SKILL.md` across `~/.agents/skills` & supported shells) |
| **Antigravity** | Clone or copy this repository into `~/.gemini/config/plugins/oddjob` (uses root `plugin.json`) |

## Install the macOS App & CLI

Requires **macOS 14+ (Apple Silicon)**.

### Option 1: Prebuilt Release (No Xcode Needed)

Download `Oddjob-v0.8.3-macos-arm64.zip` from [GitHub Releases](https://github.com/tetracoralla/oddjob/releases/latest), unzip `Oddjob.app` into `~/Applications/Oddjob.app`, and link the CLI:

```sh
mkdir -p ~/.local/bin
ln -sfn "$HOME/Applications/Oddjob.app/Contents/Helpers/oddjob" "$HOME/.local/bin/oddjob"
oddjob --help
```

*(Because the app is ad-hoc signed rather than notarized with a paid Apple Developer certificate, macOS may ask you to allow it once via `xattr -dr com.apple.quarantine ~/Applications/Oddjob.app` or System Settings → Privacy & Security.)*

### Option 2: Build from Source (Swift 6)

```sh
./scripts/check.sh                # Swift 6 build, unit tests, black-box CLI checks, manifest checks & 7x Retina screenshots
./scripts/build-app.sh --install  # Atomically installs ~/Applications/Oddjob.app and links ~/.local/bin/oddjob
```

Press **⌘ Space** and search **Oddjob** to open the monitor window. Closing the window leaves it in the menu bar; quitting the UI never interrupts running background jobs.

---

## Scope & Boundaries

Oddjob intentionally does **three things well**:
1. **POSIX Process-Group Supervision & Worktree Isolation**: launches headless coding CLIs detached in dedicated Git worktrees (`--new-worktree`), with hard `--timeout` enforcement and atomic process-group reaping (including reparented grandchildren).
2. **Zero-Polling `flock` Barriers & 0-Token `--verify` Auto-Repair**: blocks callers on kernel file locks (`oddjob wait [--brief] DIR1 DIR2 ...`) instead of polling, and runs deterministic `--verify` commands after exit 0—warm-continuing the worker session (`codex exec resume`, `claude --continue`, `kimi -S`/`--continue`, etc.) on failure before waking the parent agent.
3. **Pure Read-Only Menu-Bar & Window Radar**: aggregates dispatched jobs plus live `ps` headless CLI trees, lights up only while work is running, and puts zero manual retry/stop/clear buttons in the UI—all lifecycle decisions stay in the originating agent's CLI calls.

**Explicit non-goals**: no API proxy/gateway, no mutating client config files, no interactive terminal approval hijacking, no token-cost guessing, and no desktop GUI automation.

---

## Dispatching from a Host Agent

`--runner` chooses the worker CLI and `--return-to` chooses how completion returns to the caller; the two are completely independent.

```sh
~/.local/bin/oddjob launch \
  --job-id "$JOB_ID" \
  --repo "$REPO" \
  --new-worktree \
  --prompt-file "$PROMPT" \
  --runner claude \
  --return-to wait \
  --timeout 1800 \
  --verify "./scripts/check.sh" \
  --verify-retries 1
```

State is stored under `~/.local/state/oddjob/` (override via `ODDJOB_HOME` or per-job `--jobs-dir`). Finished jobs older than 14 days whose logs are unlocked and dedicated worktrees are gone are pruned silently.

### Supported Runners

| `--runner` | Executor | `--model` | `--effort` | `--extra-dir` | Notes |
| --- | --- | --- | --- | --- | --- |
| `codex` | Codex | Optional | Supported | Supported | Unattended mode; inherits root `~/.codex/config.toml` defaults; supports `--speed fast|standard` (`service_tier="priority"|"default"`) and `6.3-astra` shorthand; `exec resume` repair |
| `claude` | Claude Code | Optional | Supported | Supported | Unattended `-p` mode; inherits `~/.claude/settings.json` defaults; strips `CLAUDECODE` for nested launches; `--continue` repair |
| `dsh` | DeepSeek Harness | Unsupported (profile) | Unsupported | Supported | `dsh --profile headless --permission-mode workspace-write --approval-policy never`; auto-grants `<repo>/.git` on linked worktrees |
| `agy` | Antigravity CLI | **Required** | Supported | Supported | Unattended `-p` mode; `--continue` repair |
| `opencode` | OpenCode | Optional | Unsupported | Unsupported | `opencode run`; `--continue` repair |
| `kimi` | Kimi Code | Optional | Unsupported | Supported | Text mode; inherits root `~/.kimi-code/config.toml` `default_model`; `-S`/`--continue` repair |
| `mcode` | MiniMax Code | Optional | Supported | Unsupported | `mcode exec`; `--continue` repair |
| `zcode` | ZCode | Unsupported (client) | Unsupported | Unsupported | `build` mode; `--continue` repair |

> Security note: `codex`, `claude`, `dsh`, and `agy` run with unattended full-access or `approval-policy never` flags. Only dispatch trusted prompts inside authorized, isolated Git worktrees.

### Return Routes

| Caller Host | `--return-to` | Behavior |
| --- | --- | --- |
| Any host (recommended) | `wait` | Kernel `flock` blocking via `oddjob wait [--brief] "$JOB_A" "$JOB_B" ...`. Multiple directories act as a barrier returning one ordered JSON array in a single wakeup. |
| Codex | `codex` | Targets current `CODEX_THREAD_ID` via `codex queue --resume` with replay protection. |
| OpenCode | `opencode` | Targets current `OPENCODE_SESSION_ID` via synthetic queue API with bounded backoff retries. |
| Persistent Antigravity | `antigravity` | Uses the originating host's `agentapi` environment with strict receipt verification. |

### CLI Operations

- `oddjob list [--all]` — list active and attention jobs (`--all` includes history)
- `oddjob status JOB_DIR` — inspect one job's status JSON
- `oddjob wait [--brief] JOB_DIR [JOB_DIR ...]` — zero-polling barrier wait
- `oddjob cancel JOB_DIR|JOB_ID` — cleanly reap running process group (exit 130 to `wait`, idempotent archive on dead jobs)
- `oddjob ack JOB_DIR|JOB_ID|--all` — archive finished/failed jobs
- `oddjob wait-idle [--fail-if-busy]` — wait until all running jobs & callbacks drain (used by `--install` hot upgrades)
- `oddjob retry JOB_DIR` — manually retry a failed push callback when safe

---

## Zero-Account E2EE Cross-Network Dispatch & Windows / Linux Portable Runtime

Oddjob supports dispatching tasks across machines on the same LAN or behind separate NATs with **no third-party accounts**:

- **Zero-account pairing (`oj1:`) & `OJE1` E2EE**: Each device generates a local Ed25519 + X25519 identity (`identity.json`). Pairing uses an ephemeral `oj1:` code with HKDF-derived keys and Ed25519 acceptance signatures; all RPCs, Git bundles, logs, and artifacts travel inside authenticated `OJE1` binary envelopes.
- **Dual-path LAN → Blind Relay failover**: Clients try private LAN endpoints first (bypassing system proxies on private IPs / `.local`) and automatically fail over to a self-hosted blind relay (`oddjob relay-serve --bind HOST:PORT`) when off-LAN. The relay sees only ciphertext and self-certifying Ed25519 poll headers.
- **Cross-platform (`portable/oddjob.mjs`)**: Windows and Linux (and headless macOS) machines can install directly from this audited GitHub repository (`npm install -g github:tetracoralla/oddjob`, requiring Node 22+, zero third-party dependencies) or run `node portable/oddjob.mjs ...` directly, speaking the exact same wire protocol as the Swift binary. State defaults to `~/.local/state/oddjob` on POSIX and `%LOCALAPPDATA%\Oddjob` on Windows (`ODDJOB_HOME` overrides both).
- **Agent-friendly zero-domain self-hosted blind relay** (no central cloud service needed):
  - **Instant zero-domain HTTPS tunnel** (no domain, no VPS, no account): run `oddjob relay install --tunnel cloudflared` on any always-on machine (`cloudflared` required); it supervises `relay-serve` + a Quick Tunnel and returns a live `public_url` (`oddjob relay status` / `oddjob relay uninstall`).
  - **Permanent free 24/7 `*.workers.dev` edge relay** (no domain, no VPS): run `oddjob relay export-cloudflare --dir ./oddjob-relay && cd ./oddjob-relay && npx --yes wrangler deploy` to deploy your own private SQLite Durable Object blind relay.
  - **Any SSH VPS**: run `oddjob relay install --bind 0.0.0.0:47622` to install a persistent background service (`LaunchAgent` / `systemd --user` / Windows Scheduled Task).
  - Rotate a paired target's relay URL without re-pairing keys via `oddjob target set-relay <NAME> <RELAY_URL|none>`.

```sh
# 0. Optional (for cross-network dispatch behind separate NATs — no domain required):
oddjob relay install --tunnel cloudflared      # prints {"public_url": "https://...trycloudflare.com", ...}

# 1. On the worker machine (macOS Swift CLI, or Windows/Linux via `oddjob` / `node portable/oddjob.mjs`):
oddjob worker install --bind private:47621 --relay https://... --slots 2 --tags linux,gpu
oddjob worker pair --relay https://... --tags linux,gpu

# 2. On the client machine (paste the oj1:... pair code once):
oddjob target pair "oj1:..." --name gpu-box   # or shorthand: oddjob pair "oj1:..." --name gpu-box
oddjob targets                                 # check online status, runners & active transport (lan/relay)

# 3. Dispatch remotely (Git bundle + optional --include-dirty syncs out; commits, uncommitted patches & 4 MiB chunked binary deliverables sync back):
oddjob launch --job-id "$JOB_ID" --repo "$REPO" --new-worktree --include-dirty \
  --collect "dist/**" --prompt-file "$PROMPT" \
  --target gpu-box --runner codex --model 6.3-astra --speed fast \
  --verify "./scripts/check.sh" --return-to wait
```

Additional remote commands: `oddjob worker status`, `oddjob worker uninstall`, `oddjob target set-relay <NAME> <URL|none>`, `oddjob target remove <NAME>`, `oddjob relay status`, `oddjob relay uninstall`, `oddjob relay export-cloudflare --dir DIR`, `oddjob worker-serve [--bind private:47621|none] [--relay URL]`, and `oddjob relay-serve [--bind HOST:PORT] [--tunnel cloudflared]`.

---

## License & Contact

- License: [Apache-2.0](LICENSE) (see [NOTICE](NOTICE))
- Contact: `oldcloudwong@gmail.com`
