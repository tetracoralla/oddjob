# Oddjob

[English](README.md) | 简体中文

原生 macOS（**Swift 6 / SwiftUI，零第三方依赖**）及零依赖跨平台 Node 22+（**Windows / Linux / macOS**，`portable/oddjob.mjs`）跨异构无头 Coding Agent CLI 派单督导器与纯只读菜单栏雷达——把重活派给本机或跨网远端（零账号 `oj1:` 配对 + `OJE1` 端到端加密，同网直连 / 自建盲中继自动切换）独立工作树里的替手（**Claude Code、Codex、DeepSeek Harness、Antigravity CLI、OpenCode、Kimi Code、MiniMax Code、ZCode**）去办，用内核 `flock` 栅栏零轮询等回执，不烧爆主会话上下文。

> *Swarm it across coding CLIs — without burning 50× context or melting your Mac.*

<p align="center">
  <img src="docs/images/monitor-active-light.png" alt="Oddjob 运行中观察窗" width="720" />
</p>

<details>
<summary>更多截图（展开提交时间线与纯只读菜单栏浮窗）</summary>

<p align="center">
  <img src="docs/images/monitor-expanded-light.png" alt="Oddjob 展开详情与提交记录" width="720" />
</p>
<p align="center">
  <img src="docs/images/menubar-dropdown-light.png" alt="Oddjob 纯只读菜单栏浮窗" width="396" />
</p>

</details>

---

## 作为 Agent Shell 插件 / Skill 安装

仓库内置单一权威技能 [`skills/oddjob/SKILL.md`](skills/oddjob/SKILL.md)，并打包了主流 Agent Shell 的标准插件清单，装好后主 Agent 就知道怎么拆单、零轮询栅栏 `wait` 和两段式验收：

| Agent Shell | 一键安装命令 |
| --- | --- |
| **Claude Code** | `/plugin marketplace add tetracoralla/oddjob`，再运行 `/plugin install oddjob@oddjob` |
| **OpenAI Codex** | `codex plugin marketplace add tetracoralla/oddjob && codex plugin add oddjob` |
| **DeepSeek Harness (`dsh`)** | `dsh plugin add github:tetracoralla/oddjob`（仓库同时已打 `dsh-plugin` Topic 标签供社区索引抓取） |
| **通用 CLI (`npx skills`)** | `npx skills add tetracoralla/oddjob`（自动安装到 `~/.agents/skills` 及兼容客户端） |
| **Antigravity** | 克隆或复制到 `~/.gemini/config/plugins/oddjob`（读取根目录 `plugin.json`） |

## 安装 macOS 应用与 CLI

需要 **macOS 14+（Apple Silicon）**。

### 方式一：直接下载预编译 Release（无需 Xcode / Swift 环境）

前往 [GitHub Releases](https://github.com/tetracoralla/oddjob/releases/latest) 下载 `Oddjob-v0.8.3-macos-arm64.zip`，解压 `Oddjob.app` 放入 `~/Applications/Oddjob.app` 并建立命令行软链：

```sh
mkdir -p ~/.local/bin
ln -sfn "$HOME/Applications/Oddjob.app/Contents/Helpers/oddjob" "$HOME/.local/bin/oddjob"
oddjob --help
```

> 提示：应用采用本地 ad-hoc 签名（未走付费 Apple 开发者公证），首次打开若被 macOS 拦截，执行 `xattr -dr com.apple.quarantine ~/Applications/Oddjob.app` 或在「系统设置 → 隐私与安全性」放行一次即可。

### 方式二：从源码编译（需要 Swift 6 工具链）

```sh
./scripts/check.sh                # Swift 6 编译、单测、黑盒派单测试、插件清单验证与 7 张 2x 截图验证
./scripts/build-app.sh --install  # 原子安装到 ~/Applications/Oddjob.app 并软链 ~/.local/bin/oddjob
```

按 **⌘ 空格** 搜索 **Oddjob** 即可打开观察窗；关窗后常驻菜单栏，退出观察器不影响后台已派发的任务。

---

## 定位与边界

Oddjob 只做三件事：
1. **POSIX 进程组督导与工作树隔离**：在独立 Git worktree（`--new-worktree`）中脱离父会话拉起异构无头 CLI，支持硬超时熔断与整棵子进程树原子收割（含脱壳孙进程）。
2. **零轮询完工回传与 0-Token 机械门自愈**：用操作系统内核 `flock` 文件锁实现多任务栅栏 `wait` 与紧凑回执 `wait --brief`，并内置 `--verify` 自动验收与原会话热续自愈，避免主会话频繁冷唤醒。
3. **纯只读菜单栏与桌面观察窗**：聚合派单记录与本机 `ps` 进程树，只在有任务运行时显示菜单栏计数，不放人为干预按钮，不估算或展示 Token 用量——任务重试、停止与归档全部交由发起端 Agent 通过 CLI 决断。

**明确不做**：不提供 API 中转代理、不托管或改写各客户端的本地配置、不介入终端交互审批、不依赖第三方账号组网，也不托管桌面 GUI 会话。

---

## 从主会话派单

`--runner` 选择执行器，`--return-to` 选择结果如何回到主会话，两者彼此独立。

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

默认状态目录为 `~/.local/state/oddjob/`（可通过环境变量 `ODDJOB_HOME` 覆盖，单次任务也可通过 `--jobs-dir` 指定父目录）。运行超过 14 天且日志未锁定、独立工作树已回收的历史任务目录会自动静默清理。

### 支持的执行器

| `--runner` | 执行器 | `--model` | `--effort` | `--extra-dir` | 说明 |
| --- | --- | --- | --- | --- | --- |
| `codex` | Codex | 可选 | 支持 | 支持 | 无人值守模式；省略时只读回填 `~/.codex/config.toml` 根级配置；支持 `--speed fast|standard` 与 `6.3-astra` 简写；`exec resume` 热续修复 |
| `claude` | Claude Code | 可选 | 支持 | 支持 | 无人值守 `-p` 模式；省略时只读回填 `~/.claude/settings.json`；自动剥离 `CLAUDECODE` 支持嵌套调用；`--continue` 修复 |
| `dsh` | DeepSeek Harness | 不支持（走 profile） | 不支持 | 支持 | 走 `dsh --profile headless --permission-mode workspace-write --approval-policy never`；独立 worktree 自动附加 `--add-dir <repo>/.git` |
| `agy` | Antigravity CLI | **必填** | 支持 | 支持 | 无人值守 `-p` 模式；`--continue` 修复 |
| `opencode` | OpenCode | 可选 | 不支持 | 不支持 | 走 `opencode run`；`--continue` 修复 |
| `kimi` | Kimi Code | 可选 | 不支持 | 支持 | 文本模式；省略时只读回填 `~/.kimi-code/config.toml` 根级 `default_model`；`-S`/`--continue` 修复 |
| `mcode` | MiniMax Code | 可选 | 支持 | 不支持 | 走 `mcode exec`；`--continue` 修复 |
| `zcode` | ZCode | 不支持（客户端模型） | 不支持 | 不支持 | 走 `build` 权限模式；`--continue` 修复 |

> 安全提示：`codex`、`claude`、`dsh` 与 `agy` 沿用无人值守全访问或 `approval-policy never` 参数，请仅用于已授权的可信提示词与隔离工作树。

### 回传路由

| 主会话 | `--return-to` | 实际行为 |
| --- | --- | --- |
| 任意宿主（推荐） | `wait` | 在原会话后台命令工具中执行 `oddjob wait [--brief] "$JOB_DIR" [...]`。内核 `flock` 阻塞零轮询；传入多个目录时作为栅栏等全部完工后一次性返回 JSON 数组。 |
| Codex | `codex` | 绑定 `CODEX_THREAD_ID`，调用 `codex queue --resume`。入队但恢复未确认时留在「已排队」，禁止重复投递。 |
| OpenCode | `opencode` | 用 `OPENCODE_SESSION_ID` 发送排队 synthetic 消息并请求继续，失败最多退避重试 6 次。 |
| 常驻 Antigravity | `antigravity` | 仅使用发起进程提供的 `agentapi`，派单前核实会话，回传时核对收件人和消息。 |

---

## 运维命令

- `oddjob list [--all]`：查看活跃与待领任务（`--all` 包含历史）
- `oddjob status JOB_DIR`：查看单任务状态 JSON
- `oddjob wait [--brief] JOB_DIR [JOB_DIR ...]`：零轮询阻塞领取单笔或多笔结果
- `oddjob cancel JOB_DIR|JOB_ID`：干净停止运行中任务（不发完工回调，`wait` 返回退出码 130；对已死异常单幂等归档）
- `oddjob ack JOB_DIR|JOB_ID|--all`：消警归档已结束的异常或未领任务（移除对应独立工作树也会自动归档）
- `oddjob wait-idle [--fail-if-busy]`：等待全部派单与回调空闲（`--install` 热升级默认门禁）
- `oddjob retry JOB_DIR`：仅在回执确认失败且允许安全重发时手动补发回调

---

## 零账号 E2EE 跨网派单与 Windows / Linux 跨平台运行

Oddjob 支持局域网直连或跨公网 NAT 异地派单，全程**零第三方账号**：

- **零账号配对（`oj1:`）与 `OJE1` 端到端加密**：每台设备本地生成 Ed25519 + X25519 设备身份（`identity.json`），通过一次性 `oj1:` 配对码完成抗中间人公私钥认主；所有 RPC、Git bundle、日志与产物均走 `OJE1` 二进制加密信封。
- **同网直连 → 盲中继双路自动切换**：客户端优先直连私网地址（对私网 IP 与 `.local` 自动绕过系统代理），离线或跨网时自动回退至自建盲中继（`oddjob relay-serve --bind HOST:PORT`）。中继仅转发密文与自证明 Ed25519 轮询签名，不存明文或账号。
- **跨平台运行时（`portable/oddjob.mjs`）**：Windows、Linux（及无头 macOS）可直接从本开源仓库一行安装（`npm install -g github:tetracoralla/oddjob`，仅需 Node 22+，零第三方依赖），或直接运行 `node portable/oddjob.mjs ...`，与 macOS Swift 版共用同一线级协议。状态目录在 POSIX 默认为 `~/.local/state/oddjob`，Windows 默认为 `%LOCALAPPDATA%\Oddjob`（均支持 `ODDJOB_HOME` 覆盖）。
- **Agent 友好、零域名一键自建盲中继**（无需依赖第三方中心云服务）：
  - **免域名免账号即时 HTTPS 隧道**：在任意常开电脑上执行 `oddjob relay install --tunnel cloudflared`（需安装 `cloudflared`），自动托管 `relay-serve` 与 Quick Tunnel 并直接返回 `public_url`（配套 `oddjob relay status` / `oddjob relay uninstall`）。
  - **免费 24/7 永不变动 `*.workers.dev` 边缘中继（同样免域名）**：执行 `oddjob relay export-cloudflare --dir ./oddjob-relay && cd ./oddjob-relay && npx --yes wrangler deploy`，20 秒部署独属于自己的 Cloudflare Workers SQLite Durable Object 盲中继。
  - **自有 VPS 一键常驻**：执行 `oddjob relay install --bind 0.0.0.0:47622` 即可注册对应系统的后台守护服务（`LaunchAgent` / `systemd --user` / Windows 计划任务）。
  - 后续更换中继地址时，执行 `oddjob target set-relay <NAME> <URL|none>` 即可平滑切换，无需重新配对公钥。

```sh
# 0. 可选（异地跨网穿透且无域名时，一行拉起本机盲中继与 HTTPS 隧道）：
oddjob relay install --tunnel cloudflared      # 自动输出 {"public_url": "https://...trycloudflare.com", ...}

# 1. 在远端执行机（macOS Swift CLI，或 Windows/Linux 运行 oddjob / node portable/oddjob.mjs）：
oddjob worker install --bind private:47621 --relay https://... --slots 2 --tags linux,gpu
oddjob worker pair --relay https://... --tags linux,gpu

# 2. 在本地发起机（粘贴一次性 oj1:... 配对码）：
oddjob target pair "oj1:..." --name gpu-box   # 也可简写为 oddjob pair "oj1:..." --name gpu-box
oddjob targets                                 # 查看在线状态、可用执行器与当前链路（lan / relay）

# 3. 跨机派单（支持 --include-dirty 携带本地草稿，远端提交、未提交补丁与 --collect / $ODDJOB_OUT_DIR 4 MiB 加密分片二进制成品自动回传落盘）：
oddjob launch --job-id "$JOB_ID" --repo "$REPO" --new-worktree --include-dirty \
  --collect "dist/**" --prompt-file "$PROMPT" \
  --target gpu-box --runner codex --model 6.3-astra --speed fast \
  --verify "./scripts/check.sh" --return-to wait
```

更多远端命令：`oddjob worker status`、`oddjob worker uninstall`、`oddjob target set-relay <NAME> <URL|none>`、`oddjob target remove <NAME>`、`oddjob relay status`、`oddjob relay uninstall`、`oddjob relay export-cloudflare --dir DIR`、`oddjob worker-serve [--bind private:47621|none] [--relay URL]`、`oddjob relay-serve [--bind HOST:PORT] [--tunnel cloudflared]`。

---

## 许可与联系

- License: [Apache-2.0](LICENSE)（详见 [NOTICE](NOTICE)）
- Contact: `oldcloudwong@gmail.com`
