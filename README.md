# Oddjob

原生 macOS（Swift 6 / SwiftUI，零第三方依赖）跨异构无头 Coding Agent CLI 派单督导器与纯只读菜单栏雷达——把脏活重活派给独立工作树里的替手去办，零轮询等回执，不烧爆主会话上下文。

> *Swarm it across coding CLIs — without burning 50× context or melting your Mac.*

## 定位与边界

Oddjob 只做三件事：
1. **POSIX 进程组督导与工作树隔离**：在独立 Git worktree 中脱离父会话拉起异构无头 CLI（Codex、Antigravity CLI、OpenCode、Kimi Code、MiniMax Code、ZCode），支持硬超时熔断与整棵子进程树原子收割。
2. **零轮询完工回传与 0-Token 机械门自愈**：用操作系统内核 `flock` 文件锁实现多任务栅栏 `wait` 与紧凑回执 `wait --brief`，并内置 `--verify` 自动验收与原会话热续自愈，避免主会话频繁冷唤醒。
3. **纯只读菜单栏与桌面观察窗**：聚合派单记录与本机 `ps` 进程树，只在有任务运行时显示菜单栏计数，不放人为干预按钮，不估算或展示 Token 用量——任务重试、停止与归档全部交由发起端 Agent 通过 CLI 决断。

**明确不做**：不提供 API 中转代理、不托管或改写各客户端的本地配置、不介入终端交互审批、不做跨平台移植，也不托管桌面 GUI 会话。

---

## 快速开始

需要 macOS 14+ 与 Swift 6 工具链（Apple Silicon）。

```sh
./scripts/check.sh                # Swift 6 编译、单测、黑盒派单测试与 7 张 2x 截图验证
./scripts/build-app.sh --install  # 原子安装到 ~/Applications/Oddjob.app 并软链 ~/.local/bin/oddjob
```

按 **⌘ 空格** 搜索 **Oddjob** 即可打开观察窗；关窗后常驻菜单栏，退出观察器不影响后台已派发的任务。

---

## 从主会话派单

`--runner` 选择执行器，`--return-to` 选择结果如何回到主会话，两者彼此独立。

```sh
~/.local/bin/oddjob launch \
  --job-id "$JOB_ID" \
  --repo "$REPO" \
  --worktree auto \
  --prompt-file "$PROMPT" \
  --runner kimi \
  --return-to wait \
  --timeout 1800 \
  --verify "./scripts/check.sh" \
  --verify-retries 1
```

默认状态目录为 `~/.local/state/oddjob/`（可通过环境变量 `ODDJOB_HOME` 覆盖，单次任务也可通过 `--jobs-dir` 指定父目录）。运行超过 14 天且日志未锁定、独立工作树已回收的历史任务目录会自动静默清理。

- `--worktree auto`（或 `--new-worktree`）：自动在 `<repo>-worktrees/<job_id>` 创建独立工作树与 `exp/<job_id>` 分支，回执带 `"created_worktree": true`。
- `--timeout SECONDS`：整单硬超时熔断；超时后原子收割独立 POSIX 进程组（含脱壳孙进程），落盘退出码 `124` 与 `timed_out: true`，并照常通知或解除 `wait`。
- `--verify COMMAND` / `--verify-retries 0|1|2` / `--verify-timeout SECONDS`：零 Token 守护验收门禁。执行器退出码为 0 后在工作树内自动跑验收命令；失败时按重试次数自动热续原会话（Codex `exec resume`、Kimi `-S`/`--continue`，其余本地 CLI 按当前工作树 `--continue`）带报错尾部自愈修复，耗尽仍未通过则强制以非零退出码落盘。
- `wait --brief JOB_DIR [...]`：返回紧凑回执 JSON（退出码、验收状态、提交数、脏状态、8 位 HEAD，仅失败时附截断错误摘录），减少主会话上下文开销。

### 回传路由

| 主会话 | `--return-to` | 实际行为 |
| --- | --- | --- |
| 任意宿主（推荐） | `wait` | 在原会话后台命令工具中执行 `oddjob wait [--brief] "$JOB_DIR" [...]`。内核 `flock` 阻塞零轮询；传入多个目录时作为栅栏等全部完工后一次性返回 JSON 数组。 |
| Codex | `codex` | 绑定 `CODEX_THREAD_ID`，调用 `codex queue --resume`。入队但恢复未确认时留在「已排队」，禁止重复投递。 |
| OpenCode | `opencode` | 用 `OPENCODE_SESSION_ID` 发送排队 synthetic 消息并请求继续，失败最多退避重试 6 次。 |
| 常驻 Antigravity | `antigravity` | 仅使用发起进程提供的 `agentapi`，派单前核实会话，回传时核对收件人和消息。 |

省略 `--return-to` 时自动识别唯一的 `OPENCODE_SESSION_ID` 或 `CODEX_THREAD_ID`。单独传 `--session-id` 默认指向 OpenCode。

### 支持的执行器

| `--runner` | 执行器 | `--model` | `--effort` | `--extra-dir` | 说明 |
| --- | --- | --- | --- | --- | --- |
| `codex` | Codex | 可选 | 支持 | 支持 | 无人值守模式；省略 `--model`/`--effort` 时只读回填 `~/.codex/config.toml` 根级配置 |
| `agy` | Antigravity CLI | 必填 | 支持 | 支持 | 无人值守模式，自动写 `agy_cli.log` |
| `opencode` | OpenCode | 可选 | 不支持 | 不支持 | 走 `opencode run` |
| `kimi` | Kimi Code | 可选 | 不支持 | 支持 | 文本输出模式；省略 `--model` 时只读回填 `~/.kimi-code/config.toml` 根级 `default_model` |
| `mcode` | MiniMax Code | 可选 | 支持 | 不支持 | 走 `mcode exec` |
| `zcode` | ZCode | 不支持（用客户端模型） | 不支持 | 不支持 | 走 `build` 权限模式 |

> 注意：`codex` 与 `agy` 沿用无人值守全访问权限参数，仅用于已授权的可信提示词与隔离工作树。此外，只读观察窗的本机 `ps` 进程嗅探也会自动识别终端直启的 Claude Code (`claude -p`) 等无头进程。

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

## 许可与联系

- License: [Apache-2.0](LICENSE)
- Contact: `oldcloudwong@gmail.com`
