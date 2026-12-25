import OddjobCore
import Foundation

private let help = """
oddjob launch --job-id ID --repo DIR (--worktree DIR|auto | --new-worktree) --prompt-file FILE
    [--return-to opencode|codex|antigravity|wait] [--session-id ID]
    [--runner codex|claude|dsh|agy|opencode|zcode|mcode|kimi]
    [--model NAME] [--effort LEVEL] [--timeout SECONDS]
    [--verify COMMAND] [--verify-retries 0|1|2] [--verify-timeout SECONDS]
    [--extra-dir DIR ...] [--jobs-dir DIR] [--git-worktree DIR] [--skip-git-repo-check]
oddjob list [--all]
oddjob status JOB_DIR
oddjob wait [--brief] JOB_DIR [JOB_DIR ...]
oddjob cancel JOB_DIR|JOB_ID
oddjob ack JOB_DIR|JOB_ID|--all
oddjob wait-idle [--fail-if-busy]
oddjob retry JOB_DIR

执行器参数说明：
  --model:     codex|claude|opencode|mcode|kimi 可选，agy 必填，dsh|zcode 不支持。
  --effort:    仅 codex|claude|agy|mcode 支持。
  --extra-dir: 仅 codex|claude|dsh|agy|kimi 支持。

回传路由说明：
  省略 --return-to 时自动识别当前 OPENCODE_SESSION_ID 或 CODEX_THREAD_ID；单独传 --session-id 默认指向 OpenCode。
  --return-to antigravity 仅用于提供自身 agentapi 环境的常驻 Antigravity 宿主。
  wait 基于内核文件锁零轮询阻塞等待并输出含 exit_code 的结果，断开后可重复挂接。
  传入多个 JOB_DIR 时作为栅栏等全部完工后一次性返回 JSON 数组。
  agy 仅调用 Antigravity CLI；codex 与 agy 沿用无人值守全访问权限，请仅用于可信提示词与授权工作树。
"""

private func launch(_ arguments: [String]) throws {
    let keys = ["--job-id", "--repo", "--worktree", "--prompt-file", "--session-id", "--return-to",
                "--runner", "--model", "--effort", "--timeout", "--verify", "--verify-retries",
                "--verify-timeout", "--jobs-dir", "--git-worktree"]
    var options: [String: String] = [:]
    var extra: [String] = []
    var skipGit = false
    var newWorktree = false
    var args = arguments.makeIterator()
    while let token = args.next() {
        if token == "--skip-git-repo-check" {
            skipGit = true
            continue
        }
        if token == "--new-worktree" {
            newWorktree = true
            continue
        }
        let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        guard let first = pair.first else { throw WatchError(help) }
        let key = String(first)
        guard keys.contains(key) || key == "--extra-dir" else {
            throw WatchError("未知参数：\(key)")
        }
        guard let value = pair.count == 2 ? String(pair[1]) : args.next(),
              !value.hasPrefix("--"), !value.isEmpty else { throw WatchError("参数缺少取值：\(key)") }
        if key == "--extra-dir" {
            extra.append(value)
        } else {
            guard options[key] == nil else { throw WatchError("重复指定参数：\(key)") }
            options[key] = value
        }
    }
    if newWorktree {
        guard options["--worktree"] == nil else {
            throw WatchError("--new-worktree 不能与 --worktree 同时使用")
        }
        options["--worktree"] = "auto"
    }
    let receipt = try AgentDispatch.launch(options, extra: extra, skipGit: skipGit)
    try writeJSON(receipt)
}

private func writeJSON(_ object: Any) throws {
    let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    print(String(decoding: data, as: UTF8.self))
}

private func row(_ item: AgentSessionItem) -> [String: Any] {
    // Do not include raw command lines, prompts or session credentials in the process list.
    var value: [String: Any] = [
        "job_id": item.title, "runner": item.runner, "executor": item.executor, "status": item.status.rawValue,
        "worktree": item.worktreePath, "elapsed_sec": item.elapsedSeconds,
        "callback_delivered": item.callbackDelivered, "activity": item.activityDisplay,
    ]
    value["job_dir"] = item.jobDir
    if let route = item.returnRoute {
        value["return_to"] = route.rawValue
        value["receipt"] = item.receipt.rawValue
        value["can_retry"] = item.canRetry
    }
    value["pid"] = item.pid
    value["model"] = item.model
    value["exit_code"] = item.exitCode
    if item.timedOut { value["timed_out"] = true }
    if let vStatus = item.verifyStatus { value["verify_status"] = vStatus }
    if item.verifyAttempts > 0 { value["verify_attempts"] = item.verifyAttempts }
    return value
}

umask(0o077)
let args = Array(CommandLine.arguments.dropFirst())
do {
    switch args.first {
    case nil, "-h", "--help":
        print(help)
    case "launch" where args == ["launch", "--help"] || args == ["launch", "-h"]:
        print(help)
    case "launch":
        try launch(Array(args.dropFirst()))
    case "list" where args.count == 1 || args == ["list", "--all"]:
        let items = try OddjobCollector().collect()
        try writeJSON(items.filter { args.count == 2 || $0.status.isActiveOrNeedsAttention }.map(row))
    case "status" where args.count == 2:
        try writeJSON(row(try OddjobCollector().job(at: AgentJob(args[1]).dir)))
    case "wait" where args.count >= 2:
        var waitArgs = Array(args.dropFirst())
        var brief = false
        if waitArgs.first == "--brief" {
            brief = true
            waitArgs.removeFirst()
        }
        guard !waitArgs.isEmpty else { throw WatchError(help) }
        try AgentJob.waitForResults(waitArgs, brief: brief)
    case "cancel" where args.count == 2:
        try writeJSON(AgentDispatch.cancel(args[1]))
    case "ack" where args.count == 2:
        try writeJSON(AgentDispatch.acknowledge(args[1]))
    case "wait-idle" where args == ["wait-idle"] || args == ["wait-idle", "--fail-if-busy"]:
        let failIfBusy = args.count == 2
        if try !AgentDispatch.waitUntilIdle(failIfBusy: failIfBusy) {
            FileHandle.standardError.write(Data("当前有运行中的派单任务，暂缓热更新。\n".utf8))
            exit(75)
        }
    case "retry" where args.count == 2:
        let job = AgentJob(args[1])
        try job.retry()
        try writeJSON(["job_dir": job.dir.path, "callback_delivered": true])
    case "supervisor" where args.count == 2:
        try AgentDispatch.supervise(AgentJob(args[1]))
    case "codex-notify" where args.count == 3:
        try AgentDispatch.notify(AgentJob(args[1]), payload: args[2])
    default:
        throw WatchError(help)
    }
} catch {
    FileHandle.standardError.write(Data("oddjob: \(error.localizedDescription)\n".utf8))
    exit(1)
}
