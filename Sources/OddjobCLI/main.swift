import OddjobCore
import Foundation

private let help = """
oddjob launch --job-id ID --repo DIR (--worktree DIR|auto | --new-worktree) --prompt-file FILE
    [--return-to opencode|codex|antigravity|wait] [--session-id ID]
    [--runner codex|claude|dsh|agy|opencode|zcode|mcode|kimi]
    [--model NAME] [--effort LEVEL] [--speed fast|standard] [--timeout SECONDS]
    [--verify COMMAND] [--verify-retries 0|1|2] [--verify-timeout SECONDS]
    [--target NAME|tag:TAG|http://...|tcp://...|ssh://...] [--token-file FILE]
    [--include-dirty] [--collect REL_PATH_OR_GLOB ...]
    [--extra-dir DIR ...] [--jobs-dir DIR] [--git-worktree DIR] [--skip-git-repo-check]
oddjob list [--all]
oddjob status JOB_DIR
oddjob wait [--brief] JOB_DIR [JOB_DIR ...]
oddjob cancel JOB_DIR|JOB_ID
oddjob ack JOB_DIR|JOB_ID|--all
oddjob targets
oddjob pair <PAIR_CODE> --name <ALIAS> [--slots N] [--tags a,b]
oddjob target pair <PAIR_CODE> --name <ALIAS> [--slots N] [--tags a,b]
oddjob target set-relay <NAME> <RELAY_URL|none>
oddjob target remove <NAME>
oddjob worker pair [--relay URL] [--bind private:47621] [--lan-url URL] [--slots N] [--tags a,b] [--ttl 300]
oddjob worker install [--bind private:47621] [--relay URL] [--slots N] [--tags a,b] [--root DIR]
oddjob worker status
oddjob worker uninstall
oddjob worker-serve [--bind <private-ip:port|private:port|none>] [--relay URL] [--token-file FILE] [--root DIR] [--slots N]
oddjob relay install [--bind 127.0.0.1:47622] [--tunnel cloudflared]
oddjob relay status
oddjob relay uninstall
oddjob relay export-cloudflare --dir DIR [--name oddjob-relay]
oddjob relay-serve [--bind HOST:PORT] [--tunnel cloudflared]
oddjob remote-rpc <op> [--root DIR]
oddjob wait-idle [--fail-if-busy]
oddjob retry JOB_DIR

执行器参数说明：
  --model:     codex|claude|opencode|mcode|kimi 可选，agy 必填，dsh|zcode 不支持。
  --effort:    仅 codex|claude|agy|mcode 支持。
  --extra-dir: 仅 codex|claude|dsh|agy|kimi 支持。

回传路由与跨网派单说明：
  省略 --return-to 时自动识别当前 OPENCODE_SESSION_ID 或 CODEX_THREAD_ID；单独传 --session-id 默认指向 OpenCode。
  --return-to antigravity 仅用于提供自身 agentapi 环境的常驻 Antigravity 宿主。
  wait 基于内核文件锁零轮询阻塞等待并输出含 exit_code 的结果，断开后可重复挂接。
  传入多个 JOB_DIR 时作为栅栏等全部完工后一次性返回 JSON 数组。
  跨机/跨网派单支持零账号 E2EE 配对（worker pair / target pair），自动优先同网直连并在离线/跨网时无缝切换至盲中继。
  agy 仅调用 Antigravity CLI；codex、claude、dsh 与 agy 沿用无人值守全访问权限，请仅用于可信提示词与授权工作树。
"""

private func parseTags(_ raw: String?) -> [String]? {
    guard let raw else { return nil }
    return raw.split(separator: ",")
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty }
}

private func launch(_ arguments: [String]) throws {
    let keys = ["--job-id", "--repo", "--worktree", "--prompt-file", "--session-id", "--return-to",
                "--runner", "--model", "--effort", "--speed", "--timeout", "--verify", "--verify-retries",
                "--verify-timeout", "--target", "--token-file", "--jobs-dir", "--git-worktree"]
    var options: [String: String] = [:]
    var extra: [String] = []
    var collect: [String] = []
    var includeDirty = false
    var skipGit = false
    var newWorktree = false
    var args = arguments.makeIterator()
    while let token = args.next() {
        if token == "--skip-git-repo-check" {
            skipGit = true
            continue
        }
        if token == "--include-dirty" {
            includeDirty = true
            continue
        }
        if token == "--new-worktree" {
            newWorktree = true
            continue
        }
        let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        guard let first = pair.first else { throw WatchError(help) }
        let key = String(first)
        guard keys.contains(key) || key == "--extra-dir" || key == "--collect" else {
            throw WatchError("未知参数：\(key)")
        }
        guard let value = pair.count == 2 ? String(pair[1]) : args.next(),
              !value.hasPrefix("--"), !value.isEmpty else { throw WatchError("参数缺少取值：\(key)") }
        if key == "--extra-dir" {
            extra.append(value)
        } else if key == "--collect" {
            collect.append(value)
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
    let receipt = try AgentDispatch.launch(options, extra: extra, collect: collect, includeDirty: includeDirty, skipGit: skipGit)
    try writeJSON(receipt)
}

private func workerServe(_ arguments: [String]) throws {
    var options: [String: String] = [:]
    var it = arguments.makeIterator()
    while let token = it.next() {
        let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        guard let first = pair.first else { throw WatchError(help) }
        let key = String(first)
        guard ["--bind", "--relay", "--token-file", "--root", "--slots"].contains(key) else {
            throw WatchError("未知 worker-serve 参数：\(key)")
        }
        guard let value = pair.count == 2 ? String(pair[1]) : it.next(), !value.isEmpty else {
            throw WatchError("参数缺少取值：\(key)")
        }
        options[key] = value
    }
    let slots = options["--slots"].flatMap(Int.init)
    if options["--slots"] != nil && (slots == nil || slots! <= 0) {
        throw WatchError("无效的 --slots，需要正整数")
    }
    try RemoteDispatch.serve(
        bindSpec: options["--bind"],
        tokenFile: options["--token-file"],
        relayURL: options["--relay"],
        rootPath: options["--root"],
        slots: slots
    )
}

private func relayServe(_ arguments: [String]) throws {
    var bindSpec = "127.0.0.1:47622"
    var tunnel: String? = nil
    var it = arguments.makeIterator()
    while let token = it.next() {
        let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        guard let first = pair.first else { throw WatchError(help) }
        let key = String(first)
        guard ["--bind", "--tunnel"].contains(key) else {
            throw WatchError("未知 relay-serve 参数：\(key)")
        }
        guard let value = pair.count == 2 ? String(pair[1]) : it.next(), !value.isEmpty else {
            throw WatchError("参数缺少取值：\(key)")
        }
        if key == "--bind" {
            bindSpec = value
        } else {
            tunnel = value
        }
    }
    try RemoteDispatch.serveRelay(bindSpec: bindSpec, tunnel: tunnel)
}

private func relayCommand(_ arguments: [String]) throws {
    guard let sub = arguments.first else { throw WatchError(help) }
    let rest = Array(arguments.dropFirst())
    switch sub {
    case "install":
        var options: [String: String] = [:]
        var it = rest.makeIterator()
        while let token = it.next() {
            let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let first = pair.first else { throw WatchError(help) }
            let key = String(first)
            guard ["--bind", "--tunnel"].contains(key) else {
                throw WatchError("未知 relay install 参数：\(key)")
            }
            guard let value = pair.count == 2 ? String(pair[1]) : it.next(), !value.isEmpty else {
                throw WatchError("参数缺少取值：\(key)")
            }
            options[key] = value
        }
        try writeJSON(try RemoteDispatch.relayInstall(
            bindSpec: options["--bind"],
            tunnel: options["--tunnel"]
        ))
    case "status" where rest.isEmpty:
        try writeJSON(try RemoteDispatch.relayStatus())
    case "uninstall" where rest.isEmpty:
        try writeJSON(try RemoteDispatch.relayUninstall())
    case "export-cloudflare":
        var options: [String: String] = [:]
        var it = rest.makeIterator()
        while let token = it.next() {
            let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let first = pair.first else { throw WatchError(help) }
            let key = String(first)
            guard ["--dir", "--name"].contains(key) else {
                throw WatchError("未知 relay export-cloudflare 参数：\(key)")
            }
            guard let value = pair.count == 2 ? String(pair[1]) : it.next(), !value.isEmpty else {
                throw WatchError("参数缺少取值：\(key)")
            }
            options[key] = value
        }
        guard let dir = options["--dir"], !dir.isEmpty else {
            throw WatchError("relay export-cloudflare 需要指定 --dir <DIR>")
        }
        try writeJSON(try RemoteDispatch.relayExportCloudflare(dirPath: dir, workerName: options["--name"]))
    default:
        throw WatchError(help)
    }
}

private func workerCommand(_ arguments: [String]) throws {
    guard let sub = arguments.first else { throw WatchError(help) }
    let rest = Array(arguments.dropFirst())
    switch sub {
    case "pair":
        var options: [String: String] = [:]
        var lanURLs: [String] = []
        var hasLanFlag = false
        var it = rest.makeIterator()
        while let token = it.next() {
            let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let first = pair.first else { throw WatchError(help) }
            let key = String(first)
            guard ["--relay", "--bind", "--lan-url", "--slots", "--tags", "--ttl"].contains(key) else {
                throw WatchError("未知 worker pair 参数：\(key)")
            }
            guard let value = pair.count == 2 ? String(pair[1]) : it.next(), !value.isEmpty else {
                throw WatchError("参数缺少取值：\(key)")
            }
            if key == "--lan-url" {
                hasLanFlag = true
                for part in value.split(separator: ",") {
                    let s = part.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !s.isEmpty { lanURLs.append(s) }
                }
            } else {
                options[key] = value
            }
        }
        let slots = options["--slots"].flatMap(Int.init)
        if options["--slots"] != nil && (slots == nil || slots! <= 0) {
            throw WatchError("无效的 --slots，需要正整数")
        }
        let ttl = options["--ttl"].flatMap(Int.init) ?? 300
        if options["--ttl"] != nil && options["--ttl"].flatMap(Int.init) == nil {
            throw WatchError("无效的 --ttl，需要整数秒")
        }
        let receipt = try RemoteDispatch.workerPair(
            relayURL: options["--relay"],
            bindSpec: options["--bind"],
            lanURLOverrides: hasLanFlag ? lanURLs : nil,
            slots: slots,
            tags: parseTags(options["--tags"]),
            ttlSec: ttl
        )
        try writeJSON(receipt)
    case "install":
        var options: [String: String] = [:]
        var it = rest.makeIterator()
        while let token = it.next() {
            let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let first = pair.first else { throw WatchError(help) }
            let key = String(first)
            guard ["--bind", "--relay", "--slots", "--tags", "--root"].contains(key) else {
                throw WatchError("未知 worker install 参数：\(key)")
            }
            guard let value = pair.count == 2 ? String(pair[1]) : it.next(), !value.isEmpty else {
                throw WatchError("参数缺少取值：\(key)")
            }
            options[key] = value
        }
        let slots = options["--slots"].flatMap(Int.init)
        if options["--slots"] != nil && (slots == nil || slots! <= 0) {
            throw WatchError("无效的 --slots，需要正整数")
        }
        try writeJSON(try RemoteDispatch.workerInstall(
            bindSpec: options["--bind"],
            relayURL: options["--relay"],
            slots: slots,
            tags: parseTags(options["--tags"]),
            rootPath: options["--root"]
        ))
    case "status" where rest.isEmpty:
        try writeJSON(try RemoteDispatch.workerStatus())
    case "uninstall" where rest.isEmpty:
        try writeJSON(try RemoteDispatch.workerUninstall())
    default:
        throw WatchError(help)
    }
}

private func targetPairCommand(_ arguments: [String]) throws {
    var pairCode: String? = nil
    var options: [String: String] = [:]
    var it = arguments.makeIterator()
    while let token = it.next() {
        if !token.hasPrefix("--") {
            guard pairCode == nil else { throw WatchError("多余的位置参数：\(token)") }
            pairCode = token
            continue
        }
        let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        guard let first = pair.first else { throw WatchError(help) }
        let key = String(first)
        guard ["--name", "--slots", "--tags"].contains(key) else {
            throw WatchError("未知 pair 参数：\(key)")
        }
        guard let value = pair.count == 2 ? String(pair[1]) : it.next(), !value.isEmpty else {
            throw WatchError("参数缺少取值：\(key)")
        }
        options[key] = value
    }
    guard let code = pairCode, !code.isEmpty else {
        throw WatchError("缺少配对码 <PAIR_CODE>")
    }
    guard let name = options["--name"], !name.isEmpty else {
        throw WatchError("配对需要指定节点别名 --name <ALIAS>")
    }
    let slots = options["--slots"].flatMap(Int.init)
    if options["--slots"] != nil && (slots == nil || slots! <= 0) {
        throw WatchError("无效的 --slots，需要正整数")
    }
    let receipt = try RemoteDispatch.targetPair(
        pairCode: code,
        alias: name,
        slotsOverride: slots,
        tagsOverride: parseTags(options["--tags"])
    )
    try writeJSON(receipt)
}

private func targetCommand(_ arguments: [String]) throws {
    guard let sub = arguments.first else { throw WatchError(help) }
    let rest = Array(arguments.dropFirst())
    switch sub {
    case "pair":
        try targetPairCommand(rest)
    case "set-relay" where rest.count == 2:
        try writeJSON(try TargetsRegistry.setRelay(name: rest[0], relayURL: rest[1]))
    case "remove" where rest.count == 1:
        try writeJSON(try TargetsRegistry.remove(name: rest[0]))
    default:
        throw WatchError(help)
    }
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
        let job = try AgentDispatch.resolveJob(args[1])
        try? RemoteDispatch.reconcileIfNeeded(job)
        try writeJSON(row(try OddjobCollector().job(at: job.dir)))
    case "targets" where args.count == 1:
        try writeJSON(try TargetsRegistry.listWithHealth())
    case "pair":
        try targetPairCommand(Array(args.dropFirst()))
    case "target":
        try targetCommand(Array(args.dropFirst()))
    case "worker":
        try workerCommand(Array(args.dropFirst()))
    case "worker-serve":
        try workerServe(Array(args.dropFirst()))
    case "relay":
        try relayCommand(Array(args.dropFirst()))
    case "relay-serve":
        try relayServe(Array(args.dropFirst()))
    case "remote-rpc" where args.count >= 2:
        var rootPath: String? = nil
        if args.count == 4 && args[2] == "--root" { rootPath = args[3] }
        try writeJSON(try RemoteDispatch.handleStdioRPC(op: args[1], rootPath: rootPath))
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
