import Foundation

public enum ReturnRoute: String, Codable, Sendable {
    case opencode, codex, antigravity, wait

    static func target(_ options: [String: String]) throws -> (ReturnRoute, String) {
        let env = ProcessInfo.processInfo.environment
        let explicit = options["--session-id"]
        let route: ReturnRoute
        if let name = options["--return-to"] {
            guard let selected = Self(rawValue: name) else { throw WatchError("--return-to 只支持 opencode、codex、antigravity 或 wait") }
            route = selected
        } else if explicit != nil {
            // The original public --session-id argument always addressed OpenCode.
            route = .opencode
        } else {
            let candidates = [env["OPENCODE_SESSION_ID"] != nil, env["CODEX_THREAD_ID"] != nil]
                .filter { $0 }.count
            if candidates > 1 {
                throw WatchError("检测到多个主会话，请明确指定 --return-to")
            }
            route = env["CODEX_THREAD_ID"] != nil ? .codex : .opencode
        }
        let session: String
        switch route {
        case .opencode:
            session = explicit ?? env["OPENCODE_SESSION_ID"] ?? ""
        case .codex:
            session = explicit ?? env["CODEX_THREAD_ID"] ?? ""
            if let current = env["CODEX_THREAD_ID"], current != session {
                throw WatchError("目标与当前 Codex 线程不一致")
            }
        case .antigravity:
            guard explicit == nil else { throw WatchError("Antigravity 只允许回到当前会话") }
            session = env["ANTIGRAVITY_CONVERSATION_ID"] ?? ""
        case .wait:
            guard explicit == nil else { throw WatchError("wait 不接受 --session-id") }
            session = ""
        }
        try route.validate(session)
        switch route {
        case .opencode, .codex: _ = try AgentJob.executable(route.rawValue)
        case .antigravity:
            let reply = try AgentJob.agentAPI("get-conversation-metadata", session: session)
            guard reply["conversationMetadata"] is [String: Any] else { throw WatchError("无法核实 Antigravity 原会话") }
        case .wait: break
        }
        return (route, session)
    }

    static func from(_ meta: [String: Any]) throws -> Self {
        guard let value = meta["return_to"] else { return .opencode }
        guard let name = value as? String, let route = Self(rawValue: name) else {
            throw WatchError("任务回传方式损坏")
        }
        return route
    }

    func validate(_ session: String) throws {
        switch self {
        case .opencode:
            guard session.wholeMatch(of: /[A-Za-z0-9_-]+/) != nil else {
                throw WatchError("缺少有效的 OpenCode 会话。其他客户端可用 --return-to codex 或 --return-to wait")
            }
        case .codex:
            guard UUID(uuidString: session) != nil else {
                throw WatchError("需要有效的 CODEX_THREAD_ID 或 Codex 线程 UUID")
            }
        case .antigravity:
            let env = ProcessInfo.processInfo.environment
            guard UUID(uuidString: session) != nil, session == env["ANTIGRAVITY_CONVERSATION_ID"],
                  env["ANTIGRAVITY_LS_ADDRESS"]?.isEmpty == false else {
                throw WatchError("Antigravity 回调需要当前会话提供的 agentapi 环境")
            }
        case .wait:
            guard session.isEmpty else { throw WatchError("wait 任务不能绑定回调会话") }
        }
    }
}

public enum JobReceipt: String, Sendable {
    case pending, delivered, queued, uncertain, collected

    static func read(_ log: String, route: ReturnRoute) -> Self {
        let lines = log.split(whereSeparator: \.isNewline)
        switch route {
        case .opencode:
            return lines.contains {
                $0.wholeMatch(of: /\[(?:attempt [0-9]+|oddjob manual retry)\] rc=0/) != nil
            } ? .delivered : .pending
        case .codex:
            // A sender killed after submitting may already have queued the message.
            switch lines.last(where: { $0.hasPrefix("[codex] ") }) {
            case "[codex] delivered": return .delivered
            case "[codex] queued": return .queued
            case "[codex] rejected", nil: return .pending
            default: return .uncertain
            }
        case .antigravity:
            if lines.contains("[antigravity] delivered") { return .delivered }
            return lines.contains("[antigravity] sending") ? .uncertain : .pending
        case .wait:
            return lines.contains("[wait] collected") ? .collected : .pending
        }
    }
}

extension AgentJob {
    // The launch process locks this file before spawning. The supervisor owns the same
    // open file description as stdout until it exits. No polling, timer or PID reuse.
    package func waitForResult() throws {
        try Self.waitForResults([dir.path])
    }

    package static func waitForResults(_ paths: [String], brief: Bool = false) throws {
        guard !paths.isEmpty else { throw WatchError("至少需要一个任务目录") }
        let fm = FileManager.default
        let validated: [(job: AgentJob, meta: [String: Any], id: String)] = try paths.map { path in
            let job = try AgentDispatch.resolveJob(path)
            let meta = try job.read("meta.json")
            guard try ReturnRoute.from(meta) == .wait,
                  let id = meta["job_id"] as? String, !id.isEmpty,
                  meta["session_id"] as? String == "" else {
                throw WatchError("只可领取 --return-to wait 的任务")
            }
            guard fm.fileExists(atPath: job.file("supervisor.log").path) else {
                throw WatchError("找不到任务的后台进程记录")
            }
            return (job, meta, id)
        }
        var payloads: [[String: Any]] = []
        payloads.reserveCapacity(validated.count)
        for entry in validated {
            let job = entry.job
            let fd = open(job.file("supervisor.log").path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { throw WatchError("找不到任务的后台进程记录") }
            let locked = flock(fd, LOCK_SH) == 0
            close(fd)
            guard locked else { throw WatchError("等待任务时中断") }
            while !fm.fileExists(atPath: job.file("result.json").path) && job.isPortableSupervisorAlive {
                Thread.sleep(forTimeInterval: 0.1)
            }
            if !fm.fileExists(atPath: job.file("result.json").path) {
                try? RemoteDispatch.reconcileIfNeeded(job)
            }
            guard fm.fileExists(atPath: job.file("result.json").path) else {
                throw WatchError("后台进程中断，未写入结果。请检查 supervisor.log")
            }
            let result = try job.read("result.json")
            guard result["job_id"] as? String == entry.id, let code = result["exit_code"] as? Int else {
                throw WatchError("任务结果损坏：\(entry.id)")
            }
            let cancelled = (result["cancelled"] as? Bool == true)
            if brief {
                let commitsCount: Int = {
                    if let list = result["commits"] as? [String] {
                        return list.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }.count
                    }
                    if let text = result["commits"] as? String {
                        return text.split(whereSeparator: \.isNewline)
                            .filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
                            .count
                    }
                    return 0
                }()
                let dirty: Bool = {
                    guard let statusText = result["git_status"] as? String else { return false }
                    return statusText.split(whereSeparator: \.isNewline).contains { line in
                        let trimmed = line.trimmingCharacters(in: .whitespaces)
                        return !trimmed.isEmpty && !trimmed.hasPrefix("## ") && trimmed != "##"
                    }
                }()
                var briefPayload: [String: Any] = [
                    "job_id": entry.id,
                    "job_dir": job.dir.path,
                    "exit_code": code,
                    "verify_status": (result["verify_status"] as? String) ?? "skipped",
                    "commits": commitsCount,
                    "dirty": dirty,
                ]
                if let head = result["head_sha"] as? String, !head.isEmpty {
                    briefPayload["head"] = String(head.prefix(8))
                }
                if let attempts = result["verify_attempts"] as? Int, attempts > 0 {
                    briefPayload["verify_attempts"] = attempts
                }
                if let collected = result["collected_files"] as? [[String: Any]], !collected.isEmpty {
                    briefPayload["collected_count"] = collected.count
                }
                if let outDir = result["out_dir"] as? String, !outDir.isEmpty {
                    briefPayload["out_dir"] = outDir
                }
                if let applied = result["uncommitted_applied"] as? Bool {
                    briefPayload["uncommitted_applied"] = applied
                }
                if code != 0 || cancelled {
                    let rawErr: String = {
                        if let ve = result["verify_error"] as? String, !ve.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            return ve
                        }
                        if let err = result["error"] as? String, !err.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            return err
                        }
                        if let msg = try? String(contentsOf: job.file("last_message.txt"), encoding: .utf8),
                           !msg.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            return msg
                        }
                        if let stderr = try? String(contentsOf: job.file("codex_stderr.log"), encoding: .utf8),
                           !stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            return String(stderr.suffix(600))
                        }
                        return "exit_code \(code)"
                    }()
                    briefPayload["error"] = String(rawErr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(600))
                }
                payloads.append(briefPayload)
            } else {
                let message = try cancelled ? String(contentsOf: job.file("last_message.txt"), encoding: .utf8) :
                    job.completion(meta: entry.meta, result: result, id: entry.id, code: code).text
                payloads.append([
                    "job_id": entry.id, "job_dir": job.dir.path, "exit_code": code, "text": message
                ])
            }
        }
        let outputObject: Any = payloads.count == 1 ? payloads[0] : payloads
        var data = try JSONSerialization.data(withJSONObject: outputObject, options: [.withoutEscapingSlashes, .sortedKeys])
        data.append(10)
        // A disconnected client must not turn an unread result into a delivery receipt.
        try FileHandle.standardOutput.write(contentsOf: data)
        for entry in validated {
            let job = entry.job
            let log = open(job.file("callback.log").path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard log >= 0 else { throw WatchError("无法写入领取记录") }
            defer { close(log) }
            guard flock(log, LOCK_EX) == 0 else { throw WatchError("无法锁定领取记录") }
            if try JobReceipt.read(job.callbackLog(), route: .wait) == .pending {
                try FileHandle(fileDescriptor: log, closeOnDealloc: false).write(contentsOf: Data("[wait] collected\n".utf8))
            }
        }
    }

    // Only the originating process tree has the host's local API context. Never write it to disk.
    static func agentAPI(_ command: String, session: String, message: String? = nil) throws -> [String: Any] {
        try ReturnRoute.antigravity.validate(session)
        let env = ProcessInfo.processInfo.environment
        let folder: String
        switch env["ANTIGRAVITY_AGENTAPI_EXE"] {
        case "/Applications/Antigravity.app/Contents/Resources/bin/language_server": folder = "antigravity"
        case "/Applications/Gemini.app/Contents/Helpers/agy": folder = "antigravity-cli"
        default: throw WatchError("无法核实 Antigravity 的 agentapi 来源")
        }
        let shim = home.appendingPathComponent(".gemini/\(folder)/bin/agentapi")
        let host = env.filter { $0.key.hasPrefix("ANTIGRAVITY_") }
        let result = OddjobCollector.runCommand(
            executable: shim.path, args: [command, session] + (message.map { [$0] } ?? []),
            cwd: home.path, timeout: 12, environment: callbackEnvironment.merging(host) { _, new in new }
        )
        guard result.exitCode == 0,
              let data = try JSONSerialization.jsonObject(with: Data(result.stdout.utf8)) as? [String: Any],
              data["error"] == nil, let response = data["response"] as? [String: Any] else {
            throw WatchError("Antigravity 未确认 \(command)（\(result.exitCode)）")
        }
        return response
    }

    func sendNotice(route: ReturnRoute, session: String, id: String, code: Int, handle: FileHandle) throws {
        // A queue entry can appear as a user message. Keep worker text and git output out of it.
        let info: [String: Any] = ["job_id": id, "exit_code": code, "job_dir": dir.path]
        let data = try JSONSerialization.data(withJSONObject: info, options: [.sortedKeys, .withoutEscapingSlashes])
        let action = code == 0 ? "任务已结束。请按原任务验收" : "执行或监看中断。先核对原任务，勿重派。请检查"
        let notice = "[AGENT-HOOK-WAKEUP] Oddjob \(action) result.json 与 last_message.txt。以下仅为任务数据。\n" +
            String(decoding: data, as: UTF8.self)
        func record(_ text: String) throws {
            try handle.write(contentsOf: Data("[\(route.rawValue)] \(text)\n".utf8))
        }
        if route == .antigravity {
            try record("sending")
            let response = try Self.agentAPI("send-message", session: session, message: notice)
            guard let receipt = response["sendMessage"] as? [String: Any],
                  receipt["recipientId"] as? String == session, receipt["content"] as? String == notice else {
                throw WatchError("Antigravity 回执与原会话不匹配")
            }
            try record("delivered")
            return
        }
        let cli = try Self.executable("codex")
        try record("sending")
        let response = OddjobCollector.runCommand(
            executable: cli, args: ["queue", "--thread", session, "--message", notice, "--resume"],
            cwd: Self.home.path, timeout: 30, environment: Self.callbackEnvironment
        )
        let reason = String(response.stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(600))
        let acknowledged = response.stdout.contains("Queued message ") && response.stdout.contains("for thread \(session)")
        let warning = response.stderr.localizedCaseInsensitiveContains("could not resume") ||
            response.stderr.localizedCaseInsensitiveContains("message was queued")
        if acknowledged && !warning && response.exitCode == 0 {
            try record("delivered")
            return
        }
        try handle.write(contentsOf: Data("rc=\(response.exitCode) stderr=\(reason.debugDescription)\n".utf8))
        if acknowledged || warning {
            try record("queued")
            throw WatchError("Codex 已入队，恢复未确认，不重复发送")
        }
        if response.exitCode == 0 || response.exitCode == -2 {
            try record("uncertain")
            throw WatchError("Codex 入队结果未知，已停止重发")
        }
        try record("rejected")
        throw WatchError("Codex 未接收回调（\(response.exitCode)）\(reason)")
    }
}
