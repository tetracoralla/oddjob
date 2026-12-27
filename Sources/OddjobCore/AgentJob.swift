import Foundation

package struct WatchError: LocalizedError {
    let message: String
    package init(_ message: String) { self.message = message }
    package var errorDescription: String? { message }
}

package struct AgentJob: Sendable {
    static let home = FileManager.default.homeDirectoryForCurrentUser
    static var root: URL {
        if let custom = ProcessInfo.processInfo.environment["ODDJOB_HOME"]?
            .trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            return URL(fileURLWithPath: (custom as NSString).expandingTildeInPath, isDirectory: true)
        }
        return home.appendingPathComponent(".local/state/oddjob", isDirectory: true)
    }
    static var registry: URL { root.appendingPathComponent("jobs", isDirectory: true) }
    package static var runs: URL { root.appendingPathComponent("runs", isDirectory: true) }

    package let dir: URL
    package init(_ path: String) {
        dir = URL(fileURLWithPath: path, isDirectory: true).standardizedFileURL.resolvingSymlinksInPath()
    }

    func file(_ name: String) -> URL { dir.appendingPathComponent(name) }

    static func writeJSON(_ object: Any, to destination: URL) throws {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        try data.write(to: destination, options: .atomic)
    }

    func read(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: file(name))
        guard let dict = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw WatchError("无法读取任务记录 \(file(name).path)")
        }
        return dict
    }

    static func findExecutable(_ name: String) -> String? {
        var dirs = (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":")
            .map(String.init).filter { $0.hasPrefix("/") }
        dirs += [home.appendingPathComponent(".local/bin").path, "/opt/homebrew/bin", "/usr/local/bin"]
        if name == "agy" { dirs.append("/Applications/Gemini.app/Contents/Helpers") }
        if name == "claude" { dirs.append(home.appendingPathComponent(".claude/local").path) }
        if name == "kimi" { dirs.append(home.appendingPathComponent(".kimi-code/bin").path) }
        for dir in dirs {
            let path = "\(dir)/\(name)"
            if FileManager.default.isExecutableFile(atPath: path) { return path }
        }
        return nil
    }

    static func executable(_ name: String) throws -> String {
        guard let path = findExecutable(name) else { throw WatchError("未找到可执行程序 \(name)") }
        return path
    }

    static var gitExecutable: String {
        for candidate in ["/opt/homebrew/bin/git", "/usr/local/bin/git"] {
            if FileManager.default.isExecutableFile(atPath: candidate) { return candidate }
        }
        return findExecutable("git") ?? "/usr/bin/git"
    }

    static var callbackEnvironment: [String: String] {
        [
            "HOME": home.path, "PATH": "\(home.path)/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        ]
    }

    func callbackLog() throws -> String {
        do {
            return try String(contentsOf: file("callback.log"), encoding: .utf8)
        } catch CocoaError.fileReadNoSuchFile {
            return ""
        }
    }

    var isSending: Bool {
        let fd = open(file("callback.log").path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        return flock(fd, LOCK_SH | LOCK_NB) != 0 && errno == EWOULDBLOCK
    }

    var isPortableSupervisorAlive: Bool {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: file("result.json").path),
              let raw = try? String(contentsOf: file("supervisor.pid"), encoding: .utf8)
                  .trimmingCharacters(in: .whitespacesAndNewlines),
              let pid = Int32(raw), pid > 1 else {
            return false
        }
        if kill(pid, 0) == 0 { return true }
        return errno == EPERM
    }

    package func retry(expectedSession: String? = nil, expectedRoute: ReturnRoute? = nil) throws {
        try deliver(manual: true, expectedSession: expectedSession, expectedRoute: expectedRoute)
    }

    // Automatic completion, CLI retry and the menu/window all take the same lock and use the
    // same persisted result. A second sender never overwrites the log or replays a success.
    func deliver(manual: Bool, expectedSession: String? = nil, expectedRoute: ReturnRoute? = nil) throws {
        let meta = try read("meta.json")
        let route = try ReturnRoute.from(meta)
        guard route != .wait else { throw WatchError("请用 oddjob wait 领取任务结果") }
        let result = try read("result.json")
        guard let id = meta["job_id"] as? String, !id.isEmpty,
              result["job_id"] as? String == id,
              let code = result["exit_code"] as? Int,
              let session = meta["session_id"] as? String,
              expectedRoute == nil || expectedRoute == route,
              expectedSession == nil || expectedSession == session else {
            throw WatchError("任务记录与回调目标不匹配")
        }
        if result["cancelled"] as? Bool == true {
            throw WatchError("已停止的任务不能补发")
        }
        try route.validate(session)
        let log = file("callback.log")
        let fd = open(log.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw WatchError("无法打开回调记录：\(String(cString: strerror(errno)))") }
        defer { close(fd) }
        guard flock(fd, manual ? LOCK_EX | LOCK_NB : LOCK_EX) == 0 else {
            if errno == EWOULDBLOCK { throw WatchError("已有回调在发送中") }
            throw WatchError("无法锁定回调记录：\(String(cString: strerror(errno)))")
        }
        switch try JobReceipt.read(callbackLog(), route: route) {
        case .pending: break
        case .queued, .uncertain: throw WatchError("已尝试入队，禁止重复发送")
        case .delivered, .collected: throw WatchError("已送达，无需补发")
        }
        guard !FileManager.default.fileExists(atPath: file(".oddjob.ack").path) else {
            throw WatchError("任务已标为处理完毕")
        }

        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        if route == .codex || route == .antigravity {
            return try sendNotice(route: route, session: session, id: id, code: code, handle: handle)
        }
        let message = try completion(meta: meta, result: result, id: id, code: code)
        let payload: [String: Any] = ["description": message.description, "delivery": "queue", "resume": true, "text": message.text]
        let body = String(decoding: try JSONSerialization.data(withJSONObject: payload, options: .sortedKeys), as: UTF8.self)
        let opencode = try Self.executable("opencode")
        let delays = manual ? [0] : [0, 2, 4, 8, 16, 20]
        for (index, delay) in delays.enumerated() {
            if delay > 0 { Thread.sleep(forTimeInterval: Double(delay)) }
            let response = OddjobCollector.runCommand(
                executable: opencode,
                args: ["api", "post", "/api/session/\(session)/synthetic", "--data", body],
                cwd: nil, timeout: 15,
                environment: Self.callbackEnvironment
            )
            let tag = manual ? "oddjob manual retry" : "attempt \(index + 1)"
            let line = "[\(tag)] rc=\(response.exitCode)\n"
            try handle.write(contentsOf: Data(line.utf8))
            if response.exitCode == 0 { return }
            let reason = response.stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(500)
            let detail = String(reason).debugDescription
            try handle.write(contentsOf: Data("stderr=\(detail)\n".utf8))
            if index == delays.count - 1 {
                throw WatchError("OpenCode 回调未确认（\(response.exitCode)）\(reason)")
            }
        }
    }

    func completion(meta: [String: Any], result: [String: Any], id: String, code: Int) throws -> (description: String, text: String) {
        let runner = meta["runner"] as? String ?? "codex"
        let name = Worker(rawValue: runner)?.name ?? runner
        let model = meta["model"] as? String ?? ""
        let effort = meta["effort"] as? String ?? ""
        let elapsed = result["elapsed_sec"] as? Double ?? 0
        guard elapsed >= 0, elapsed < Double(Int.max) else { throw WatchError("任务耗时无效") }
        let head = result["head_sha"] as? String ?? ""
        var lines = ["[AGENT-HOOK-WAKEUP]", "runner: \(runner)", "job_id: \(id)"]
        if !model.isEmpty { lines.append("model: \(model)") }
        if !effort.isEmpty { lines.append("effort: \(effort)") }
        for key in ["repo", "worktree", "branch", "base_sha", "head_sha"] {
            if let value = (result[key] ?? meta[key]) as? String { lines.append("\(key): \(value)") }
        }
        lines += ["exit_code: \(code)", "elapsed_sec: \(elapsed)",
                  "codex_notify_fired: \(result["codex_notify_fired"] as? Bool == true ? "True" : "False")",
                  "job_dir: \(dir.path)"]
        for key in ["commits", "git_status"] {
            if let value = (result[key] ?? meta[key]) as? String {
                let separator = key.hasSuffix("commits") || key.hasSuffix("status") ? "\n" : " "
                let bounded = value.count > 4000 ? "\(value.prefix(4000))\n[see result.json]" : value
                lines.append("\(key):\(separator)\(bounded.isEmpty ? "(none)" : bounded)")
            }
        }
        if FileManager.default.fileExists(atPath: file("last_message.txt").path) {
            let summary = try String(contentsOf: file("last_message.txt"), encoding: .utf8)
            lines.append("--- \(name) Final Message ---\n" + summary.prefix(3500))
            if summary.count > 3500 { lines.append("[see last_message.txt]") }
        } else if let error = result["error"] as? String {
            lines.append(error)
        } else {
            lines.append("No final message. See codex_stderr.log in the job directory.")
        }
        return ("\(name) Hook [\(id)] done (exit \(code), \(Int(elapsed / 60))m, HEAD \(head.prefix(8)))",
                lines.joined(separator: "\n"))
    }
}
