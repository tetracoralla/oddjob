import CryptoKit
import Foundation

// Caught C handler (never SIG_IGN) so POSIX resets SIGTERM/SIGINT to SIG_DFL across execve in worker children.
private let supervisorNoopSignalHandler: @convention(c) (Int32) -> Void = { _ in }

// Keep the on-disk keys used by existing jobs and external launch callers.
private struct DispatchRecord: Codable {
    let job_id: String
    let repo: String
    let worktree: String
    let primary_git_worktree: String
    let branch: String
    let base_sha: String
    let session_id: String
    let return_to: ReturnRoute
    let runner: Worker
    let model: String
    let effort: String
    let speed: String
    let extra_dirs: [String]
    let collect: [String]
    let include_dirty: Bool
    let input_tree_sha: String?
    let skip_git_repo_check: Bool
    let started_at: Double
    let timeout_sec: Int?
    let verify_command: String?
    let verify_retries: Int
    let verify_timeout_sec: Int
    let target: String?
    let token_file: String?

    enum CodingKeys: String, CodingKey {
        case job_id, repo, worktree, primary_git_worktree, branch, base_sha
        case session_id, return_to, runner, model, effort, speed, extra_dirs
        case collect, include_dirty, input_tree_sha
        case skip_git_repo_check, started_at, timeout_sec
        case verify_command, verify_retries, verify_timeout_sec
        case target, token_file
    }

    init(
        job_id: String,
        repo: String,
        worktree: String,
        primary_git_worktree: String,
        branch: String,
        base_sha: String,
        session_id: String,
        return_to: ReturnRoute,
        runner: Worker,
        model: String,
        effort: String,
        speed: String = "",
        extra_dirs: [String],
        collect: [String] = [],
        include_dirty: Bool = false,
        input_tree_sha: String? = nil,
        skip_git_repo_check: Bool,
        started_at: Double,
        timeout_sec: Int? = nil,
        verify_command: String? = nil,
        verify_retries: Int = 0,
        verify_timeout_sec: Int = 600,
        target: String? = nil,
        token_file: String? = nil
    ) {
        self.job_id = job_id
        self.repo = repo
        self.worktree = worktree
        self.primary_git_worktree = primary_git_worktree
        self.branch = branch
        self.base_sha = base_sha
        self.session_id = session_id
        self.return_to = return_to
        self.runner = runner
        self.model = model
        self.effort = effort
        self.speed = speed
        self.extra_dirs = extra_dirs
        self.collect = collect
        self.include_dirty = include_dirty
        self.input_tree_sha = input_tree_sha
        self.skip_git_repo_check = skip_git_repo_check
        self.started_at = started_at
        self.timeout_sec = timeout_sec
        self.verify_command = verify_command
        self.verify_retries = verify_retries
        self.verify_timeout_sec = verify_timeout_sec
        self.target = target
        self.token_file = token_file
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        job_id = try c.decode(String.self, forKey: .job_id)
        repo = try c.decode(String.self, forKey: .repo)
        worktree = try c.decode(String.self, forKey: .worktree)
        primary_git_worktree = try c.decodeIfPresent(String.self, forKey: .primary_git_worktree) ?? worktree
        branch = try c.decodeIfPresent(String.self, forKey: .branch) ?? ""
        base_sha = try c.decodeIfPresent(String.self, forKey: .base_sha) ?? ""
        session_id = try c.decodeIfPresent(String.self, forKey: .session_id) ?? ""
        return_to = try c.decodeIfPresent(ReturnRoute.self, forKey: .return_to) ?? .opencode
        runner = try c.decodeIfPresent(Worker.self, forKey: .runner) ?? .codex
        model = try c.decodeIfPresent(String.self, forKey: .model) ?? ""
        effort = try c.decodeIfPresent(String.self, forKey: .effort) ?? ""
        speed = try c.decodeIfPresent(String.self, forKey: .speed) ?? ""
        extra_dirs = try c.decodeIfPresent([String].self, forKey: .extra_dirs) ?? []
        collect = try c.decodeIfPresent([String].self, forKey: .collect) ?? []
        include_dirty = try c.decodeIfPresent(Bool.self, forKey: .include_dirty) ?? false
        input_tree_sha = try c.decodeIfPresent(String.self, forKey: .input_tree_sha)
        skip_git_repo_check = try c.decodeIfPresent(Bool.self, forKey: .skip_git_repo_check) ?? false
        started_at = try c.decode(Double.self, forKey: .started_at)
        timeout_sec = try c.decodeIfPresent(Int.self, forKey: .timeout_sec)
        verify_command = try c.decodeIfPresent(String.self, forKey: .verify_command)
        verify_retries = try c.decodeIfPresent(Int.self, forKey: .verify_retries) ?? 0
        verify_timeout_sec = try c.decodeIfPresent(Int.self, forKey: .verify_timeout_sec) ?? 600
        target = try c.decodeIfPresent(String.self, forKey: .target)
        token_file = try c.decodeIfPresent(String.self, forKey: .token_file)
    }
}

package enum AgentDispatch {
    private static func directory(_ path: String) throws -> String {
        let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath).standardizedFileURL.resolvingSymlinksInPath()
        guard try url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true else {
            throw WatchError("需要目录：\(path)")
        }
        return url.path
    }

    private static func git(_ path: String, _ args: String...) throws -> String {
        let res = OddjobCollector.runCommand(
            executable: AgentJob.gitExecutable, args: ["-C", path] + args, cwd: nil, timeout: 12
        )
        guard res.exitCode == 0 else {
            throw WatchError("git \(args.first ?? "") failed in \(path) (\(res.exitCode)): \(res.stderr)")
        }
        return res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func currentCLI() throws -> String {
        guard let url = Bundle.main.executableURL else { throw WatchError("无法定位 oddjob") }
        return url.resolvingSymlinksInPath().path
    }

    package static func captureDirtyDraft(in gitDir: String, scratchDir: URL) throws -> (patch: Data, treeSha: String) {
        let stRes = OddjobCollector.runCommand(
            executable: AgentJob.gitExecutable,
            args: ["-C", gitDir, "status", "--porcelain", "--untracked-files=all"],
            cwd: nil,
            timeout: 15
        )
        guard stRes.exitCode == 0 else {
            throw WatchError("读取本地脏工作树状态失败：\(stRes.stderr)")
        }
        let tmpIndex = scratchDir.appendingPathComponent(".tmp-dirty-index-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpIndex) }
        var gitEnv = ProcessInfo.processInfo.environment
        gitEnv["GIT_INDEX_FILE"] = tmpIndex.path
        let rt = OddjobCollector.runCommand(
            executable: AgentJob.gitExecutable,
            args: ["-C", gitDir, "read-tree", "HEAD"],
            cwd: nil,
            timeout: 30,
            environment: gitEnv
        )
        guard rt.exitCode == 0 else {
            throw WatchError("git read-tree HEAD 失败：\(rt.stderr)")
        }
        let add = OddjobCollector.runCommand(
            executable: AgentJob.gitExecutable,
            args: ["-C", gitDir, "add", "-A"],
            cwd: nil,
            timeout: 30,
            environment: gitEnv
        )
        guard add.exitCode == 0 else {
            throw WatchError("git add -A 失败：\(add.stderr)")
        }
        let tree = OddjobCollector.runCommand(
            executable: AgentJob.gitExecutable,
            args: ["-C", gitDir, "write-tree"],
            cwd: nil,
            timeout: 30,
            environment: gitEnv
        )
        guard tree.exitCode == 0 else {
            throw WatchError("git write-tree 失败：\(tree.stderr)")
        }
        let treeSha = tree.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if stRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return (Data(), treeSha)
        }
        let diff = OddjobCollector.runCommandData(
            executable: AgentJob.gitExecutable,
            args: ["-C", gitDir, "diff", "--cached", "--binary", "HEAD"],
            cwd: nil,
            timeout: 45,
            environment: gitEnv
        )
        guard diff.exitCode == 0 else {
            throw WatchError("打包本地未提交草稿失败：\(diff.stderr)")
        }
        guard diff.stdout.count <= 16 * 1024 * 1024 else {
            throw WatchError("--include-dirty 本地未提交草稿超过 16 MiB 上限（\(diff.stdout.count) 字节），请先清理大文件或提交后再派单")
        }
        return (diff.stdout, treeSha)
    }

    package static func launch(
        _ options: [String: String],
        extra: [String],
        collect: [String] = [],
        includeDirty: Bool = false,
        skipGit: Bool
    ) throws -> [String: Any] {
        func required(_ key: String) throws -> String {
            guard let value = options[key], !value.isEmpty else { throw WatchError("缺少必填参数：\(key)") }
            return value
        }
        let id = try required("--job-id")
        guard id.wholeMatch(of: /[\p{L}\p{N}_-][\p{L}\p{N}_.-]*/) != nil, id.utf8.count <= 220 else {
            throw WatchError("无效的 --job-id")
        }
        let (route, session) = try ReturnRoute.target(options)
        guard let runner = Worker(rawValue: options["--runner"] ?? "codex") else {
            throw WatchError("不支持该 --runner")
        }
        let hasRemoteTarget = !(options["--target"]?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let defaults: (model: String?, effort: String?) = hasRemoteTarget
            ? (nil, nil)
            : OddjobCollector.resolveClientDefaults(runner: runner.rawValue, home: AgentJob.home)
        let rawModel = try runner == .agy ? required("--model") : (options["--model"] ?? defaults.model ?? "")
        let model = runner.normalizeModel(rawModel)
        let effort = options["--effort"] ?? defaults.effort ?? ""
        let speed = try runner.normalizeSpeed(options["--speed"] ?? "")
        let validatedCollect = try Worker.validateCollectPatterns(collect)
        try runner.validate(model: model, effort: effort, extra: extra)
        let repo = try directory(required("--repo"))
        let rawWorktree = try required("--worktree")
        let autoWorktree = (rawWorktree == "auto")
        if autoWorktree {
            guard !skipGit else {
                throw WatchError("--worktree auto 不支持 --skip-git-repo-check")
            }
            guard options["--git-worktree"] == nil else {
                throw WatchError("--worktree auto 不能与 --git-worktree 同时使用")
            }
        }
        let existingWorktree = autoWorktree ? "" : try directory(rawWorktree)
        let explicitGitDir = try options["--git-worktree"].map(directory)
        let extraDirs = try extra.map(directory)
        let promptPath = try required("--prompt-file")
        let prompt = try String(contentsOfFile: (promptPath as NSString).expandingTildeInPath, encoding: .utf8)
        guard !prompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw WatchError("提示词文件为空")
        }
        let timeoutSec: Int?
        if let rawTimeout = options["--timeout"] {
            guard let parsed = Int(rawTimeout), parsed > 0 else {
                throw WatchError("无效的 --timeout，需要正整数秒")
            }
            timeoutSec = parsed
        } else {
            timeoutSec = nil
        }
        let verifyCommand: String?
        if let rawVerify = options["--verify"] {
            let trimmed = rawVerify.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { throw WatchError("无效的 --verify 命令") }
            verifyCommand = trimmed
        } else {
            verifyCommand = nil
        }
        let verifyRetries: Int
        if let rawRetries = options["--verify-retries"] {
            guard let parsed = Int(rawRetries), (0...2).contains(parsed) else {
                throw WatchError("无效的 --verify-retries，只支持 0、1 或 2")
            }
            verifyRetries = parsed
        } else {
            verifyRetries = (verifyCommand != nil) ? 1 : 0
        }
        let verifyTimeoutSec: Int
        if let rawVTimeout = options["--verify-timeout"] {
            guard let parsed = Int(rawVTimeout), parsed > 0 else {
                throw WatchError("无效的 --verify-timeout，需要正整数秒")
            }
            verifyTimeoutSec = parsed
        } else {
            verifyTimeoutSec = 600
        }
        let targetSpec = options["--target"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        let tokenFile = options["--token-file"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        var resolvedTargetName: String? = nil
        if let rawTarget = targetSpec, !rawTarget.isEmpty {
            guard extra.isEmpty else { throw WatchError("远端 --target 任务暂不支持 --extra-dir") }
            let resolved = try TargetsRegistry.resolve(rawTarget, tokenFileOverride: tokenFile)
            resolvedTargetName = resolved.name
        }
        if resolvedTargetName == nil {
            _ = try runner.command()
        }

        let fm = FileManager.default
        let autoWorktreeURL: URL?
        if autoWorktree {
            _ = try git(repo, "rev-parse", "HEAD")
            let repoURL = URL(fileURLWithPath: repo, isDirectory: true)
            let parent = repoURL.deletingLastPathComponent()
                .appendingPathComponent("\(repoURL.lastPathComponent)-worktrees", isDirectory: true)
            let candidate = parent.appendingPathComponent(id, isDirectory: true)
            guard !fm.fileExists(atPath: candidate.path) else {
                throw WatchError("工作树目录已存在：\(candidate.path)")
            }
            autoWorktreeURL = candidate
        } else {
            autoWorktreeURL = nil
        }

        let root = options["--jobs-dir"].map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) }
            ?? AgentJob.runs
        for folder in [root, AgentJob.registry] {
            try fm.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        // mkdir is exclusive. Reusing a name must never erase a live job or a prior result.
        let path = root.appendingPathComponent(id, isDirectory: true)
        if mkdir(path.path, 0o700) != 0 {
            throw WatchError("不能创建任务 \(id)：\(String(cString: strerror(errno)))。请使用新的任务名。")
        }

        let worktree: String
        var createdAutoWorktree = false
        var regURL: URL? = nil
        do {
            if let wtURL = autoWorktreeURL {
                try fm.createDirectory(at: wtURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                _ = try git(repo, "worktree", "add", wtURL.path, "-b", "exp/\(id)")
                createdAutoWorktree = true
                worktree = try directory(wtURL.path)
            } else {
                worktree = existingWorktree
            }
            let gitDir = explicitGitDir ?? worktree

            var base = ""
            var branch = ""
            if !skipGit || options["--git-worktree"] != nil ||
                fm.fileExists(atPath: gitDir + "/.git") {
                base = try git(gitDir, "rev-parse", "HEAD")
                branch = try git(gitDir, "rev-parse", "--abbrev-ref", "HEAD")
            }
            let job = AgentJob(path.path)
            var inputTreeSha: String? = nil
            var hasInputPatch = false
            if includeDirty && !skipGit && !base.isEmpty {
                let draftSource = autoWorktree ? repo : gitDir
                let captured = try captureDirtyDraft(in: draftSource, scratchDir: job.dir)
                if !captured.patch.isEmpty {
                    try captured.patch.write(to: job.file("input.patch"), options: .atomic)
                    hasInputPatch = true
                    if !autoWorktree {
                        inputTreeSha = captured.treeSha
                    } else if resolvedTargetName == nil {
                        let applyRes = OddjobCollector.runCommand(
                            executable: AgentJob.gitExecutable,
                            args: ["-C", worktree, "apply", "--binary", "--whitespace=nowarn", job.file("input.patch").path],
                            cwd: nil,
                            timeout: 30
                        )
                        guard applyRes.exitCode == 0 else {
                            throw WatchError("应用 --include-dirty 草稿到新工作树失败：\(applyRes.stderr)")
                        }
                    }
                }
            }
            let record = DispatchRecord(
                job_id: id, repo: repo, worktree: worktree, primary_git_worktree: gitDir, branch: branch, base_sha: base,
                session_id: session, return_to: route, runner: runner, model: model, effort: effort, speed: speed,
                extra_dirs: extraDirs, collect: validatedCollect, include_dirty: hasInputPatch, input_tree_sha: inputTreeSha,
                skip_git_repo_check: skipGit, started_at: Date().timeIntervalSince1970,
                timeout_sec: timeoutSec, verify_command: verifyCommand, verify_retries: verifyRetries,
                verify_timeout_sec: verifyTimeoutSec,
                target: resolvedTargetName, token_file: tokenFile
            )
            try Data(prompt.utf8).write(to: job.file("prompt.txt"), options: .atomic)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
            try encoder.encode(record).write(to: job.file("meta.json"), options: .atomic)
            let digest = SHA256.hash(data: Data(job.dir.path.utf8)).prefix(6).map { String(format: "%02x", $0) }.joined()
            let registration: [String: Any] = ["job_id": id, "job_dir": job.dir.path, "started_at": record.started_at]
            let rURL = AgentJob.registry.appendingPathComponent("\(id)-\(digest).json")
            regURL = rURL
            try AgentJob.writeJSON(registration, to: rURL)

            let pid = try startSupervisor(job)
            var receipt: [String: Any] = [
                "status": "dispatched", "job_id": id, "runner": runner.rawValue, "executor": runner.name, "supervisor_pid": pid,
                "model": model, "effort": effort, "worktree": worktree, "branch": branch,
                "base_sha": base, "job_dir": job.dir.path, "return_to": route.rawValue,
            ]
            if !speed.isEmpty { receipt["speed"] = speed }
            if hasInputPatch { receipt["include_dirty"] = true }
            if !validatedCollect.isEmpty { receipt["collect"] = validatedCollect }
            if let resolvedTargetName {
                receipt["target"] = resolvedTargetName
            }
            if autoWorktree {
                receipt["created_worktree"] = true
            }
            return receipt
        } catch {
            if let rURL = regURL { try? fm.removeItem(at: rURL) }
            try? fm.removeItem(at: path)
            if createdAutoWorktree, let wtURL = autoWorktreeURL {
                _ = try? git(repo, "worktree", "remove", "--force", wtURL.path)
                _ = try? git(repo, "branch", "-D", "exp/\(id)")
                try? fm.removeItem(at: wtURL)
            }
            throw error
        }
    }

    // A separate POSIX session and closed inherited descriptors let the caller exit immediately.
    private static func startSupervisor(_ job: AgentJob) throws -> pid_t {
        func check(_ rc: Int32) throws {
            if rc != 0 { throw WatchError("启动后台任务失败：\(String(cString: strerror(rc)))") }
        }
        let cli = try currentCLI()
        var attr: posix_spawnattr_t?
        var actions: posix_spawn_file_actions_t?
        try check(posix_spawnattr_init(&attr))
        defer { posix_spawnattr_destroy(&attr) }
        try check(posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT)))
        try check(posix_spawn_file_actions_init(&actions))
        defer { posix_spawn_file_actions_destroy(&actions) }
        try check(posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0))
        let log = open(job.file("supervisor.log").path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard log >= 0 else { throw WatchError("无法创建后台进程日志") }
        defer { close(log) }
        guard flock(log, LOCK_EX | LOCK_NB) == 0 else { throw WatchError("无法锁定后台进程日志") }
        try check(posix_spawn_file_actions_adddup2(&actions, log, STDOUT_FILENO))
        try check(posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO))
        var argv = [cli, "supervisor", job.dir.path].map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        var pid: pid_t = 0
        try check(posix_spawn(&pid, cli, &actions, &attr, &argv, environ))
        return pid
    }

    package static func resolveJob(_ target: String) throws -> AgentJob {
        let fm = FileManager.default
        let expanded = (target as NSString).expandingTildeInPath
        if fm.fileExists(atPath: expanded + "/meta.json") {
            return AgentJob(expanded)
        }
        guard target.wholeMatch(of: /[\p{L}\p{N}_-][\p{L}\p{N}_.-]*/) != nil, target.utf8.count <= 220 else {
            throw WatchError("找不到任务 \(target)")
        }
        var matches: [String] = []
        var seen = Set<String>()
        let runs = AgentJob.runs
        let candidate = AgentJob(runs.appendingPathComponent(target, isDirectory: true).path)
        if candidate.dir.deletingLastPathComponent().path == runs.resolvingSymlinksInPath().path,
           fm.fileExists(atPath: candidate.file("meta.json").path),
           seen.insert(candidate.dir.path).inserted {
            matches.append(candidate.dir.path)
        }
        if let files = try? fm.contentsOfDirectory(at: AgentJob.registry, includingPropertiesForKeys: nil) {
            for entry in files where entry.pathExtension == "json" {
                guard let data = try? Data(contentsOf: entry),
                      let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                      (dict["job_id"] as? String) == target,
                      let jobDir = dict["job_dir"] as? String, !jobDir.isEmpty else {
                    continue
                }
                let resolved = AgentJob(jobDir)
                guard fm.fileExists(atPath: resolved.file("meta.json").path) else { continue }
                if seen.insert(resolved.dir.path).inserted {
                    matches.append(resolved.dir.path)
                }
            }
        }
        if matches.count == 1 {
            return AgentJob(matches[0])
        }
        if matches.count > 1 {
            throw WatchError("任务名 \(target) 对应多个目录，请改传完整任务目录路径")
        }
        throw WatchError("找不到任务 \(target)")
    }

    private static func spawnProcessGroup(
        executable: String,
        args: [String],
        cwd: String,
        environment: [String: String],
        stdinPath: String? = nil,
        stdoutPath: String,
        stderrPath: String,
        appendOutput: Bool = false
    ) throws -> pid_t {
        func check(_ rc: Int32) throws {
            if rc != 0 {
                throw WatchError("启动子进程失败：\(String(cString: strerror(rc)))")
            }
        }
        var attr: posix_spawnattr_t?
        var actions: posix_spawn_file_actions_t?
        try check(posix_spawnattr_init(&attr))
        defer { posix_spawnattr_destroy(&attr) }
        try check(posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT)))
        try check(posix_spawnattr_setpgroup(&attr, 0))

        try check(posix_spawn_file_actions_init(&actions))
        defer { posix_spawn_file_actions_destroy(&actions) }
        try check(posix_spawn_file_actions_addchdir_np(&actions, cwd))
        try check(posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, stdinPath ?? "/dev/null", O_RDONLY, 0))
        let outFlags = O_WRONLY | O_CREAT | (appendOutput ? O_APPEND : O_TRUNC)
        try check(posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, stdoutPath, outFlags, 0o600))
        if stderrPath == stdoutPath {
            try check(posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO))
        } else {
            try check(posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, stderrPath, outFlags, 0o600))
        }

        var argv = ([executable] + args).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        var envp = environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { envp.forEach { free($0) } }

        var pid: pid_t = 0
        try check(posix_spawn(&pid, executable, &actions, &attr, &argv, &envp))
        return pid
    }

    private static func decodeWaitStatus(_ status: Int32) -> Int {
        let sig = status & 0x7f
        if sig == 0 {
            return Int((status >> 8) & 0xff)
        }
        return -Int(sig)
    }

    private static func reapChild(_ pid: pid_t) -> Int {
        var status: Int32 = 0
        while true {
            let rc = waitpid(pid, &status, 0)
            if rc == pid {
                return decodeWaitStatus(status)
            }
            if rc == -1 && errno == EINTR { continue }
            return -1
        }
    }

    private static func waitProcessGroup(pid: pid_t, deadline: Date?) -> (exitCode: Int, timedOut: Bool) {
        var status: Int32 = 0
        while true {
            let rc = waitpid(pid, &status, WNOHANG)
            if rc == pid {
                return (decodeWaitStatus(status), false)
            }
            if rc == -1 {
                if errno == EINTR { continue }
                return (-1, false)
            }
            if let deadline, Date() >= deadline {
                terminateProcessGroup(rootPid: pid, reapChildPid: pid)
                _ = reapChild(pid)
                return (124, true)
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
    }

    private static func terminateProcessGroup(rootPid: Int32, reapChildPid: pid_t? = nil) {
        let selfPid = getpid()
        guard rootPid > 1 && rootPid != selfPid else { return }

        let procs = (try? OddjobCollector.fetchProcesses()) ?? []
        var childrenMap: [Int32: [Int32]] = [:]
        for p in procs { childrenMap[p.ppid, default: []].append(p.pid) }
        var subtree: [Int32] = []
        var queue: [Int32] = [rootPid]
        var seen = Set<Int32>()
        while !queue.isEmpty {
            let cur = queue.removeFirst()
            if !seen.insert(cur).inserted { continue }
            if cur > 1 && cur != selfPid { subtree.append(cur) }
            if let kids = childrenMap[cur] { queue.append(contentsOf: kids) }
        }
        let targets = subtree.reversed()

        _ = kill(-rootPid, SIGTERM)
        for pid in targets { _ = kill(pid, SIGTERM) }

        var reaped = false
        for _ in 0..<16 {
            if let child = reapChildPid, !reaped {
                var status: Int32 = 0
                if waitpid(child, &status, WNOHANG) == child {
                    reaped = true
                }
            }
            let groupGone = (kill(-rootPid, 0) != 0 && errno == ESRCH)
            let rootGone = reaped || (kill(rootPid, 0) != 0 && errno == ESRCH)
            if groupGone && rootGone { break }
            Thread.sleep(forTimeInterval: 0.05)
        }

        _ = kill(-rootPid, SIGKILL)
        for pid in targets where kill(pid, 0) == 0 {
            _ = kill(pid, SIGKILL)
        }
    }

    private static func terminateWorkerSubtree(_ job: AgentJob, waitForPid: Bool) {
        let fm = FileManager.default
        var workerPid: Int32?
        let attempts = waitForPid ? 20 : 1
        for _ in 0..<attempts {
            if let raw = try? String(contentsOf: job.file("codex.pid"), encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
               let pid = Int32(raw), pid > 1, pid != getpid() {
                workerPid = pid
                break
            }
            if fm.fileExists(atPath: job.file("result.json").path) { break }
            if waitForPid { Thread.sleep(forTimeInterval: 0.025) }
        }
        guard let rootPid = workerPid else { return }
        terminateProcessGroup(rootPid: rootPid)
    }

    package static func waitUntilIdle(failIfBusy: Bool, config: CollectorConfig = CollectorConfig()) throws -> Bool {
        while true {
            var waited = false
            for dir in OddjobCollector.discoverJobDirectories(config: config) {
                let job = AgentJob(dir.path)
                for name in ["supervisor.log", "callback.log"] {
                    let fd = open(job.file(name).path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                    if fd < 0 {
                        if errno == ENOENT { continue }
                        throw WatchError("无法打开任务日志：\(name)")
                    }
                    if flock(fd, LOCK_SH | LOCK_NB) == 0 {
                        close(fd)
                        if name == "supervisor.log" && job.isPortableSupervisorAlive {
                            if failIfBusy { return false }
                            while job.isPortableSupervisorAlive {
                                Thread.sleep(forTimeInterval: 0.1)
                            }
                            waited = true
                            break
                        }
                        continue
                    }
                    let err = errno
                    if err != EWOULDBLOCK {
                        close(fd)
                        throw WatchError("无法检查任务锁：\(String(cString: strerror(err)))")
                    }
                    if failIfBusy {
                        close(fd)
                        return false
                    }
                    let locked = flock(fd, LOCK_SH) == 0
                    close(fd)
                    guard locked else { throw WatchError("等待任务锁释放时中断") }
                    waited = true
                    break
                }
                if waited { break }
            }
            if !waited { return true }
        }
    }

    package static func acknowledge(_ target: String) throws -> [String: Any] {
        if target == "--all" {
            let items = try OddjobCollector().collect().filter {
                $0.jobDir != nil && ($0.status == .callbackMissing || $0.status == .failed)
            }
            var ids: [String] = []
            for item in items {
                guard let jobDir = item.jobDir else { continue }
                try OddjobCollector.acknowledge(jobDir: jobDir)
                ids.append(item.title)
            }
            return ["acknowledged_count": ids.count, "job_ids": ids]
        }
        let job = try resolveJob(target)
        let meta = try job.read("meta.json")
        let id = (meta["job_id"] as? String) ?? job.dir.lastPathComponent
        let fm = FileManager.default
        let fd = open(job.file("supervisor.log").path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd >= 0 {
            defer { close(fd) }
            if flock(fd, LOCK_SH | LOCK_NB) != 0 && errno == EWOULDBLOCK &&
                !fm.fileExists(atPath: job.file("result.json").path) {
                throw WatchError("任务仍在运行，请用 oddjob cancel 停止")
            }
        }
        try OddjobCollector.acknowledge(jobDir: job.dir.path)
        return ["state": "acknowledged", "job_id": id, "job_dir": job.dir.path]
    }

    private static func archiveDeadAttentionJob(_ job: AgentJob, id: String) throws -> [String: Any]? {
        guard let item = try? OddjobCollector().job(at: job.dir),
              item.status == .failed || item.status == .callbackMissing else {
            return nil
        }
        try OddjobCollector.acknowledge(jobDir: job.dir.path)
        return ["state": "acknowledged", "job_id": id, "job_dir": job.dir.path]
    }

    package static func cancel(_ target: String) throws -> [String: Any] {
        let fm = FileManager.default
        let job = try resolveJob(target)
        let meta = try job.read("meta.json")
        let id = (meta["job_id"] as? String) ?? job.dir.lastPathComponent
        let fd = open(job.file("supervisor.log").path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if let archived = try archiveDeadAttentionJob(job, id: id) {
                return archived
            }
            throw WatchError("找不到任务的后台进程记录")
        }
        defer { close(fd) }
        if flock(fd, LOCK_SH | LOCK_NB) == 0 {
            if let archived = try archiveDeadAttentionJob(job, id: id) {
                return archived
            }
            throw WatchError("任务已结束")
        }
        guard errno == EWOULDBLOCK else { throw WatchError("检查任务状态失败") }
        if fm.fileExists(atPath: job.file("result.json").path) {
            if let archived = try archiveDeadAttentionJob(job, id: id) {
                return archived
            }
            throw WatchError("任务已结束")
        }
        try AgentJob.writeJSON(["cancelled_at": Date().timeIntervalSince1970], to: job.file("cancelled.json"))
        RemoteDispatch.cancelRemoteIfPresent(job)
        terminateWorkerSubtree(job, waitForPid: true)
        _ = flock(fd, LOCK_SH)
        return ["state": "cancelled", "job_id": id, "job_dir": job.dir.path]
    }

    package static func notify(_ job: AgentJob, payload: String) throws {
        let meta = try job.read("meta.json")
        guard (meta["runner"] as? String ?? "codex") == "codex" else { throw WatchError("非 Codex 任务") }
        let parsed = try JSONSerialization.jsonObject(with: Data(payload.utf8))
        try AgentJob.writeJSON(["payload": parsed, "payload_raw": payload, "fired_at": Date().timeIntervalSince1970],
                               to: job.file("codex_notify.json"))
    }

    private static func workerEnvironment(args: [String]) -> [String: String] {
        // A worker may delegate again, but must never inherit the parent's conversation identity.
        var env = ProcessInfo.processInfo.environment.filter { key, _ in
            !key.hasPrefix("OPENCODE") && !key.hasPrefix("CODEX_MCP_") && !key.hasPrefix("CODEX_APP_") &&
            !key.hasPrefix("ANTIGRAVITY_") &&
            !["CODEX_THREAD_ID", "CODEX_SESSION_ID", "CODEX_TOOL_CALL_ID", "CODEX_INTERNAL_ORIGINATOR_OVERRIDE",
              "CODEX_TASK_WORKSPACE_VERIFYING_IDENTITY", "CODEX_SHELL", "CODEX_PERMISSION_PROFILE",
              "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SSE_PORT", "CLAUDE_CODE_SESSION_ID",
              "DSH_SESSION_ID",
              "KIMI_CODE_SESSION_ID", "KIMI_CODE_WORKSPACE_ID", "GEMINI_SESSION_ID", "AGY_CONVERSATION_ID",
              "ZCODE_SESSION_ID", "MCODE_SESSION_ID"].contains(key)
        }
        let paths = ["/opt/homebrew/bin", AgentJob.home.path + "/.local/bin",
                     "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        let existing = (env["PATH"] ?? "").split(separator: ":").map(String.init)
        env["PATH"] = (existing + paths.filter { !existing.contains($0) }).joined(separator: ":")
        if args.last == Worker.zcodeScript {
            // The desktop distribution places this file outside the CLI's search paths.
            env["ZCODE_BUILTIN_PROVIDER_CONFIG_FILE"] = Worker.zcodeProviders
        }
        return env
    }

    private static func copyFileReplacing(from src: URL, to dst: URL) throws {
        let data = try Data(contentsOf: src)
        try data.write(to: dst, options: .atomic)
    }

    private static func extractCodexThreadId(_ job: AgentJob) -> String? {
        if let notify = try? job.read("codex_notify.json"),
           let payload = notify["payload"] as? [String: Any],
           let tid = payload["thread-id"] as? String,
           UUID(uuidString: tid) != nil {
            return tid
        }
        return nil
    }

    private static func extractKimiSessionId(_ job: AgentJob) -> String? {
        guard let stderr = try? String(contentsOf: job.file("codex_stderr.log"), encoding: .utf8),
              let regex = try? NSRegularExpression(pattern: #"kimi\s+-r\s+(session_[A-Za-z0-9_-]+)"#) else {
            return nil
        }
        let range = NSRange(stderr.startIndex..<stderr.endIndex, in: stderr)
        guard let last = regex.matches(in: stderr, range: range).last,
              let r = Range(last.range(at: 1), in: stderr) else {
            return nil
        }
        return String(stderr[r])
    }

    private static func runWorker(
        _ job: AgentJob,
        _ meta: DispatchRecord,
        deadline: Date?,
        promptFile: URL? = nil,
        stdoutFile: URL? = nil,
        repairAttempt: Int = 0
    ) throws -> (exitCode: Int, timedOut: Bool) {
        try meta.runner.validate(model: meta.model, effort: meta.effort, extra: meta.extra_dirs)
        let output = job.file("last_message.txt")
        let actualPromptFile = promptFile ?? job.file("prompt.txt")
        let isRepair = repairAttempt > 0
        var args = try ["-i"] + meta.runner.command()
        let outDir = job.file("out")
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var env = workerEnvironment(args: args)
        env["ODDJOB_OUT_DIR"] = outDir.path
        let extra = meta.extra_dirs.flatMap { ["--add-dir", $0] }
        var stdinPath: String? = nil
        func prompt() throws -> String { try String(contentsOf: actualPromptFile, encoding: .utf8) }
        let model = meta.model.isEmpty ? [] : ["--model", meta.model]
        switch meta.runner {
        case .claude:
            if isRepair { args.append("--continue") }
            args += model
            if !meta.effort.isEmpty { args += ["--effort", meta.effort] }
            args += ["--dangerously-skip-permissions", "--output-format", "text"]
            args += extra + ["-p", try prompt()]
        case .dsh:
            var dshDirs = meta.extra_dirs
            if !meta.skip_git_repo_check, !meta.repo.isEmpty, meta.repo != meta.worktree {
                let sharedGit = meta.repo + "/.git"
                if FileManager.default.fileExists(atPath: sharedGit),
                   !dshDirs.contains(sharedGit), !dshDirs.contains(meta.repo) {
                    dshDirs.insert(sharedGit, at: 0)
                }
            }
            args += ["--profile", "headless", "--permission-mode", "workspace-write", "--approval-policy", "never"]
            args += dshDirs.flatMap { ["--add-dir", $0] } + ["-"]
            stdinPath = actualPromptFile.path
        case .agy:
            if isRepair { args.append("--continue") }
            args += ["--model", meta.model]
            let suffixes = ["-low", "-medium", "-high", "-xhigh", "-none", "-max"]
            if !meta.effort.isEmpty && !suffixes.contains(where: meta.model.hasSuffix) {
                args += ["--effort", meta.effort]
            }
            args += ["--dangerously-skip-permissions", "--output-format", "text", "--log-file", job.file("agy_cli.log").path]
            args += extra + ["-p", try prompt()]
        case .codex:
            // Codex parses -c values as TOML. JSON's optional escaped slashes are invalid there.
            let encoder = JSONEncoder()
            encoder.outputFormatting = .withoutEscapingSlashes
            let notify = try encoder.encode([currentCLI(), "codex-notify", job.dir.path])
            let codexModel = meta.model.isEmpty ? [] : ["-m", meta.model]
            let codexEffort = meta.effort.isEmpty ? [] : ["-c", "model_reasoning_effort=\"\(meta.effort)\""]
            let codexSpeed = meta.speed.isEmpty ? [] : ["-c", "service_tier=\"\(meta.speed)\""]
            if isRepair, let threadId = extractCodexThreadId(job) {
                // codex exec resume does NOT accept -C or --add-dir; cwd is already meta.worktree.
                args += ["exec", "resume"] + codexModel + codexEffort + codexSpeed + [
                    "-c", "notify=\(String(decoding: notify, as: UTF8.self))", "--dangerously-bypass-approvals-and-sandbox"
                ]
                if meta.skip_git_repo_check { args.append("--skip-git-repo-check") }
                args += ["-o", output.path, threadId, "-"]
            } else {
                args += ["exec", "-C", meta.worktree] + codexModel + codexEffort + codexSpeed + [
                    "-c", "notify=\(String(decoding: notify, as: UTF8.self))", "--dangerously-bypass-approvals-and-sandbox",
                    "-o", output.path
                ]
                if meta.skip_git_repo_check { args.append("--skip-git-repo-check") }
                args += extra + ["-"]
            }
            stdinPath = actualPromptFile.path
        case .opencode:
            args += ["run"] + (isRepair ? ["--continue"] : []) + model + ["--", try prompt()]
        case .kimi:
            if isRepair {
                if let sessionId = extractKimiSessionId(job) {
                    args += ["-S", sessionId]
                } else {
                    args.append("--continue")
                }
            }
            args += model + extra + ["--output-format", "text", "-p", try prompt()]
        case .zcode:
            // ZCode otherwise defaults to yolo in prompt mode.
            args += ["--cwd", meta.worktree] + (isRepair ? ["--continue"] : []) + ["--mode", "build", "--no-color", "--prompt", try prompt()]
        case .mcode:
            args += ["exec"] + (isRepair ? ["--continue"] : []) + ["--cwd", meta.worktree, "--input", "-", "--output-last-message", output.path] + model
            if !meta.effort.isEmpty { args += ["--effort", meta.effort] }
            stdinPath = actualPromptFile.path
        }

        let stdoutURL = stdoutFile ?? job.file("codex_stdout.log")
        let stderrURL = job.file("codex_stderr.log")
        let childPid = try spawnProcessGroup(
            executable: "/usr/bin/caffeinate",
            args: args,
            cwd: meta.worktree,
            environment: env,
            stdinPath: stdinPath,
            stdoutPath: stdoutURL.path,
            stderrPath: stderrURL.path,
            appendOutput: isRepair && stderrURL.path != stdoutURL.path
        )
        try Data("\(childPid)\n".utf8).write(to: job.file("codex.pid"), options: .atomic)
        let outcome = waitProcessGroup(pid: childPid, deadline: deadline)
        if meta.runner != .codex && meta.runner != .mcode && FileManager.default.fileExists(atPath: stdoutURL.path) {
            try copyFileReplacing(from: stdoutURL, to: output)
        }
        return outcome
    }

    private static func runVerifyCommand(
        _ job: AgentJob,
        _ meta: DispatchRecord,
        command: String,
        deadline: Date
    ) throws -> (exitCode: Int, timedOut: Bool) {
        let verifyLog = job.file("verify.log")
        let outDir = job.file("out")
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var env = workerEnvironment(args: [])
        env["ODDJOB_OUT_DIR"] = outDir.path
        let childPid = try spawnProcessGroup(
            executable: "/bin/sh",
            args: ["-c", command],
            cwd: meta.worktree,
            environment: env,
            stdinPath: nil,
            stdoutPath: verifyLog.path,
            stderrPath: verifyLog.path,
            appendOutput: false
        )
        try Data("\(childPid)\n".utf8).write(to: job.file("codex.pid"), options: .atomic)
        return waitProcessGroup(pid: childPid, deadline: deadline)
    }

    package static func supervise(_ job: AgentJob) throws {
        let meta = try JSONDecoder().decode(DispatchRecord.self, from: Data(contentsOf: job.file("meta.json")))
        guard meta.job_id == job.dir.lastPathComponent,
              !FileManager.default.fileExists(atPath: job.file("result.json").path) else {
            throw WatchError("任务不能重复执行")
        }
        try meta.return_to.validate(meta.session_id)
        try Data("\(getpid())\n".utf8).write(to: job.file("supervisor.pid"), options: .withoutOverwriting)
        var sa = sigaction()
        sa.__sigaction_u.__sa_handler = supervisorNoopSignalHandler
        sigemptyset(&sa.sa_mask)
        sa.sa_flags = SA_RESTART
        sigaction(SIGTERM, &sa, nil)
        sigaction(SIGINT, &sa, nil)
        let sigQueue = DispatchQueue.global(qos: .userInitiated)
        let signalSources = [SIGTERM, SIGINT].map { sig -> DispatchSourceSignal in
            let source = DispatchSource.makeSignalSource(signal: sig, queue: sigQueue)
            source.setEventHandler {
                if !FileManager.default.fileExists(atPath: job.file("cancelled.json").path) {
                    try? AgentJob.writeJSON(["cancelled_at": Date().timeIntervalSince1970, "signal": sig], to: job.file("cancelled.json"))
                }
                terminateWorkerSubtree(job, waitForPid: false)
            }
            source.resume()
            return source
        }
        defer {
            signalSources.forEach { $0.cancel() }
            try? FileManager.default.removeItem(at: job.file("phase.json"))
        }
        let started = Date()
        if let remoteTarget = meta.target, !remoteTarget.isEmpty {
            do {
                try RemoteDispatch.superviseRemote(job, targetSpec: remoteTarget, tokenFile: meta.token_file)
            } catch {
                if !FileManager.default.fileExists(atPath: job.file("result.json").path) {
                    let failResult: [String: Any] = [
                        "job_id": meta.job_id,
                        "base_sha": meta.base_sha,
                        "branch": meta.branch,
                        "worktree": meta.worktree,
                        "target": remoteTarget,
                        "exit_code": -1,
                        "error": error.localizedDescription,
                        "elapsed_sec": (Date().timeIntervalSince(started) * 10).rounded() / 10,
                        "finished_at": Date().timeIntervalSince1970,
                    ]
                    try? Data("远端任务失败：\(error.localizedDescription)\n".utf8).write(to: job.file("last_message.txt"), options: .atomic)
                    try AgentJob.writeJSON(failResult, to: job.file("result.json"))
                    if meta.return_to != .wait {
                        try? job.deliver(manual: false, expectedSession: meta.session_id, expectedRoute: meta.return_to)
                    }
                } else {
                    FileHandle.standardError.write(Data("远端收尾警告：\(error.localizedDescription)\n".utf8))
                }
            }
            return
        }
        let globalDeadline: Date? = meta.timeout_sec.map { started.addingTimeInterval(Double($0)) }
        var result: [String: Any] = [
            "job_id": meta.job_id, "base_sha": meta.base_sha, "branch": meta.branch, "worktree": meta.worktree
        ]
        var timedOut = false
        var workerExit = -1
        do {
            let outcome = try runWorker(job, meta, deadline: globalDeadline)
            workerExit = outcome.exitCode
            result["exit_code"] = workerExit
            timedOut = outcome.timedOut
        } catch {
            result["exit_code"] = -1
            result["error"] = error.localizedDescription
            FileHandle.standardError.write(Data("Worker failed: \(error.localizedDescription)\n".utf8))
        }

        // 0-token supervisor verification gate + bounded warm-session auto-repair
        let fm = FileManager.default
        if let verifyCmd = meta.verify_command, !verifyCmd.isEmpty,
           workerExit == 0, !timedOut, !fm.fileExists(atPath: job.file("cancelled.json").path) {
            var repairAttempts = 0
            while true {
                try? AgentJob.writeJSON(
                    ["phase": "verifying", "attempt": repairAttempts, "updated_at": Date().timeIntervalSince1970],
                    to: job.file("phase.json")
                )
                let stepDeadline = Date().addingTimeInterval(Double(meta.verify_timeout_sec))
                let effectiveDeadline = globalDeadline.map { min($0, stepDeadline) } ?? stepDeadline
                let verifyOutcome: (exitCode: Int, timedOut: Bool)
                do {
                    verifyOutcome = try runVerifyCommand(job, meta, command: verifyCmd, deadline: effectiveDeadline)
                } catch {
                    verifyOutcome = (1, false)
                    try? Data("Verification failed to start: \(error.localizedDescription)\n".utf8)
                        .write(to: job.file("verify.log"), options: .atomic)
                }

                if fm.fileExists(atPath: job.file("cancelled.json").path) {
                    break
                }
                if verifyOutcome.timedOut, let globalDeadline, Date() >= globalDeadline {
                    timedOut = true
                    break
                }
                if verifyOutcome.exitCode == 0 {
                    result["verify_status"] = "passed"
                    result["verify_attempts"] = repairAttempts
                    result["verify_command"] = verifyCmd
                    break
                }

                var rawLog = (try? String(contentsOf: job.file("verify.log"), encoding: .utf8)) ?? ""
                if verifyOutcome.timedOut {
                    rawLog += "\n[verify command timed out after \(meta.verify_timeout_sec)s]\n"
                }
                let diagnostic = String(rawLog.suffix(3500))
                let isCancelledNow = fm.fileExists(atPath: job.file("cancelled.json").path)
                let isGlobalTimeoutNow = globalDeadline.map { Date() >= $0 } ?? false

                if repairAttempts >= meta.verify_retries || isCancelledNow || isGlobalTimeoutNow {
                    if isGlobalTimeoutNow {
                        timedOut = true
                        break
                    }
                    result["verify_status"] = "failed"
                    result["verify_attempts"] = repairAttempts
                    result["verify_command"] = verifyCmd
                    result["verify_exit_code"] = verifyOutcome.exitCode
                    result["verify_error"] = String(diagnostic.suffix(1200))
                    result["exit_code"] = (verifyOutcome.exitCode != 0 ? verifyOutcome.exitCode : 1)
                    let prevMsg = (try? String(contentsOf: job.file("last_message.txt"), encoding: .utf8)) ?? ""
                    let appended = prevMsg + "\n\n--- 验收未通过 (\(verifyCmd), exit \(verifyOutcome.exitCode)) ---\n\(diagnostic)"
                    try? Data(appended.utf8).write(to: job.file("last_message.txt"), options: .atomic)
                    break
                }

                repairAttempts += 1
                try? AgentJob.writeJSON(
                    ["phase": "repairing", "attempt": repairAttempts, "updated_at": Date().timeIntervalSince1970],
                    to: job.file("phase.json")
                )
                let repairPrompt = """
                自动验收命令未通过（第 \(repairAttempts) 次自愈修复）：
                命令：\(verifyCmd)
                退出码：\(verifyOutcome.exitCode)

                验收输出尾部：
                \(diagnostic)

                请直接定位并修复根因（不要绕过或削弱验收），确保再次运行上述命令返回退出码 0。完成后简要汇报修复内容。
                """
                let repairPromptURL = job.file("repair_prompt.txt")
                try? Data(repairPrompt.utf8).write(to: repairPromptURL, options: .atomic)
                let repairStdout = job.file("codex_stdout_repair_\(repairAttempts).log")
                let repairOutcome: (exitCode: Int, timedOut: Bool)
                do {
                    repairOutcome = try runWorker(
                        job,
                        meta,
                        deadline: globalDeadline,
                        promptFile: repairPromptURL,
                        stdoutFile: repairStdout,
                        repairAttempt: repairAttempts
                    )
                } catch {
                    repairOutcome = (-1, false)
                    result["error"] = error.localizedDescription
                }
                if fm.fileExists(atPath: job.file("cancelled.json").path) {
                    break
                }
                if repairOutcome.timedOut {
                    timedOut = true
                    break
                }
                if repairOutcome.exitCode != 0 {
                    result["verify_status"] = "failed"
                    result["verify_attempts"] = repairAttempts
                    result["verify_command"] = verifyCmd
                    result["verify_exit_code"] = verifyOutcome.exitCode
                    result["verify_error"] = String(diagnostic.suffix(1200))
                    result["exit_code"] = repairOutcome.exitCode
                    break
                }
            }
            try? fm.removeItem(at: job.file("phase.json"))
        }

        let cancelled = fm.fileExists(atPath: job.file("cancelled.json").path)
        if cancelled {
            result["exit_code"] = 130
            result["cancelled"] = true
            result.removeValue(forKey: "error")
            let existing = ((try? String(contentsOf: job.file("last_message.txt"), encoding: .utf8)) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if existing.isEmpty {
                try? Data("任务已手动停止。\n".utf8).write(to: job.file("last_message.txt"), options: .atomic)
            }
        } else if timedOut {
            let limit = meta.timeout_sec ?? 0
            try? AgentJob.writeJSON(
                ["timed_out_at": Date().timeIntervalSince1970, "timeout_sec": limit],
                to: job.file("timed_out.json")
            )
            terminateWorkerSubtree(job, waitForPid: false)
            result["exit_code"] = 124
            result["timed_out"] = true
            result.removeValue(forKey: "error")
            let existing = ((try? String(contentsOf: job.file("last_message.txt"), encoding: .utf8)) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if existing.isEmpty {
                try? Data("任务运行超过 \(limit)s 上限，已自动熔断停止。\n".utf8).write(to: job.file("last_message.txt"), options: .atomic)
            }
        }
        result["elapsed_sec"] = (Date().timeIntervalSince(started) * 10).rounded() / 10
        result["finished_at"] = Date().timeIntervalSince1970
        result["codex_notify_fired"] = FileManager.default.fileExists(atPath: job.file("codex_notify.json").path)
        func snapshot(_ path: String, _ base: String, _ prefix: String) {
            guard !base.isEmpty else { return }
            do {
                result[prefix + "head_sha"] = try git(path, "rev-parse", "HEAD")
                result[prefix + "git_status"] = try git(path, "status", "--short", "--branch")
                result[prefix + "commits"] = try git(path, "log", "--oneline", "\(base)..HEAD")
            } catch {
                result[prefix + "git_error"] = error.localizedDescription
                FileHandle.standardError.write(Data("\(error.localizedDescription)\n".utf8))
            }
        }
        snapshot(meta.primary_git_worktree, meta.base_sha, "")
        try AgentJob.writeJSON(result, to: job.file("result.json"))
        if meta.return_to != .wait && !cancelled {
            try job.deliver(manual: false, expectedSession: meta.session_id, expectedRoute: meta.return_to)
        }
    }
}
