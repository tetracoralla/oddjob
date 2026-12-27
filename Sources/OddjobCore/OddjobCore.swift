import Foundation
import os

public enum AgentSessionStatus: String, Sendable, Equatable {
    case running
    case stalled
    case notifying
    case callbackMissing
    case failed
    case cancelled
    case delivered

    public var isActiveOrNeedsAttention: Bool {
        switch self {
        case .running, .stalled, .notifying, .callbackMissing, .failed:
            return true
        case .delivered, .cancelled:
            return false
        }
    }

    public var needsAttention: Bool {
        self == .callbackMissing || self == .failed || self == .stalled
    }

    public var sortRank: Int {
        switch self {
        case .callbackMissing: return 0
        case .failed: return 1
        case .stalled: return 2
        case .notifying, .running: return 3
        case .delivered, .cancelled: return 4
        }
    }

    public var label: String {
        switch self {
        case .running: return "运转中"
        case .notifying: return "回调中"
        case .stalled: return "疑似停滞"
        case .callbackMissing: return "完工未通知"
        case .failed: return "异常退出"
        case .cancelled: return "已停止"
        case .delivered: return "已送达"
        }
    }
}

public struct AgentSessionItem: Identifiable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let pipeline: String?
    public let runner: String
    public let model: String?
    public let effort: String?
    public let workspaceName: String
    public let worktreePath: String
    public let worktreeName: String
    public let branch: String?
    public let pid: Int32?
    public let status: AgentSessionStatus
    public let exitCode: Int?
    public let callbackDelivered: Bool
    public let returnRoute: ReturnRoute?
    public let receipt: JobReceipt
    public let elapsedSeconds: Int
    public let elapsedDisplay: String
    public internal(set) var lastActivitySeconds: Int?
    public let activeChildCommand: String?
    public let commitDelta: Int?
    public let cpuPercent: Double
    public let memoryMB: Double
    public let sessionId: String?
    public let jobDir: String?
    public let summarySnippet: String?
    public let sortTimestamp: Double
    public let timedOut: Bool
    public let verifyStatus: String?
    public let verifyAttempts: Int

    public init(
        id: String,
        title: String,
        pipeline: String?,
        runner: String,
        model: String?,
        worktreePath: String,
        worktreeName: String,
        branch: String?,
        pid: Int32?,
        status: AgentSessionStatus,
        exitCode: Int?,
        callbackDelivered: Bool,
        returnRoute: ReturnRoute? = nil,
        receipt: JobReceipt = .pending,
        elapsedSeconds: Int,
        elapsedDisplay: String,
        lastActivitySeconds: Int?,
        activeChildCommand: String?,
        commitDelta: Int?,
        cpuPercent: Double,
        memoryMB: Double,
        sessionId: String?,
        jobDir: String?,
        summarySnippet: String?,
        sortTimestamp: Double,
        timedOut: Bool = false,
        verifyStatus: String? = nil,
        verifyAttempts: Int = 0,
        effort: String? = nil,
        workspaceName: String? = nil
    ) {
        self.id = id
        self.title = title
        self.pipeline = pipeline
        self.runner = runner
        self.model = model
        let trimmedEffort = effort?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.effort = (trimmedEffort?.isEmpty == false) ? trimmedEffort : nil
        let trimmedWorkspace = workspaceName?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.workspaceName = (trimmedWorkspace?.isEmpty == false)
            ? trimmedWorkspace!
            : OddjobCollector.resolveWorkspaceName(repoPath: nil, worktreePath: worktreePath)
        self.worktreePath = worktreePath
        self.worktreeName = worktreeName
        self.branch = branch
        self.pid = pid
        self.status = status
        self.exitCode = exitCode
        self.callbackDelivered = callbackDelivered
        self.returnRoute = returnRoute
        self.receipt = receipt
        self.elapsedSeconds = elapsedSeconds
        self.elapsedDisplay = elapsedDisplay
        self.lastActivitySeconds = lastActivitySeconds
        self.activeChildCommand = activeChildCommand
        self.commitDelta = commitDelta
        self.cpuPercent = cpuPercent
        self.memoryMB = memoryMB
        self.sessionId = sessionId
        self.jobDir = jobDir
        self.summarySnippet = summarySnippet
        self.sortTimestamp = sortTimestamp
        self.timedOut = timedOut
        self.verifyStatus = verifyStatus
        self.verifyAttempts = verifyAttempts
    }

    public func isRecentlyDelivered(now: TimeInterval, window: TimeInterval = 600) -> Bool {
        let age = now - sortTimestamp
        return status == .delivered && age >= 0 && age <= window
    }

    public var canRetry: Bool {
        (status == .callbackMissing || status == .failed) && receipt == .pending &&
            returnRoute != .wait && returnRoute != .antigravity &&
            sessionId?.isEmpty == false && jobDir != nil && exitCode != nil
    }

    public var statusLabel: String {
        if status == .callbackMissing {
            if receipt == .queued { return "已排队" }
            if receipt == .uncertain { return "待确认" }
            if returnRoute == .wait { return "待领取" }
        }
        if status == .failed && timedOut { return "超时熔断" }
        if status == .delivered && receipt == .collected { return "已返回" }
        return status.label
    }

    public var executor: String {
        if let worker = Worker(rawValue: runner) { return worker.name }
        switch runner {
        case "claude": return "Claude Code"
        default: return runner
        }
    }

    public var engineDisplay: String {
        if let model, !model.isEmpty {
            return "\(executor) · \(model)"
        }
        return executor
    }

    public var activityDisplay: String {
        var parts: [String] = []
        if let child = activeChildCommand, !child.isEmpty {
            parts.append("子进程 \(child)")
        } else if (status == .running || status == .stalled), verifyStatus == "verifying" {
            parts.append("验收检查中")
        } else if (status == .running || status == .stalled), verifyStatus == "repairing" {
            parts.append("自愈修复中")
        } else if status == .running || status == .stalled {
            if let sec = lastActivitySeconds {
                parts.append("\(Self.compactAge(sec))前有输出")
            } else {
                parts.append("未见活跃子进程")
            }
        } else if status == .notifying {
            parts.append("进程已结束，正在通知主会话")
        } else if receipt == .queued {
            parts.append("Codex 已排队 · 恢复未确认")
        } else if receipt == .uncertain {
            parts.append(returnRoute == .antigravity ? "Antigravity 未确认接收" : "Codex 入队未确认 · 已停发")
        } else if returnRoute == .wait && status == .callbackMissing {
            parts.append("等待原会话领取结果")
        } else if status == .callbackMissing {
            parts.append("进程已结束 · 唤醒未送达")
        } else if status == .failed {
            if jobDir == nil {
                parts.append("任务记录无法读取")
            } else if timedOut {
                parts.append("运行超时已自动熔断")
            } else if let code = exitCode {
                parts.append("退出码 \(code)")
            } else {
                parts.append("进程意外中断")
            }
        } else if status == .cancelled {
            parts.append("已手动停止")
        } else if status == .delivered {
            if receipt == .collected {
                parts.append("结果已返回等待命令")
            } else if !callbackDelivered {
                parts.append("已处理，未确认回调")
            } else if let sec = lastActivitySeconds {
                parts.append("\(Self.compactAge(sec))前已回调")
            } else {
                parts.append("已回调主会话")
            }
        }
        if let commits = commitDelta, commits > 0 {
            parts.append("+\(commits) 提交")
        }
        return parts.joined(separator: " · ")
    }

    public static func compactAge(_ seconds: Int) -> String {
        let s = max(0, seconds)
        if s < 60 { return "\(s)s" }
        if s < 3600 { return "\(s / 60)m" }
        return "\(s / 3600)h\((s % 3600) / 60)m"
    }

    public static func formatDuration(_ seconds: Int) -> String {
        let s = max(0, seconds)
        let h = s / 3600
        let m = (s % 3600) / 60
        let rem = s % 60
        if h > 0 {
            return String(format: "%02d:%02d:%02d", h, m, rem)
        }
        return String(format: "%02d:%02d", m, rem)
    }
}

public struct OSProcessEntry: Sendable {
    public let pid: Int32
    public let ppid: Int32
    public let cpuPercent: Double
    public let rssKB: Int
    public let elapsedSeconds: Int
    public let elapsedRaw: String
    public let command: String

    public init(
        pid: Int32,
        ppid: Int32,
        cpuPercent: Double,
        rssKB: Int,
        elapsedSeconds: Int,
        elapsedRaw: String,
        command: String
    ) {
        self.pid = pid
        self.ppid = ppid
        self.cpuPercent = cpuPercent
        self.rssKB = rssKB
        self.elapsedSeconds = elapsedSeconds
        self.elapsedRaw = elapsedRaw
        self.command = command
    }
}

public struct CollectorConfig: Sendable {
    public var runsDirs: [URL]
    public var registryDirs: [URL]
    public var stalledThresholdSeconds: Int
    public var includeSystemProcesses: Bool
    public var clientConfigHome: URL?

    public init(
        runsDirs: [URL]? = nil,
        registryDirs: [URL]? = nil,
        stalledThresholdSeconds: Int = 900,
        includeSystemProcesses: Bool = true,
        clientConfigHome: URL? = nil
    ) {
        self.runsDirs = runsDirs ?? [AgentJob.runs]
        self.registryDirs = registryDirs ?? [AgentJob.registry]
        self.stalledThresholdSeconds = stalledThresholdSeconds
        self.includeSystemProcesses = includeSystemProcesses
        self.clientConfigHome = clientConfigHome ?? (includeSystemProcesses ? AgentJob.home : nil)
    }

    public static var watchedDirectories: [URL] {
        [
            AgentJob.runs,
            AgentJob.registry,
        ]
    }
}

public struct AgentJobDetail: Sendable, Equatable {
    public let fullMessage: String?
    public let stderrTail: String?
    public let commits: [String]
    public let headSha: String?
    public let finishedAt: Date?

    public init(fullMessage: String?, stderrTail: String?, commits: [String], headSha: String?, finishedAt: Date?) {
        self.fullMessage = fullMessage
        self.stderrTail = stderrTail
        self.commits = commits
        self.headSha = headSha
        self.finishedAt = finishedAt
    }
}

public final class OddjobCollector: @unchecked Sendable {
    struct CachedTerminalJob {
        let dirMtime: Double?
        let callbackLogMtime: Double?
        let ackExists: Bool
        let latestTouch: Double?
        let item: AgentSessionItem
    }

    private let lock = NSLock()
    private var cwdCache: [Int32: String] = [:]
    private var finishedCommitCache: [String: Int] = [:]
    private var terminalJobCache: [String: CachedTerminalJob] = [:]
    private var rawBranchCache: [Int32: (branch: String?, cachedAt: Double)] = [:]
    private var clientDefaultsCache: [String: (model: String?, effort: String?, cachedAt: Double)] = [:]
    private var lastPruneTimestamp: Double = 0

    public init() {}

    public func collect(
        config: CollectorConfig = CollectorConfig(),
        overrideProcesses: [OSProcessEntry]? = nil,
        now: Date = Date()
    ) throws -> [AgentSessionItem] {
        try collect(
            config: config,
            overrideProcesses: overrideProcesses,
            now: now,
            processFetcher: Self.fetchProcesses
        )
    }

    package func collect(
        config: CollectorConfig = CollectorConfig(),
        overrideProcesses: [OSProcessEntry]? = nil,
        now: Date = Date(),
        processFetcher: () throws -> [OSProcessEntry]
    ) throws -> [AgentSessionItem] {
        lock.lock()
        let nowTs = now.timeIntervalSince1970
        let shouldPrune = nowTs - lastPruneTimestamp >= 3600
        if shouldPrune { lastPruneTimestamp = nowTs }
        lock.unlock()
        if shouldPrune { _ = Self.pruneExpiredRuns(config: config, now: now) }

        let jobDirs = Self.discoverJobDirectories(config: config)
        let procs: [OSProcessEntry]
        var psFailed = false
        if let overrideProcesses {
            procs = overrideProcesses
        } else if config.includeSystemProcesses {
            do {
                procs = try processFetcher()
            } catch {
                if jobDirs.isEmpty {
                    throw error
                }
                procs = []
                psFailed = true
            }
        } else {
            procs = []
        }

        var byPid: [Int32: OSProcessEntry] = [:]
        var childrenMap: [Int32: [Int32]] = [:]
        for p in procs {
            byPid[p.pid] = p
            childrenMap[p.ppid, default: []].append(p.pid)
        }

        var claimedPids = Set<Int32>()
        var items: [AgentSessionItem] = []

        for jobDir in jobDirs {
            do {
                items.append(try inspectJobDirectory(
                    jobDir, byPid: byPid, childrenMap: childrenMap, claimedPids: &claimedPids,
                    stalledThreshold: config.stalledThresholdSeconds, now: now, psFailed: psFailed,
                    clientConfigHome: config.clientConfigHome
                ))
            } catch {
                // A broken record must not hide other jobs or offer a retry to an unknown session.
                items.append(AgentSessionItem(
                    id: "job-\(jobDir.path)", title: jobDir.lastPathComponent, pipeline: nil,
                    runner: "—", model: nil, worktreePath: jobDir.path, worktreeName: jobDir.lastPathComponent,
                    branch: nil, pid: nil, status: .failed, exitCode: nil, callbackDelivered: false,
                    elapsedSeconds: 0, elapsedDisplay: "—", lastActivitySeconds: nil, activeChildCommand: nil,
                    commitDelta: nil, cpuPercent: 0, memoryMB: 0, sessionId: nil, jobDir: nil,
                    summarySnippet: error.localizedDescription, sortTimestamp: 0
                ))
            }
        }

        for p in procs {
            if claimedPids.contains(p.pid) { continue }
            guard let parsed = Self.classifyRawAgentCommand(p.command) else { continue }
            // Skip if parent is also a matched CLI wrapper (e.g. caffeinate or subshell) already claimed
            let subtree = Self.collectSubtree(rootPid: p.pid, byPid: byPid, childrenMap: childrenMap)
            for sp in subtree { claimedPids.insert(sp.pid) }

            let totalCPU = subtree.reduce(0.0) { $0 + $1.cpuPercent }
            let totalRSSMB = Double(subtree.reduce(0) { $0 + $1.rssKB }) / 1024.0
            let childCmd = Self.pickActiveChildLabel(rootPid: p.pid, subtree: subtree)

            let cwd = parsed.explicitCwd ?? resolveProcessCwd(pid: p.pid) ?? ""
            let wtName = cwd.isEmpty ? "PID \(p.pid)" : URL(fileURLWithPath: cwd).lastPathComponent
            let branch = cwd.isEmpty ? nil : resolveRawBranch(pid: p.pid, cwd: cwd, now: now)
            let defaults = (parsed.model != nil && parsed.effort != nil)
                ? (model: nil as String?, effort: nil as String?)
                : resolveCachedClientDefaults(runner: parsed.runner, clientConfigHome: config.clientConfigHome, now: now)

            items.append(
                AgentSessionItem(
                    id: "proc-\(p.pid)",
                    title: parsed.title ?? wtName,
                    pipeline: "终端直启",
                    runner: parsed.runner,
                    model: parsed.model ?? defaults.model,
                    worktreePath: cwd,
                    worktreeName: wtName,
                    branch: branch,
                    pid: p.pid,
                    status: .running,
                    exitCode: nil,
                    callbackDelivered: false,
                    elapsedSeconds: p.elapsedSeconds,
                    elapsedDisplay: AgentSessionItem.formatDuration(p.elapsedSeconds),
                    lastActivitySeconds: nil,
                    activeChildCommand: childCmd,
                    commitDelta: nil,
                    cpuPercent: totalCPU,
                    memoryMB: totalRSSMB,
                    sessionId: nil,
                    jobDir: nil,
                    summarySnippet: nil,
                    sortTimestamp: now.timeIntervalSince1970 - Double(p.elapsedSeconds),
                    effort: parsed.effort ?? defaults.effort,
                    workspaceName: Self.resolveWorkspaceName(repoPath: nil, worktreePath: cwd)
                )
            )
        }

        return items.sorted { a, b in
            if a.status.sortRank != b.status.sortRank {
                return a.status.sortRank < b.status.sortRank
            }
            return a.sortTimestamp > b.sortTimestamp
        }
    }

    // MARK: - Job Directory Inspection

    package func job(at dir: URL) throws -> AgentSessionItem {
        let procs = try Self.fetchProcesses()
        var claimed = Set<Int32>()
        let cfg = CollectorConfig()
        return try inspectJobDirectory(
            dir, byPid: Dictionary(procs.map { ($0.pid, $0) }, uniquingKeysWith: { _, last in last }),
            childrenMap: Dictionary(grouping: procs, by: \.ppid).mapValues { $0.map(\.pid) },
            claimedPids: &claimed, stalledThreshold: cfg.stalledThresholdSeconds, now: Date(),
            clientConfigHome: cfg.clientConfigHome
        )
    }

    private func inspectJobDirectory(
        _ jobDir: URL,
        byPid: [Int32: OSProcessEntry],
        childrenMap: [Int32: [Int32]],
        claimedPids: inout Set<Int32>,
        stalledThreshold: Int,
        now: Date,
        psFailed: Bool = false,
        clientConfigHome: URL? = nil
    ) throws -> AgentSessionItem {
        let fm = FileManager.default
        let job = AgentJob(jobDir.path)
        let cacheKey = job.dir.path
        let dirMtime = Self.fileMtime(jobDir)
        let callbackLogMtime = Self.fileMtime(job.file("callback.log"))
        let ackExists = fm.fileExists(atPath: job.file(".oddjob.ack").path)

        lock.lock()
        let cached = terminalJobCache[cacheKey]
        lock.unlock()
        if let cached, cached.dirMtime == dirMtime, cached.callbackLogMtime == callbackLogMtime,
           cached.ackExists == ackExists {
            var copy = cached.item
            copy.lastActivitySeconds = cached.latestTouch.map { max(0, Int(now.timeIntervalSince1970 - $0)) }
            return copy
        }

        let metaURL = job.file("meta.json")
        let meta = try job.read("meta.json")
        let jobId = (meta["job_id"] as? String) ?? jobDir.lastPathComponent
        let runner = (meta["runner"] as? String) ?? "codex"
        let rawModel = (meta["model"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let explicitModel = (rawModel?.isEmpty == false) ? rawModel : nil
        let rawEffort = (meta["effort"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let explicitEffort = (rawEffort?.isEmpty == false) ? rawEffort : nil
        let defaults = (explicitModel != nil && explicitEffort != nil)
            ? (model: nil as String?, effort: nil as String?)
            : resolveCachedClientDefaults(runner: runner, clientConfigHome: clientConfigHome, now: now)
        let model = explicitModel ?? defaults.model
        let effort = explicitEffort ?? defaults.effort
        let worktree = (meta["worktree"] as? String) ?? ""
        let repo = (meta["repo"] as? String) ?? ""
        let skipGit = (meta["skip_git_repo_check"] as? Bool) ?? false
        let wtName = worktree.isEmpty ? jobId : URL(fileURLWithPath: worktree).lastPathComponent
        let wsName = Self.resolveWorkspaceName(repoPath: repo, worktreePath: worktree)
        let branch = meta["branch"] as? String
        let baseSha = meta["base_sha"] as? String
        let sessionId = meta["session_id"] as? String
        let route = try ReturnRoute.from(meta)
        let startedAt = (meta["started_at"] as? Double) ?? (Self.fileMtime(metaURL) ?? now.timeIntervalSince1970)
        let pipelineName = Self.inferPipelineName(jobDir: jobDir, meta: meta)

        let resultDict = fm.fileExists(atPath: job.file("result.json").path) ? try job.read("result.json") : nil
        let receipt = try JobReceipt.read(job.callbackLog(), route: route)
        let returned = receipt == .delivered || receipt == .collected
        let sending = job.isSending
        let workerPid = Self.readPidFile(job.file("codex.pid"))
        let supPid = Self.readPidFile(job.file("supervisor.pid"))

        // A final result wins over stale PID files, even if macOS has reused a PID.
        var subtree: [OSProcessEntry] = []
        var rootAlivePid: Int32?
        if resultDict == nil {
            let worker = workerPid.flatMap { byPid[$0] }
            let supervisor = supPid.flatMap { byPid[$0] }
            // Only descendants of the executor describe its activity. Its supervisor is a parent.
            if let root = worker ?? supervisor {
                rootAlivePid = root.pid
                subtree = Self.collectSubtree(rootPid: root.pid, byPid: byPid, childrenMap: childrenMap)
                for p in subtree { claimedPids.insert(p.pid) }
            } else if psFailed {
                // When ps fails transiently, fall back to direct signal/flock liveness probes.
                let liveCandidate = [workerPid, supPid].compactMap { $0 }.first { pid in
                    pid > 1 && (kill(pid, 0) == 0 || errno == EPERM)
                }
                if let liveCandidate {
                    rootAlivePid = liveCandidate
                } else {
                    let fd = open(job.file("supervisor.log").path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                    if fd >= 0 {
                        defer { close(fd) }
                        if flock(fd, LOCK_SH | LOCK_NB) != 0 && errno == EWOULDBLOCK {
                            rootAlivePid = supPid ?? workerPid ?? 0
                        }
                    }
                }
            }
        }

        let latestTouch = Self.latestJobTouchTimestamp(jobDir: jobDir, worktree: worktree, isRunning: rootAlivePid != nil)
        let lastActSec = latestTouch.map { max(0, Int(now.timeIntervalSince1970 - $0)) }

        let exitCode = resultDict?["exit_code"] as? Int
        let finishedAt = (resultDict?["finished_at"] as? Double) ?? latestTouch ?? now.timeIntervalSince1970
        let elapsed = resultDict?["elapsed_sec"] as? Double ?? (finishedAt - startedAt)
        guard [startedAt, finishedAt, elapsed].allSatisfy({ abs($0) < Double(Int.max / 2) }) else {
            throw WatchError("任务时间无效：\(jobId)")
        }

        let timedOut = (resultDict?["timed_out"] as? Bool == true) ||
            (rootAlivePid == nil && fm.fileExists(atPath: job.file("timed_out.json").path))
        let jobCancelled = (resultDict?["cancelled"] as? Bool == true) ||
            (rootAlivePid != nil && fm.fileExists(atPath: job.file("cancelled.json").path))
        let worktreeReclaimed: Bool = {
            guard rootAlivePid == nil, !sending, !skipGit, !worktree.isEmpty, !repo.isEmpty else {
                return false
            }
            let wtPath = URL(fileURLWithPath: worktree).standardizedFileURL.resolvingSymlinksInPath().path
            let repoPath = URL(fileURLWithPath: repo).standardizedFileURL.resolvingSymlinksInPath().path
            return wtPath != repoPath && fm.fileExists(atPath: repoPath) && !fm.fileExists(atPath: wtPath)
        }()
        let status: AgentSessionStatus
        if jobCancelled {
            status = .cancelled
        } else if let rootAlivePid {
            let childCmd = Self.pickActiveChildLabel(rootPid: rootAlivePid, subtree: subtree)
            if childCmd != nil || (lastActSec ?? 0) < stalledThreshold {
                status = .running
            } else {
                status = .stalled
            }
        } else if ackExists || worktreeReclaimed {
            status = .delivered
        } else if let resultDict {
            guard let code = resultDict["exit_code"] as? Int, resultDict["job_id"] as? String == jobId else {
                throw WatchError("任务结果损坏：\(jobId)")
            }
            if !returned && sending {
                status = .notifying
            } else if !returned {
                status = (code == 0) ? .callbackMissing : .failed
            } else if code != 0 && (now.timeIntervalSince1970 - finishedAt) < 1800 {
                status = .failed
            } else {
                status = .delivered
            }
        } else {
            // Neither alive nor wrote result.json -> supervisor/worker died unexpectedly
            status = (now.timeIntervalSince1970 - startedAt) < 86400 ? .failed : .delivered
        }

        let elapsedSec: Int
        if rootAlivePid != nil {
            elapsedSec = max(0, Int(now.timeIntervalSince1970 - startedAt))
        } else {
            elapsedSec = max(0, Int(elapsed.rounded()))
        }

        let totalCPU = subtree.reduce(0.0) { $0 + $1.cpuPercent }
        let totalRSSMB = Double(subtree.reduce(0) { $0 + $1.rssKB }) / 1024.0
        let childCmd = rootAlivePid.flatMap { Self.pickActiveChildLabel(rootPid: $0, subtree: subtree) }

        let commitDelta = resolveCommitDelta(
            jobKey: jobDir.path,
            worktree: meta["primary_git_worktree"] as? String ?? worktree,
            baseSha: baseSha,
            resultDict: resultDict,
            isRunning: rootAlivePid != nil
        )

        let lastMsgURL = jobDir.appendingPathComponent("last_message.txt")
        let snippet = ((try? String(contentsOf: lastMsgURL, encoding: .utf8)) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let phaseDict: [String: Any]? = (rootAlivePid != nil && fm.fileExists(atPath: job.file("phase.json").path))
            ? (try? job.read("phase.json"))
            : nil
        let verifyStatus: String? = (resultDict?["verify_status"] as? String) ?? (phaseDict?["phase"] as? String)
        let verifyAttempts: Int = (resultDict?["verify_attempts"] as? Int) ?? (phaseDict?["attempt"] as? Int) ?? 0

        let item = AgentSessionItem(
            id: "job-\(jobDir.path)",
            title: jobId,
            pipeline: pipelineName,
            runner: runner,
            model: model,
            worktreePath: worktree,
            worktreeName: wtName,
            branch: branch,
            pid: rootAlivePid,
            status: status,
            exitCode: exitCode,
            callbackDelivered: receipt == .delivered,
            returnRoute: route, receipt: receipt,
            elapsedSeconds: elapsedSec,
            elapsedDisplay: AgentSessionItem.formatDuration(elapsedSec),
            lastActivitySeconds: lastActSec,
            activeChildCommand: childCmd,
            commitDelta: commitDelta,
            cpuPercent: totalCPU,
            memoryMB: totalRSSMB,
            sessionId: sessionId,
            jobDir: jobDir.path,
            summarySnippet: snippet.isEmpty ? nil : String(snippet.prefix(1200)),
            sortTimestamp: rootAlivePid != nil ? startedAt : finishedAt,
            timedOut: timedOut,
            verifyStatus: verifyStatus,
            verifyAttempts: verifyAttempts,
            effort: effort,
            workspaceName: wsName
        )
        lock.lock()
        if rootAlivePid == nil && !sending && (status == .delivered || status == .cancelled) {
            terminalJobCache[cacheKey] = CachedTerminalJob(
                dirMtime: dirMtime, callbackLogMtime: callbackLogMtime, ackExists: ackExists,
                latestTouch: latestTouch, item: item
            )
        } else {
            terminalJobCache.removeValue(forKey: cacheKey)
        }
        lock.unlock()
        return item
    }

    private func resolveRawBranch(pid: Int32, cwd: String, now: Date) -> String? {
        let ts = now.timeIntervalSince1970
        lock.lock()
        if let entry = rawBranchCache[pid], ts - entry.cachedAt < 15 {
            lock.unlock()
            return entry.branch
        }
        lock.unlock()
        let branch = Self.gitOutput(cwd: cwd, args: ["rev-parse", "--abbrev-ref", "HEAD"])
        lock.lock()
        rawBranchCache[pid] = (branch, ts)
        lock.unlock()
        return branch
    }

    public func loadJobDetail(for item: AgentSessionItem) -> AgentJobDetail {
        guard let jobDir = item.jobDir else {
            return AgentJobDetail(fullMessage: nil, stderrTail: nil, commits: [], headSha: nil, finishedAt: nil)
        }
        let job = AgentJob(jobDir)
        var fullMessage: String?
        var stderrTail: String?
        var commits: [String] = []
        var headSha: String?
        var finishedAt: Date?

        if let raw = try? String(contentsOf: job.file("last_message.txt"), encoding: .utf8), !raw.isEmpty {
            fullMessage = String(raw.prefix(12000))
        }
        if let rawErr = try? String(contentsOf: job.file("codex_stderr.log"), encoding: .utf8) {
            let tail = String(rawErr.suffix(4000))
            if !tail.isEmpty { stderrTail = tail }
        }
        if let result = try? job.read("result.json") {
            if let list = result["commits"] as? [String] {
                commits = list.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            } else if let text = result["commits"] as? String {
                commits = text.split(whereSeparator: \.isNewline)
                    .map { String($0).trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty }
            }
            headSha = result["head_sha"] as? String
            if let ts = result["finished_at"] as? Double {
                finishedAt = Date(timeIntervalSince1970: ts)
            }
        }
        if commits.isEmpty,
           let meta = try? job.read("meta.json"),
           let baseSha = meta["base_sha"] as? String, !baseSha.isEmpty {
            let gitDir = (meta["primary_git_worktree"] as? String) ?? (meta["worktree"] as? String) ?? ""
            if !gitDir.isEmpty, FileManager.default.fileExists(atPath: gitDir),
               let out = Self.gitOutput(cwd: gitDir, args: ["log", "--oneline", "-n", "6", "\(baseSha)..HEAD"]) {
                commits = out.split(whereSeparator: \.isNewline)
                    .map { String($0).trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty }
            }
        }
        return AgentJobDetail(
            fullMessage: fullMessage, stderrTail: stderrTail, commits: commits,
            headSha: headSha, finishedAt: finishedAt
        )
    }

    public static func pruneExpiredRuns(
        config: CollectorConfig = CollectorConfig(),
        now: Date = Date(),
        retentionSeconds: TimeInterval = 14 * 86400
    ) -> Int {
        let fm = FileManager.default
        var pruned = 0
        for runsDir in config.runsDirs {
            guard let children = try? fm.contentsOfDirectory(at: runsDir, includingPropertiesForKeys: [.isDirectoryKey]) else {
                continue
            }
            for jobDir in children {
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: jobDir.path, isDirectory: &isDir), isDir.boolValue else { continue }
                let resultURL = jobDir.appendingPathComponent("result.json")
                guard fm.fileExists(atPath: resultURL.path) else { continue }

                let result = (try? JSONSerialization.jsonObject(with: Data(contentsOf: resultURL))) as? [String: Any]
                guard let finishedAt = (result?["finished_at"] as? Double) ?? Self.fileMtime(resultURL),
                      now.timeIntervalSince1970 - finishedAt > retentionSeconds else {
                    continue
                }

                var unavailable = false
                for name in ["supervisor.log", "callback.log"] {
                    let logURL = jobDir.appendingPathComponent(name)
                    guard fm.fileExists(atPath: logURL.path) else { continue }
                    let fd = open(logURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                    guard fd >= 0 else { unavailable = true; break }
                    let rc = flock(fd, LOCK_SH | LOCK_NB)
                    close(fd)
                    if rc != 0 { unavailable = true; break }
                }
                if unavailable { continue }

                if let metaData = try? Data(contentsOf: jobDir.appendingPathComponent("meta.json")),
                   let meta = (try? JSONSerialization.jsonObject(with: metaData)) as? [String: Any],
                   let wt = meta["worktree"] as? String, let repo = meta["repo"] as? String,
                   !wt.isEmpty, wt != repo, fm.fileExists(atPath: wt) {
                    continue
                }

                let canonicalJob = jobDir.standardizedFileURL.resolvingSymlinksInPath().path
                do {
                    try fm.removeItem(at: jobDir)
                } catch {
                    continue
                }
                pruned += 1
                for regDir in config.registryDirs {
                    guard let files = try? fm.contentsOfDirectory(at: regDir, includingPropertiesForKeys: nil) else { continue }
                    for file in files where file.pathExtension == "json" {
                        guard let data = try? Data(contentsOf: file),
                              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                              let jd = obj["job_dir"] as? String else { continue }
                        if URL(fileURLWithPath: jd).standardizedFileURL.resolvingSymlinksInPath().path == canonicalJob {
                            try? fm.removeItem(at: file)
                        }
                    }
                }
            }
        }
        return pruned
    }

    // MARK: - Actions (Retry Wakeup & Acknowledge)

    public static func acknowledge(jobDir: String) throws {
        let ackURL = URL(fileURLWithPath: jobDir).appendingPathComponent(".oddjob.ack")
        try Data("\(Date().timeIntervalSince1970)\n".utf8).write(to: ackURL, options: .atomic)
    }

    public static func wakeupSummaryText(for item: AgentSessionItem) -> String {
        var lines = [
            "[AGENT-HOOK-WAKEUP]",
            "runner: \(item.runner)",
            "job_id: \(item.title)",
            "worktree: \(item.worktreePath)",
            "branch: \(item.branch ?? "HEAD")",
            "exit_code: \(item.exitCode.map(String.init) ?? "unknown")",
        ]
        if let jobDir = item.jobDir {
            lines.append("job_dir: \(jobDir)")
        }
        if let snippet = item.summarySnippet, !snippet.isEmpty {
            lines.append("\n--- Final Message ---\n\(snippet)")
        }
        return lines.joined(separator: "\n")
    }

    public static func retryWakeup(for item: AgentSessionItem) -> Result<Void, Error> {
        Result {
            guard item.canRetry, let path = item.jobDir, let session = item.sessionId else {
                throw WatchError("该任务无需补发或缺少回调信息")
            }
            try AgentJob(path).retry(expectedSession: session, expectedRoute: item.returnRoute)
        }
    }

    // MARK: - Read-Only Client Default Model Resolution

    private static func sanitizeDefaultModel(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              trimmed.wholeMatch(of: /[A-Za-z0-9._:\/#-]+/) != nil else {
            return nil
        }
        return trimmed
    }

    private static func sanitizeDefaultEffort(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              trimmed.wholeMatch(of: /[A-Za-z0-9_-]+/) != nil else {
            return nil
        }
        return trimmed
    }

    private static func parseRootTomlStrings(at url: URL) -> [String: String] {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return [:] }
        var result: [String: String] = [:]
        for rawLine in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("[") { break }
            guard let eqIdx = line.firstIndex(of: "=") else { continue }
            let key = line[..<eqIdx].trimmingCharacters(in: .whitespaces)
            let rhs = line[line.index(after: eqIdx)...].trimmingCharacters(in: .whitespaces)
            guard !key.isEmpty, let quote = rhs.first, quote == "\"" || quote == "'" else { continue }
            var value = ""
            var escaped = false
            var closed = false
            var idx = rhs.index(after: rhs.startIndex)
            while idx < rhs.endIndex {
                let ch = rhs[idx]
                if escaped {
                    value.append(ch)
                    escaped = false
                } else if quote == "\"" && ch == "\\" {
                    escaped = true
                } else if ch == quote {
                    closed = true
                    idx = rhs.index(after: idx)
                    break
                } else {
                    value.append(ch)
                }
                idx = rhs.index(after: idx)
            }
            guard closed else { continue }
            let trailing = rhs[idx...].trimmingCharacters(in: .whitespaces)
            if trailing.isEmpty || trailing.hasPrefix("#") {
                result[key] = value
            }
        }
        return result
    }

    public static func resolveClientDefaults(
        runner: String,
        home: URL,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> (model: String?, effort: String?) {
        switch runner {
        case "codex":
            let dir: URL
            if let custom = environment["CODEX_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
                dir = URL(fileURLWithPath: (custom as NSString).expandingTildeInPath, isDirectory: true)
            } else {
                dir = home.appendingPathComponent(".codex", isDirectory: true)
            }
            let toml = parseRootTomlStrings(at: dir.appendingPathComponent("config.toml"))
            return (sanitizeDefaultModel(toml["model"]), sanitizeDefaultEffort(toml["model_reasoning_effort"]))
        case "claude":
            let dir: URL
            if let custom = environment["CLAUDE_CONFIG_DIR"]?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
                dir = URL(fileURLWithPath: (custom as NSString).expandingTildeInPath, isDirectory: true)
            } else {
                dir = home.appendingPathComponent(".claude", isDirectory: true)
            }
            guard let data = try? Data(contentsOf: dir.appendingPathComponent("settings.json")),
                  let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                return (nil, nil)
            }
            return (sanitizeDefaultModel(dict["model"] as? String), sanitizeDefaultEffort(dict["effortLevel"] as? String))
        case "kimi":
            let fm = FileManager.default
            let primary = home.appendingPathComponent(".kimi-code/config.toml")
            let fallback = home.appendingPathComponent(".kimi/config.toml")
            let file = fm.fileExists(atPath: primary.path) ? primary : fallback
            let toml = parseRootTomlStrings(at: file)
            return (sanitizeDefaultModel(toml["default_model"]), nil)
        default:
            return (nil, nil)
        }
    }

    private func resolveCachedClientDefaults(
        runner: String,
        clientConfigHome: URL?,
        now: Date
    ) -> (model: String?, effort: String?) {
        guard let home = clientConfigHome else { return (nil, nil) }
        guard runner == "codex" || runner == "claude" || runner == "kimi" else { return (nil, nil) }
        let ts = now.timeIntervalSince1970
        let cacheKey = "\(home.standardizedFileURL.path)|\(runner)"
        lock.lock()
        if let entry = clientDefaultsCache[cacheKey], ts - entry.cachedAt < 10 {
            lock.unlock()
            return (entry.model, entry.effort)
        }
        lock.unlock()
        let useEnv = home.standardizedFileURL.resolvingSymlinksInPath().path ==
            AgentJob.home.standardizedFileURL.resolvingSymlinksInPath().path
        let resolved = Self.resolveClientDefaults(
            runner: runner,
            home: home,
            environment: useEnv ? ProcessInfo.processInfo.environment : [:]
        )
        lock.lock()
        clientDefaultsCache[cacheKey] = (resolved.model, resolved.effort, ts)
        lock.unlock()
        return resolved
    }

    // MARK: - Discovery & Process Helpers

    public static func discoverJobDirectories(config: CollectorConfig) -> [URL] {
        let fm = FileManager.default
        var seen = Set<String>()
        var out: [URL] = []

        func addDir(_ url: URL) {
            let canonical = url.standardizedFileURL.resolvingSymlinksInPath().path
            guard fm.fileExists(atPath: canonical + "/meta.json") else { return }
            if seen.insert(canonical).inserted {
                out.append(URL(fileURLWithPath: canonical, isDirectory: true))
            }
        }

        for regDir in config.registryDirs {
            guard let files = try? fm.contentsOfDirectory(at: regDir, includingPropertiesForKeys: nil) else { continue }
            for f in files where f.pathExtension == "json" {
                if let data = try? Data(contentsOf: f),
                   let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                   let jd = obj["job_dir"] as? String {
                    addDir(URL(fileURLWithPath: jd, isDirectory: true))
                }
            }
        }

        for runsDir in config.runsDirs {
            if let dirs = try? fm.contentsOfDirectory(at: runsDir, includingPropertiesForKeys: nil) {
                for d in dirs { addDir(d) }
            }
        }
        return out
    }

    public struct RawAgentMatch: Sendable, Equatable {
        public let runner: String
        public let model: String?
        public let explicitCwd: String?
        public let title: String?
        public let effort: String?

        public init(
            runner: String,
            model: String?,
            explicitCwd: String?,
            title: String?,
            effort: String? = nil
        ) {
            self.runner = runner
            self.model = model
            self.explicitCwd = explicitCwd
            self.title = title
            self.effort = effort
        }
    }

    private static func parseRawEffort(_ args: [String]) -> String? {
        if let direct = flagValue(args, short: nil, long: "--effort")?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !direct.isEmpty {
            return direct
        }
        for (i, a) in args.enumerated() {
            let candidate: String?
            if (a == "-c" || a == "--config"), i + 1 < args.count {
                candidate = args[i + 1]
            } else if a.hasPrefix("-c=") {
                candidate = String(a.dropFirst(3))
            } else if a.hasPrefix("--config=") {
                candidate = String(a.dropFirst(9))
            } else {
                candidate = nil
            }
            guard let expr = candidate, expr.hasPrefix("model_reasoning_effort=") else { continue }
            let raw = String(expr.dropFirst("model_reasoning_effort=".count))
                .trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
            if !raw.isEmpty { return raw }
        }
        return nil
    }

    public static func resolveWorkspaceName(repoPath: String?, worktreePath: String) -> String {
        let fm = FileManager.default
        let cleanRepo = repoPath?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let cleanWt = worktreePath.trimmingCharacters(in: .whitespacesAndNewlines)
        let seed = !cleanRepo.isEmpty ? cleanRepo : cleanWt
        guard !seed.isEmpty else { return "本机终端" }

        var cursor = URL(fileURLWithPath: seed).standardizedFileURL
        while cursor.path != "/" && !cursor.path.isEmpty {
            let dotGit = cursor.appendingPathComponent(".git")
            var isDir: ObjCBool = false
            if fm.fileExists(atPath: dotGit.path, isDirectory: &isDir) {
                if isDir.boolValue {
                    return cursor.lastPathComponent
                }
                if let content = try? String(contentsOf: dotGit, encoding: .utf8),
                   let firstLine = content.split(whereSeparator: \.isNewline).first {
                    let trimmed = firstLine.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmed.hasPrefix("gitdir:") {
                        let rawTarget = trimmed.dropFirst("gitdir:".count).trimmingCharacters(in: .whitespacesAndNewlines)
                        let gitDirURL = rawTarget.hasPrefix("/")
                            ? URL(fileURLWithPath: rawTarget).standardizedFileURL
                            : URL(fileURLWithPath: rawTarget, relativeTo: cursor).standardizedFileURL
                        let commonFile = gitDirURL.appendingPathComponent("commondir")
                        if let commonRaw = try? String(contentsOf: commonFile, encoding: .utf8) {
                            let commonRel = commonRaw.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !commonRel.isEmpty {
                                let commonURL = commonRel.hasPrefix("/")
                                    ? URL(fileURLWithPath: commonRel).standardizedFileURL
                                    : URL(fileURLWithPath: commonRel, relativeTo: gitDirURL).standardizedFileURL
                                if commonURL.lastPathComponent == ".git" {
                                    return commonURL.deletingLastPathComponent().lastPathComponent
                                }
                            }
                        }
                        let parent = gitDirURL.deletingLastPathComponent()
                        let grand = parent.deletingLastPathComponent()
                        if parent.lastPathComponent == "worktrees" && grand.lastPathComponent == ".git" {
                            return grand.deletingLastPathComponent().lastPathComponent
                        }
                    }
                }
                return cursor.lastPathComponent
            }
            let next = cursor.deletingLastPathComponent()
            if next.path == cursor.path { break }
            cursor = next
        }

        if !cleanRepo.isEmpty {
            return URL(fileURLWithPath: cleanRepo).standardizedFileURL.lastPathComponent
        }
        let wtURL = URL(fileURLWithPath: cleanWt).standardizedFileURL
        let parentName = wtURL.deletingLastPathComponent().lastPathComponent
        if parentName.hasSuffix("-worktrees"), parentName.count > "-worktrees".count {
            return String(parentName.dropLast("-worktrees".count))
        }
        return wtURL.lastPathComponent
    }

    public static func classifyRawAgentCommand(_ command: String) -> RawAgentMatch? {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return nil }
        // Exclude wrappers and GUI/daemon background infrastructure
        let blockedSubstrings = [
            "/usr/bin/caffeinate",
            "Aperitif",
            "Antigravity Helper",
            "OpenCode Helper",
            "language_server",
            "codex-code-mode-host",
            "app-server",
            "exec-server",
            "opencode-cli serve",
            "opencode serve",
            "opencode api ",
            "agy acp",
            "mcp-server",
            "mcp_server",
        ]
        for b in blockedSubstrings where trimmed.contains(b) {
            return nil
        }

        let tokens = splitCommandTokens(trimmed)
        guard let first = tokens.first else { return nil }
        let exe = URL(fileURLWithPath: first).lastPathComponent
        // Handle `node /path/to/cli`
        let effectiveExe: String
        let argStart: Int
        if (exe == "node" || exe == "bun") && tokens.count >= 2 {
            effectiveExe = URL(fileURLWithPath: tokens[1]).lastPathComponent
            argStart = 2
        } else {
            effectiveExe = exe
            argStart = 1
        }
        let args = Array(tokens.dropFirst(argStart))

        let effort = parseRawEffort(args)

        if effectiveExe == "codex" && args.contains("exec") {
            return RawAgentMatch(
                runner: "codex",
                model: flagValue(args, short: "-m", long: "--model"),
                explicitCwd: flagValue(args, short: "-C", long: "--cd"),
                title: nil,
                effort: effort
            )
        }
        if effectiveExe == "agy" && (args.contains("-p") || args.contains("--print") || args.contains("--prompt")) {
            return RawAgentMatch(
                runner: "agy",
                model: flagValue(args, short: nil, long: "--model"),
                explicitCwd: flagValue(args, short: nil, long: "--add-dir"),
                title: nil,
                effort: effort
            )
        }
        if effectiveExe == "claude" &&
            (args.contains("-p") || args.contains("--print") || args.contains("--prompt")) {
            return RawAgentMatch(
                runner: "claude",
                model: flagValue(args, short: "-m", long: "--model"),
                explicitCwd: nil,
                title: nil,
                effort: effort
            )
        }
        if effectiveExe == "dsh" &&
            (args.first == "headless" || flagValue(args, short: nil, long: "--profile") == "headless") {
            return RawAgentMatch(
                runner: "dsh",
                model: nil,
                explicitCwd: nil,
                title: nil,
                effort: nil
            )
        }
        if (effectiveExe == "zcode" || effectiveExe == "zcode.cjs") &&
            (args.contains("-p") || args.contains("--prompt")) {
            return RawAgentMatch(runner: "zcode", model: nil,
                                 explicitCwd: flagValue(args, short: nil, long: "--cwd"), title: nil, effort: nil)
        }
        if (effectiveExe == "mcode" || (effectiveExe == "cli.js" && tokens[argStart - 1].contains("/@minimax-ai/code/"))) &&
            args.first == "exec" {
            return RawAgentMatch(runner: "mcode", model: flagValue(args, short: nil, long: "--model"),
                                 explicitCwd: flagValue(args, short: nil, long: "--cwd"), title: nil, effort: effort)
        }
        if effectiveExe == "kimi" && (args.contains("-p") || args.contains("--print") || args.contains("--quiet")) {
            return RawAgentMatch(
                runner: "kimi",
                model: flagValue(args, short: "-m", long: "--model"),
                explicitCwd: flagValue(args, short: "-w", long: "--work-dir"),
                title: nil,
                effort: nil
            )
        }
        if (effectiveExe == "opencode" || effectiveExe == "opencode-cli") && args.first == "run" {
            return RawAgentMatch(
                runner: "opencode",
                model: flagValue(args, short: "-m", long: "--model"),
                explicitCwd: nil,
                title: nil,
                effort: nil
            )
        }
        return nil
    }

    public static func fetchProcesses() throws -> [OSProcessEntry] {
        let res = runCommand(
            executable: "/bin/ps",
            args: ["-axww", "-o", "pid=,ppid=,pcpu=,rss=,etime=,command="],
            cwd: nil,
            timeout: 4
        )
        let processes = parsePsOutput(res.stdout)
        guard res.exitCode == 0, processes.contains(where: { $0.pid == getpid() }) else {
            let reason = res.exitCode == 0 ? "进程列表不完整" : "ps 退出码 \(res.exitCode)"
            throw NSError(domain: "Oddjob", code: Int(res.exitCode), userInfo: [
                NSLocalizedDescriptionKey: "无法读取系统进程（\(reason)），正在重试"
            ])
        }
        return processes
    }

    public static func parsePsOutput(_ text: String) -> [OSProcessEntry] {
        var out: [OSProcessEntry] = []
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            var scanner = Substring(line)
            guard let pidStr = nextField(&scanner), let pid = Int32(pidStr),
                  let ppidStr = nextField(&scanner), let ppid = Int32(ppidStr),
                  let cpuStr = nextField(&scanner),
                  let rssStr = nextField(&scanner), let rss = Int(rssStr),
                  let etimeStr = nextField(&scanner) else {
                continue
            }
            let cmd = scanner.trimmingCharacters(in: .whitespaces)
            if cmd.isEmpty { continue }
            let cpu = Double(cpuStr.replacingOccurrences(of: ",", with: ".")) ?? 0
            out.append(
                OSProcessEntry(
                    pid: pid,
                    ppid: ppid,
                    cpuPercent: cpu,
                    rssKB: rss,
                    elapsedSeconds: parseElapsedTime(String(etimeStr)),
                    elapsedRaw: String(etimeStr),
                    command: cmd
                )
            )
        }
        return out
    }

    public static func parseElapsedTime(_ raw: String) -> Int {
        // Formats: MM:SS, HH:MM:SS, DD-HH:MM:SS
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        var days = 0
        var timePart = trimmed
        if let dashIdx = trimmed.firstIndex(of: "-") {
            days = Int(trimmed[..<dashIdx]) ?? 0
            timePart = String(trimmed[trimmed.index(after: dashIdx)...])
        }
        let comps = timePart.split(separator: ":").compactMap { Int($0) }
        if comps.count == 3 {
            return days * 86400 + comps[0] * 3600 + comps[1] * 60 + comps[2]
        } else if comps.count == 2 {
            return days * 86400 + comps[0] * 60 + comps[1]
        }
        return 0
    }

    private static func collectSubtree(
        rootPid: Int32,
        byPid: [Int32: OSProcessEntry],
        childrenMap: [Int32: [Int32]]
    ) -> [OSProcessEntry] {
        var result: [OSProcessEntry] = []
        var queue: [Int32] = [rootPid]
        var visited = Set<Int32>()
        while !queue.isEmpty {
            let cur = queue.removeFirst()
            if !visited.insert(cur).inserted { continue }
            if let entry = byPid[cur] {
                result.append(entry)
            }
            if let kids = childrenMap[cur] {
                queue.append(contentsOf: kids)
            }
        }
        return result
    }

    private static func pickActiveChildLabel(rootPid: Int32, subtree: [OSProcessEntry]) -> String? {
        let boring = Set(["sh", "zsh", "bash", "caffeinate", "python", "python3", "Python", "agy", "codex", "claude", "env"])
        let candidates = subtree.filter { entry in
            if entry.pid == rootPid { return false }
            let exe = URL(fileURLWithPath: splitCommandTokens(entry.command).first ?? "").lastPathComponent
            return !exe.isEmpty && !boring.contains(exe)
        }
        guard let best = candidates.max(by: { a, b in
            if abs(a.cpuPercent - b.cpuPercent) > 1.0 { return a.cpuPercent < b.cpuPercent }
            return a.pid < b.pid
        }) else {
            return nil
        }
        let toks = splitCommandTokens(best.command)
        let exe = URL(fileURLWithPath: toks.first ?? best.command).lastPathComponent
        if exe == "node" && toks.count >= 2 {
            let second = toks[1]
            if second == "--test" { return "node --test" }
            return "node \(URL(fileURLWithPath: second).lastPathComponent)"
        }
        if exe == "npm" && toks.count >= 3 && toks[1] == "run" {
            return "npm run \(toks[2])"
        }
        if best.cpuPercent >= 5.0 {
            return String(format: "%@ (%.0f%%)", exe, best.cpuPercent)
        }
        return exe
    }

    private func resolveProcessCwd(pid: Int32) -> String? {
        lock.lock()
        if let cached = cwdCache[pid] {
            lock.unlock()
            return cached
        }
        lock.unlock()

        let res = Self.runCommand(
            executable: "/usr/sbin/lsof",
            args: ["-a", "-p", "\(pid)", "-d", "cwd", "-Fn"],
            cwd: nil,
            timeout: 2
        )
        guard res.exitCode == 0 else { return nil }
        for line in res.stdout.split(whereSeparator: \.isNewline) where line.hasPrefix("n/") {
            let path = String(line.dropFirst())
            lock.lock()
            cwdCache[pid] = path
            lock.unlock()
            return path
        }
        return nil
    }

    private func resolveCommitDelta(
        jobKey: String,
        worktree: String,
        baseSha: String?,
        resultDict: [String: Any]?,
        isRunning: Bool
    ) -> Int? {
        if let commitsStr = resultDict?["commits"] as? String {
            let trimmed = commitsStr.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? 0 : trimmed.split(whereSeparator: \.isNewline).count
        }
        guard !worktree.isEmpty, let baseSha, !baseSha.isEmpty else { return nil }
        if !isRunning {
            lock.lock()
            if let cached = finishedCommitCache[jobKey] {
                lock.unlock()
                return cached
            }
            lock.unlock()
        }
        guard FileManager.default.fileExists(atPath: worktree),
              let out = Self.gitOutput(cwd: worktree, args: ["rev-list", "--count", "\(baseSha)..HEAD"]),
              let count = Int(out) else {
            return nil
        }
        if !isRunning {
            lock.lock()
            finishedCommitCache[jobKey] = count
            lock.unlock()
        }
        return count
    }

    private static func inferPipelineName(jobDir: URL, meta: [String: Any]) -> String? {
        let base = (meta["repo"] as? String).flatMap { $0.isEmpty ? nil : URL(fileURLWithPath: $0).lastPathComponent }
        if let target = (meta["target"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !target.isEmpty {
            return base.map { "\($0) · 远端 \(target)" } ?? "远端 \(target)"
        }
        return base
    }

    private static func latestJobTouchTimestamp(jobDir: URL, worktree: String, isRunning: Bool) -> Double? {
        var best: Double? = nil
        func consider(_ url: URL) {
            if let t = fileMtime(url) {
                best = max(best ?? t, t)
            }
        }
        if let files = try? FileManager.default.contentsOfDirectory(at: jobDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for f in files where f.lastPathComponent != ".oddjob.ack" {
                consider(f)
            }
        }
        if isRunning && !worktree.isEmpty {
            let dotGit = URL(fileURLWithPath: worktree).appendingPathComponent(".git")
            consider(dotGit)
            if let raw = try? String(contentsOf: dotGit, encoding: .utf8),
               raw.hasPrefix("gitdir:") {
                let target = raw.dropFirst("gitdir:".count).trimmingCharacters(in: .whitespacesAndNewlines)
                let gitDir = target.hasPrefix("/")
                    ? URL(fileURLWithPath: target)
                    : URL(fileURLWithPath: worktree).appendingPathComponent(target)
                consider(gitDir.appendingPathComponent("index"))
                consider(gitDir.appendingPathComponent("HEAD"))
            } else {
                consider(dotGit.appendingPathComponent("index"))
                consider(dotGit.appendingPathComponent("HEAD"))
            }
        }
        return best
    }

    private static func fileMtime(_ url: URL) -> Double? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let date = attrs[.modificationDate] as? Date else {
            return nil
        }
        return date.timeIntervalSince1970
    }

    private static func readPidFile(_ url: URL) -> Int32? {
        guard let raw = try? String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
              let pid = Int32(raw), pid > 0 else {
            return nil
        }
        return pid
    }

    private static func nextField(_ s: inout Substring) -> Substring? {
        s = s.drop(while: { $0 == " " || $0 == "\t" })
        if s.isEmpty { return nil }
        let end = s.firstIndex(where: { $0 == " " || $0 == "\t" }) ?? s.endIndex
        let token = s[..<end]
        s = s[end...]
        return token
    }

    private static func splitCommandTokens(_ cmd: String) -> [String] {
        var tokens: [String] = []
        var cur = ""
        var quote: Character? = nil
        for ch in cmd {
            if let q = quote {
                if ch == q { quote = nil } else { cur.append(ch) }
            } else if ch == "\"" || ch == "'" {
                quote = ch
            } else if ch == " " || ch == "\t" {
                if !cur.isEmpty {
                    tokens.append(cur)
                    cur = ""
                }
            } else {
                cur.append(ch)
            }
        }
        if !cur.isEmpty { tokens.append(cur) }
        return tokens
    }

    private static func flagValue(_ args: [String], short: String?, long: String?) -> String? {
        for (i, a) in args.enumerated() {
            if let short, a == short, i + 1 < args.count {
                return args[i + 1]
            }
            if let long {
                if a == long, i + 1 < args.count {
                    return args[i + 1]
                }
                if a.hasPrefix(long + "=") {
                    return String(a.dropFirst(long.count + 1))
                }
            }
        }
        return nil
    }

    private static func gitOutput(cwd: String, args: [String]) -> String? {
        let res = runCommand(executable: AgentJob.gitExecutable, args: ["-C", cwd] + args, cwd: nil, timeout: 2)
        guard res.exitCode == 0 else { return nil }
        let trimmed = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    public static func runCommand(
        executable: String,
        args: [String],
        cwd: String?,
        timeout: TimeInterval,
        environment: [String: String]? = nil
    ) -> (exitCode: Int32, stdout: String, stderr: String) {
        let res = runCommandData(executable: executable, args: args, cwd: cwd, timeout: timeout, environment: environment)
        return (res.exitCode, String(decoding: res.stdout, as: UTF8.self), res.stderr)
    }

    public static func runCommandData(
        executable: String,
        args: [String],
        cwd: String?,
        timeout: TimeInterval,
        environment: [String: String]? = nil
    ) -> (exitCode: Int32, stdout: Data, stderr: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = args
        if let environment { proc.environment = environment }
        if let cwd { proc.currentDirectoryURL = URL(fileURLWithPath: cwd) }
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        proc.standardInput = FileHandle.nullDevice
        let finished = DispatchGroup()
        finished.enter()
        proc.terminationHandler = { _ in finished.leave() }

        do {
            try proc.run()
        } catch {
            finished.leave()
            return (-1, Data(), error.localizedDescription)
        }

        // Read both pipes while the child runs. Waiting for exit first blocks ps on a full pipe.
        let streams = [outPipe, errPipe].map { pipe in
            let output = OSAllocatedUnfairLock(initialState: Result<Data, Error>.success(Data()))
            DispatchQueue.global().async(group: finished) {
                let result = Result {
                    try pipe.fileHandleForReading.readToEnd() ?? Data()
                }
                output.withLock { $0 = result }
            }
            return output
        }
        guard finished.wait(timeout: .now() + timeout) == .success else {
            if proc.isRunning { proc.terminate() }
            return (-2, Data(), "timeout")
        }
        do {
            let output = try streams.map { try $0.withLock { try $0.get() } }
            return (proc.terminationStatus, output[0], String(decoding: output[1], as: UTF8.self))
        } catch {
            return (-1, Data(), error.localizedDescription)
        }
    }
}
