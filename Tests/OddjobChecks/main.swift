import OddjobCore
import Foundation

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write(Data("FAIL: \(msg)\n".utf8))
    exit(1)
}

func check(_ cond: Bool, _ msg: String) {
    if !cond { fail(msg) }
}

// 1. Classifier rejects Electron/daemon noise & matches real headless CLI agent invocations
let noisyCommands = [
    "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Helpers/Codex (Aperitif Renderer) --type=renderer",
    "/Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper (Renderer).app/Contents/MacOS/Antigravity Helper",
    "/Applications/Antigravity.app/Contents/Resources/bin/language_server --standalone",
    "/Applications/OpenCode.app/Contents/Resources/cli/opencode-cli serve --service",
    "/opt/homebrew/bin/codex app-server --analytics-default-enabled",
    "/opt/homebrew/bin/codex exec-server --concurrent-requests 32",
    "/usr/bin/caffeinate -i /opt/homebrew/bin/codex exec -C /tmp/wt -m gpt-5.4 -",
    "/usr/local/bin/opencode api post /api/session/ses_123/synthetic",
]
for noisy in noisyCommands {
    check(OddjobCollector.classifyRawAgentCommand(noisy) == nil, "Expected noise rejected: \(noisy)")
}

let codexMatch = OddjobCollector.classifyRawAgentCommand("/opt/homebrew/bin/codex exec -C /tmp/wt1 -m gpt-5.4 -c model_reasoning_effort=\"high\" -")
check(codexMatch?.runner == "codex" && codexMatch?.model == "gpt-5.4" && codexMatch?.explicitCwd == "/tmp/wt1" && codexMatch?.effort == "high", "codex exec parse")

let agyMatch = OddjobCollector.classifyRawAgentCommand("/Applications/Gemini.app/Contents/Helpers/agy --model gemini-2.5-pro --dangerously-skip-permissions -p 'Cut bytes'")
check(agyMatch?.runner == "agy" && agyMatch?.model == "gemini-2.5-pro", "agy -p parse")

let claudeMatch = OddjobCollector.classifyRawAgentCommand("/usr/local/bin/claude -p 'Fix bug' --model claude-sonnet-4 --effort high")
check(claudeMatch?.runner == "claude" && claudeMatch?.model == "claude-sonnet-4" && claudeMatch?.effort == "high", "claude -p parse")

let dshMatch1 = OddjobCollector.classifyRawAgentCommand("/usr/local/bin/dsh --profile headless --approval-policy never -")
let dshMatch2 = OddjobCollector.classifyRawAgentCommand("dsh headless 'run tests'")
check(dshMatch1?.runner == "dsh" && dshMatch2?.runner == "dsh", "dsh headless parse")
check(OddjobCollector.classifyRawAgentCommand("dsh web") == nil &&
      OddjobCollector.classifyRawAgentCommand("dsh --profile acp") == nil, "dsh non-headless profiles must be ignored")

for (command, runner) in [
    ("node /Applications/ZCode.app/Contents/Resources/glm/zcode.cjs --cwd /tmp --prompt task", "zcode"),
    ("node /pkg/@minimax-ai/code/cli.js exec --input -", "mcode"),
    ("kimi -p task", "kimi"), ("opencode run -- task", "opencode")
] {
    check(OddjobCollector.classifyRawAgentCommand(command)?.runner == runner, "Unrecognized worker \(runner)")
}
check(OddjobCollector.classifyRawAgentCommand("cli.js") == nil, "Unrelated CLI must not be classified")
check(OddjobCollector.classifyRawAgentCommand("node /bundle/gemini.js -p task") == nil,
      "Unrecognized legacy gemini.js wrapper must not match")

check(OddjobCollector.parseElapsedTime("02:15") == 135, "MM:SS elapsed")
check(OddjobCollector.parseElapsedTime("03:14:24") == 11664, "HH:MM:SS elapsed")
check(OddjobCollector.parseElapsedTime("1-02:00:05") == 93605, "DD-HH:MM:SS elapsed")

// A real process table can be much larger than a pipe buffer on macOS.
let largeOutput = OddjobCollector.runCommand(
    executable: "/bin/sh",
    args: ["-c", "head -c 524288 /dev/zero; head -c 524288 /dev/zero >&2"],
    cwd: nil,
    timeout: 3
)
check(largeOutput.exitCode == 0 && largeOutput.stdout.utf8.count == 524288 &&
      largeOutput.stderr.utf8.count == 524288, "Must drain both streams before waiting for exit")
let timeoutResult = OddjobCollector.runCommand(executable: "/bin/sleep", args: ["5"], cwd: nil, timeout: 0.1)
check(timeoutResult.exitCode == -2, "A hung process must still time out")

// Exercise ps and the full collector without starting a model or posting a hook.
let sleeper = Process()
sleeper.executableURL = URL(fileURLWithPath: "/bin/bash")
sleeper.arguments = ["-c", "exec -a 'codex exec -m local-probe -C /tmp' /bin/sleep 15"]
try sleeper.run()
defer { if sleeper.isRunning { sleeper.terminate() } }
let liveCollector = OddjobCollector()
let liveConfig = CollectorConfig(runsDirs: [], registryDirs: [])
let sleeperID = "proc-\(sleeper.processIdentifier)"
let probe = try liveCollector.collect(config: liveConfig).first { $0.id == sleeperID }
check(probe?.status == .running && probe?.model == "local-probe", "Real CLI must appear in live process scan")
check(probe?.activityDisplay == "未见活跃子进程", "A sleeping CLI supplies no evidence of a cloud request")
sleeper.terminate()
sleeper.waitUntilExit()
check(try !liveCollector.collect(config: liveConfig).contains { $0.id == sleeperID }, "Exited CLI must disappear")

// 2. End-to-end live process + git commit delta + missed-hook vs delivered lifecycle
let fm = FileManager.default
let tmpRoot = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
    .appendingPathComponent("oddjob-check-\(UUID().uuidString)", isDirectory: true)
try fm.createDirectory(at: tmpRoot, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: tmpRoot) }

let repoDir = tmpRoot.appendingPathComponent("demo-repo", isDirectory: true)
try fm.createDirectory(at: repoDir, withIntermediateDirectories: true)
_ = OddjobCollector.runCommand(executable: "/usr/bin/git", args: ["init", "-b", "main"], cwd: repoDir.path, timeout: 5)
_ = OddjobCollector.runCommand(executable: "/usr/bin/git", args: ["config", "user.email", "check@local.invalid"], cwd: repoDir.path, timeout: 5)
_ = OddjobCollector.runCommand(executable: "/usr/bin/git", args: ["config", "user.name", "Check"], cwd: repoDir.path, timeout: 5)
try Data("base\n".utf8).write(to: repoDir.appendingPathComponent("a.txt"))
_ = OddjobCollector.runCommand(executable: "/usr/bin/git", args: ["add", "a.txt"], cwd: repoDir.path, timeout: 5)
_ = OddjobCollector.runCommand(executable: "/usr/bin/git", args: ["commit", "-m", "base"], cwd: repoDir.path, timeout: 5)
let baseSha = OddjobCollector.runCommand(executable: "/usr/bin/git", args: ["rev-parse", "HEAD"], cwd: repoDir.path, timeout: 5)
    .stdout.trimmingCharacters(in: .whitespacesAndNewlines)

try Data("c1\n".utf8).write(to: repoDir.appendingPathComponent("a.txt"))
_ = OddjobCollector.runCommand(executable: "/usr/bin/git", args: ["commit", "-am", "slice-1"], cwd: repoDir.path, timeout: 5)
try Data("c2\n".utf8).write(to: repoDir.appendingPathComponent("a.txt"))
_ = OddjobCollector.runCommand(executable: "/usr/bin/git", args: ["commit", "-am", "slice-2"], cwd: repoDir.path, timeout: 5)

let regDir = tmpRoot.appendingPathComponent("registry", isDirectory: true)
let runsDir = tmpRoot.appendingPathComponent("runs", isDirectory: true)
let jobsDir = runsDir
let runningJob = jobsDir.appendingPathComponent("live-knife", isDirectory: true)
let missedJob = jobsDir.appendingPathComponent("missed-hook-knife", isDirectory: true)
let deliveredJob = jobsDir.appendingPathComponent("delivered-knife", isDirectory: true)
for d in [regDir, runningJob, missedJob, deliveredJob] {
    try fm.createDirectory(at: d, withIntermediateDirectories: true)
}

let nowTs = Date().timeIntervalSince1970

// Job A: Live running job with a child swift-frontend process
try JSONSerialization.data(withJSONObject: [
    "job_id": "live-knife",
    "repo": repoDir.path,
    "worktree": repoDir.path,
    "branch": "exp/live",
    "base_sha": baseSha,
    "runner": "agy",
    "model": "gemini-2.5-pro",
    "session_id": "ses_live",
    "started_at": nowTs - 120,
]).write(to: runningJob.appendingPathComponent("meta.json"))
try Data("9001\n".utf8).write(to: runningJob.appendingPathComponent("codex.pid"))
try Data("thinking\n".utf8).write(to: runningJob.appendingPathComponent("agy_cli.log"))

// Job B: Finished exit 0, but callback failed (rc=1) -> must stay visible as .callbackMissing!
try JSONSerialization.data(withJSONObject: [
    "job_id": "missed-hook-knife",
    "repo": repoDir.path,
    "worktree": repoDir.path,
    "branch": "exp/missed",
    "base_sha": baseSha,
    "runner": "codex",
    "model": "gpt-5.4",
    "session_id": "ses_missed",
    "started_at": nowTs - 600,
]).write(to: missedJob.appendingPathComponent("meta.json"))
try JSONSerialization.data(withJSONObject: [
    "job_id": "missed-hook-knife",
    "exit_code": 0,
    "elapsed_sec": 480.0,
    "commits": "abc1234 slice-1\ndef5678 slice-2",
    "finished_at": nowTs - 120,
]).write(to: missedJob.appendingPathComponent("result.json"))
try Data("[attempt 1] rc=1\nstderr=connection refused\n".utf8).write(to: missedJob.appendingPathComponent("callback.log"))

// Job C: Finished exit 0 and callback delivered (rc=0) -> must auto-hide from active!
try JSONSerialization.data(withJSONObject: [
    "job_id": "delivered-knife",
    "repo": repoDir.path,
    "worktree": repoDir.path,
    "branch": "exp/done",
    "base_sha": baseSha,
    "runner": "agy",
    "model": "gemini-2.5-pro",
    "session_id": "ses_done",
    "started_at": nowTs - 900,
]).write(to: deliveredJob.appendingPathComponent("meta.json"))
try JSONSerialization.data(withJSONObject: [
    "job_id": "delivered-knife",
    "exit_code": 0,
    "elapsed_sec": 300.0,
    "commits": "abc1234 slice-1",
    "finished_at": nowTs - 600,
]).write(to: deliveredJob.appendingPathComponent("result.json"))
try Data("[attempt 1] rc=0\nstdout={\"ok\":true}\n".utf8).write(to: deliveredJob.appendingPathComponent("callback.log"))

let fakeProcs: [OSProcessEntry] = [
    OSProcessEntry(pid: 9001, ppid: 1, cpuPercent: 0.4, rssKB: 256_000, elapsedSeconds: 120, elapsedRaw: "02:00", command: "/Applications/Gemini.app/Contents/Helpers/agy --model gemini-2.5-pro -p cut"),
    OSProcessEntry(pid: 9002, ppid: 9001, cpuPercent: 72.0, rssKB: 512_000, elapsedSeconds: 15, elapsedRaw: "00:15", command: "/Applications/Xcode.app/usr/bin/swift-frontend -c Foo.swift"),
    OSProcessEntry(pid: 9500, ppid: 1, cpuPercent: 1.2, rssKB: 128_000, elapsedSeconds: 45, elapsedRaw: "00:45", command: "/opt/homebrew/bin/codex exec -C \(repoDir.path) -m gpt-5.4 -"),
    OSProcessEntry(pid: 9600, ppid: 1, cpuPercent: 5.0, rssKB: 400_000, elapsedSeconds: 999, elapsedRaw: "16:39", command: "/Applications/ChatGPT.app/Helpers/Codex (Aperitif Renderer) --type=renderer"),
]

let collector = OddjobCollector()
let cfg = CollectorConfig(runsDirs: [runsDir], registryDirs: [regDir], stalledThresholdSeconds: 900, includeSystemProcesses: false)

let directOnlyJob = runsDir.appendingPathComponent("direct-only-job", isDirectory: true)
try fm.createDirectory(at: directOnlyJob, withIntermediateDirectories: true)
try JSONSerialization.data(withJSONObject: [
    "job_id": "direct-only-job",
    "repo": repoDir.path,
    "worktree": repoDir.path,
    "runner": "codex",
    "return_to": "wait",
    "session_id": "",
    "started_at": nowTs - 60,
]).write(to: directOnlyJob.appendingPathComponent("meta.json"))
check(OddjobCollector.discoverJobDirectories(config: cfg).contains { $0.path == directOnlyJob.path },
      "Job directly inside runsDirs without a registry pointer JSON must be discovered")
let withDirectOnly = try collector.collect(config: cfg, overrideProcesses: fakeProcs, now: Date(timeIntervalSince1970: nowTs))
check(withDirectOnly.map(\.title).contains("direct-only-job"), "Collector must include direct runsDirs child job")
try fm.removeItem(at: directOnlyJob)
let collected = try collector.collect(config: cfg, overrideProcesses: fakeProcs, now: Date(timeIntervalSince1970: nowTs))

let active = collected.filter(\.status.isActiveOrNeedsAttention)
let delivered = collected.filter { $0.status == .delivered }

check(active.count == 3, "Expected 3 active/attention items (missed-hook + live-knife + raw-codex), got \(active.count)")
check(delivered.count == 1 && delivered[0].title == "delivered-knife", "Expected delivered-knife auto-archived")
check(active[0].title == "missed-hook-knife" && active[0].status == .callbackMissing, "Expected missed-hook-knife pinned at top")

let liveItem = active.first(where: { $0.title == "live-knife" })
check(liveItem?.status == .running, "live-knife running")
check(liveItem?.commitDelta == 2, "Expected live git commitDelta == 2, got \(String(describing: liveItem?.commitDelta))")
check(collector.loadJobDetail(for: liveItem!).commits.count == 2, "Live running job must load real commits before result.json")
check(liveItem?.activeChildCommand == "swift-frontend (72%)", "Expected active child swift-frontend (72%), got \(String(describing: liveItem?.activeChildCommand))")
check(Int(liveItem?.memoryMB ?? 0) == 750, "Expected aggregated subtree memory 750 MB, got \(String(describing: liveItem?.memoryMB))")

// Linked git worktree & nested directory must auto-resolve to the real repository workspace name without hardcoding.
let linkedWt = tmpRoot.appendingPathComponent("random-folder/arbitrary-agent-slug-999", isDirectory: true)
try fm.createDirectory(at: linkedWt.deletingLastPathComponent(), withIntermediateDirectories: true)
_ = OddjobCollector.runCommand(executable: "/usr/bin/git", args: ["worktree", "add", linkedWt.path, "-b", "exp/wt-test"], cwd: repoDir.path, timeout: 5)
let nestedSub = repoDir.appendingPathComponent("nested/sub", isDirectory: true)
try fm.createDirectory(at: nestedSub, withIntermediateDirectories: true)
check(OddjobCollector.resolveWorkspaceName(repoPath: nil, worktreePath: linkedWt.path) == "demo-repo",
      "Linked git worktree must resolve to demo-repo via .git commondir")
check(OddjobCollector.resolveWorkspaceName(repoPath: nil, worktreePath: nestedSub.path) == "demo-repo",
      "Subdirectory inside git repo must resolve to demo-repo")
check(OddjobCollector.resolveWorkspaceName(repoPath: nil, worktreePath: "/nonexistent/demo-repo-worktrees/some-slug") == "demo-repo",
      "Deleted *-worktrees path must recover demo-repo")

let rawItem = active.first(where: { $0.id == "proc-9500" })
check(rawItem != nil && rawItem?.runner == "codex" && rawItem?.pipeline == "终端直启", "Expected raw unregistered codex process discovered without duplicating 9001")

// 3. Recent-delivered trail predicate (10-minute window) must not alter active/attention semantics
func makeTrailItem(id: String, status: AgentSessionStatus, sortTimestamp: Double) -> AgentSessionItem {
    AgentSessionItem(
        id: id, title: id, pipeline: nil, runner: "codex", model: nil,
        worktreePath: "/tmp", worktreeName: "tmp", branch: nil, pid: nil,
        status: status, exitCode: 0, callbackDelivered: true,
        elapsedSeconds: 10, elapsedDisplay: "00:10", lastActivitySeconds: nil,
        activeChildCommand: nil, commitDelta: nil, cpuPercent: 0, memoryMB: 0,
        sessionId: nil, jobDir: nil, summarySnippet: nil, sortTimestamp: sortTimestamp
    )
}
let justDelivered = makeTrailItem(id: "just", status: .delivered, sortTimestamp: nowTs)
let withinWindow = makeTrailItem(id: "within", status: .delivered, sortTimestamp: nowTs - 599)
let atWindowEdge = makeTrailItem(id: "edge", status: .delivered, sortTimestamp: nowTs - 600)
let outsideWindow = makeTrailItem(id: "outside", status: .delivered, sortTimestamp: nowTs - 600.5)
let futureDelivered = makeTrailItem(id: "future", status: .delivered, sortTimestamp: nowTs + 1)
let recentRunning = makeTrailItem(id: "recent-running", status: .running, sortTimestamp: nowTs - 5)

check(justDelivered.isRecentlyDelivered(now: nowTs), "Delivered at now must be in trail")
check(withinWindow.isRecentlyDelivered(now: nowTs, window: 600), "Delivered 599s ago must be in trail")
check(atWindowEdge.isRecentlyDelivered(now: nowTs, window: 600), "Delivered exactly 600s ago must be in trail")
check(!outsideWindow.isRecentlyDelivered(now: nowTs), "Delivered >600s ago must not be in trail")
check(!futureDelivered.isRecentlyDelivered(now: nowTs), "Future timestamp must not be in trail")
check(!recentRunning.isRecentlyDelivered(now: nowTs), "Non-delivered status must not be in trail")
check(delivered[0].isRecentlyDelivered(now: nowTs, window: 600), "Collected delivered-knife must match recent trail")

let activeBeforeTrail = collected.filter(\.status.isActiveOrNeedsAttention)
let runningBeforeTrail = collected.filter { $0.status == .running || $0.status == .stalled }.count
let attentionBeforeTrail = collected.filter { $0.status == .callbackMissing || $0.status == .failed }.count
let trailPool = activeBeforeTrail + [justDelivered, withinWindow].sorted { $0.sortTimestamp > $1.sortTimestamp }
check(trailPool.count == activeBeforeTrail.count + 2, "Trail appends beneath active items without replacing them")
check(trailPool.filter(\.status.isActiveOrNeedsAttention) == activeBeforeTrail,
      "activeItems membership must be unaffected by recent-delivered trail")
check(trailPool.filter { $0.status == .running || $0.status == .stalled }.count == runningBeforeTrail,
      "runningCount must be unaffected by recent-delivered trail")
check(trailPool.filter { $0.status == .callbackMissing || $0.status == .failed }.count == attentionBeforeTrail,
      "attentionCount must be unaffected by recent-delivered trail")

// Acknowledge missed-hook-knife -> clears out of active view
try OddjobCollector.acknowledge(jobDir: missedJob.path)
let afterAck = try collector.collect(config: cfg, overrideProcesses: fakeProcs, now: Date(timeIntervalSince1970: nowTs))
check(afterAck.filter(\.status.isActiveOrNeedsAttention).count == 2, "Expected acknowledged missed-hook-knife moved out of active")
let ackRunning = afterAck.filter { $0.status == .running || $0.status == .stalled }.count
let ackAttention = afterAck.filter { $0.status == .callbackMissing || $0.status == .failed }.count
let ackTrail = afterAck.filter { $0.isRecentlyDelivered(now: nowTs, window: 600) }
check(ackTrail.count == 2 && ackRunning == runningBeforeTrail && ackAttention + 1 == attentionBeforeTrail,
      "Acknowledged items join recent-delivered trail while runningCount and attentionCount stay status-derived")

// Dead job without result.json whose dedicated linked worktree (worktree != repo) was removed -> auto-archives
let orphanWorktree = tmpRoot.appendingPathComponent("orphan-wt", isDirectory: true)
try fm.createDirectory(at: orphanWorktree, withIntermediateDirectories: true)
let orphanJob = jobsDir.appendingPathComponent("orphan-wt-job", isDirectory: true)
try fm.createDirectory(at: orphanJob, withIntermediateDirectories: true)
try JSONSerialization.data(withJSONObject: [
    "job_id": "orphan-wt-job",
    "repo": repoDir.path,
    "worktree": orphanWorktree.path,
    "runner": "kimi",
    "return_to": "wait",
    "session_id": "",
    "started_at": nowTs - 120,
]).write(to: orphanJob.appendingPathComponent("meta.json"))
let beforeReclaim = try collector.collect(config: cfg, overrideProcesses: fakeProcs, now: Date(timeIntervalSince1970: nowTs))
check(beforeReclaim.first(where: { $0.title == "orphan-wt-job" })?.status == .failed,
      "Expected dead orphan job with existing worktree to stay failed")
try fm.removeItem(at: orphanWorktree)
let afterReclaim = try collector.collect(config: cfg, overrideProcesses: fakeProcs, now: Date(timeIntervalSince1970: nowTs))
check(afterReclaim.first(where: { $0.title == "orphan-wt-job" })?.status == .delivered,
      "Expected dead orphan job whose dedicated worktree was removed to auto-archive")

// 4. Terminal cache: only .delivered/.cancelled cached, lastActivitySeconds tracks `now`,
//    fingerprint changes (dir / callback.log / ack) invalidate immediately; detail loads on demand.
let cacheRuns = tmpRoot.appendingPathComponent("cache-runs", isDirectory: true)
let cacheJobDir = cacheRuns.appendingPathComponent("cache-done", isDirectory: true)
let missCacheJobDir = cacheRuns.appendingPathComponent("cache-miss", isDirectory: true)
try fm.createDirectory(at: cacheJobDir, withIntermediateDirectories: true)
try fm.createDirectory(at: missCacheJobDir, withIntermediateDirectories: true)
func writeMeta(_ dir: URL, id: String, model: String) throws {
    let data = try JSONSerialization.data(withJSONObject: [
        "job_id": id, "repo": repoDir.path, "worktree": repoDir.path, "branch": "main",
        "runner": "codex", "model": model, "session_id": "ses_cache", "started_at": nowTs - 300,
    ])
    try data.write(to: dir.appendingPathComponent("meta.json"))
}
try writeMeta(cacheJobDir, id: "cache-done", model: "model-v1")
try JSONSerialization.data(withJSONObject: [
    "job_id": "cache-done", "exit_code": 0, "elapsed_sec": 200.0, "commits": "abc slice-1\ndef slice-2",
    "head_sha": "abc1234567890", "finished_at": nowTs - 100,
]).write(to: cacheJobDir.appendingPathComponent("result.json"))
try Data("[attempt 1] rc=0\n".utf8).write(to: cacheJobDir.appendingPathComponent("callback.log"))
try Data("第一版摘要\n".utf8).write(to: cacheJobDir.appendingPathComponent("last_message.txt"))
try Data("stderr line 1\n".utf8).write(to: cacheJobDir.appendingPathComponent("codex_stderr.log"))

try writeMeta(missCacheJobDir, id: "cache-miss", model: "miss-v1")
try JSONSerialization.data(withJSONObject: [
    "job_id": "cache-miss", "exit_code": 0, "elapsed_sec": 50.0, "finished_at": nowTs - 40,
]).write(to: missCacheJobDir.appendingPathComponent("result.json"))
try Data("[attempt 1] rc=1\n".utf8).write(to: missCacheJobDir.appendingPathComponent("callback.log"))

let cacheCollector = OddjobCollector()
let cacheCfg = CollectorConfig(runsDirs: [cacheRuns], registryDirs: [], includeSystemProcesses: false)
let tBase = nowTs + 100
let firstSnap = try cacheCollector.collect(config: cacheCfg, overrideProcesses: [], now: Date(timeIntervalSince1970: tBase))
let term1 = firstSnap.first { $0.title == "cache-done" }
check(term1?.status == .delivered, "cache-done should be delivered")
let miss1 = firstSnap.first { $0.title == "cache-miss" }
check(miss1?.status == .callbackMissing, "cache-miss should be callbackMissing")

// In-place meta rewrite keeps dir mtime/callback mtime/ack unchanged: cached job skips JSON read,
// while non-terminal job must never be cached and immediately reflects the rewrite.
try writeMeta(cacheJobDir, id: "cache-done", model: "model-v2-hidden")
try writeMeta(missCacheJobDir, id: "cache-miss", model: "miss-v2")
let secondSnap = try cacheCollector.collect(config: cacheCfg, overrideProcesses: [], now: Date(timeIntervalSince1970: tBase + 180))
let term2 = secondSnap.first { $0.title == "cache-done" }
check(term2?.model == "model-v1", "Terminal cache hit must skip re-reading meta.json")
check(term1?.lastActivitySeconds != nil &&
      term2?.lastActivitySeconds == term1!.lastActivitySeconds! + 180,
      "Cached terminal lastActivitySeconds must advance with now (got \(String(describing: term2?.lastActivitySeconds)))")
check(term2?.activityDisplay.contains("前已回调") == true, "Cached terminal activityDisplay must remain accurate")
check(secondSnap.first { $0.title == "cache-miss" }?.model == "miss-v2", "callbackMissing jobs must never be cached")

// Adding ack changes fingerprint -> cache invalidates and re-reads meta.json.
try OddjobCollector.acknowledge(jobDir: cacheJobDir.path)
let thirdSnap = try cacheCollector.collect(config: cacheCfg, overrideProcesses: [], now: Date(timeIntervalSince1970: tBase + 200))
check(thirdSnap.first { $0.title == "cache-done" }?.model == "model-v2-hidden", "Ack creation must invalidate terminal cache")

// Touching callback.log also invalidates cache.
try Data("[oddjob manual retry] rc=0\n".utf8).write(
    to: cacheJobDir.appendingPathComponent("callback.log"), options: .atomic
)
try writeMeta(cacheJobDir, id: "cache-done", model: "model-v3-callback")
let fourthSnap = try cacheCollector.collect(config: cacheCfg, overrideProcesses: [], now: Date(timeIntervalSince1970: tBase + 210))
check(fourthSnap.first { $0.title == "cache-done" }?.model == "model-v3-callback", "callback.log change must invalidate terminal cache")

let detail = cacheCollector.loadJobDetail(for: term1!)
check(detail.fullMessage == "第一版摘要\n", "loadJobDetail fullMessage mismatch: \(String(describing: detail.fullMessage))")
check(detail.stderrTail == "stderr line 1\n", "loadJobDetail stderrTail mismatch")
check(detail.commits == ["abc slice-1", "def slice-2"], "loadJobDetail commits mismatch: \(detail.commits)")
check(detail.headSha == "abc1234567890" && detail.finishedAt != nil, "loadJobDetail headSha/finishedAt mismatch")
let longMsg = String(repeating: "字", count: 13_500)
try longMsg.write(to: cacheJobDir.appendingPathComponent("last_message.txt"), atomically: false, encoding: .utf8)
check(cacheCollector.loadJobDetail(for: term1!).fullMessage?.count == 12_000, "fullMessage must cap at 12000 chars")
check(cacheCollector.loadJobDetail(for: rawItem!) == AgentJobDetail(fullMessage: nil, stderrTail: nil, commits: [], headSha: nil, finishedAt: nil),
      "Raw process item without jobDir returns empty detail")

// 5. ps-failure resilience & timed-out status display
let psErr = NSError(domain: "TestPS", code: -2, userInfo: [NSLocalizedDescriptionKey: "simulated ps timeout"])
let psResilienceCfg = CollectorConfig(runsDirs: [cacheRuns], registryDirs: [], includeSystemProcesses: true)
let psFallbackItems = try cacheCollector.collect(config: psResilienceCfg, now: Date(timeIntervalSince1970: tBase + 220)) {
    throw psErr
}
check(psFallbackItems.contains { $0.title == "cache-done" }, "Disk jobs must survive transient ps failure")
let emptyDiskCfg = CollectorConfig(runsDirs: [], registryDirs: [], includeSystemProcesses: true)
var emptyThrew = false
do {
    _ = try cacheCollector.collect(config: emptyDiskCfg) { throw psErr }
} catch {
    emptyThrew = true
}
check(emptyThrew, "ps failure with zero disk jobs must still throw")

let timedOutJob = cacheRuns.appendingPathComponent("timed-out-job", isDirectory: true)
try fm.createDirectory(at: timedOutJob, withIntermediateDirectories: true)
try writeMeta(timedOutJob, id: "timed-out-job", model: "gpt-5.4")
try JSONSerialization.data(withJSONObject: [
    "job_id": "timed-out-job", "exit_code": 124, "timed_out": true, "elapsed_sec": 30.0, "finished_at": nowTs - 10,
]).write(to: timedOutJob.appendingPathComponent("result.json"))
let timedOutSnap = try cacheCollector.collect(config: cacheCfg, overrideProcesses: [], now: Date(timeIntervalSince1970: nowTs))
let toItem = timedOutSnap.first { $0.title == "timed-out-job" }
check(toItem?.status == .failed && toItem?.timedOut == true, "timed_out result must set timedOut=true and failed status")
check(toItem?.statusLabel == "超时熔断", "timedOut statusLabel mismatch: \(String(describing: toItem?.statusLabel))")
check(toItem?.activityDisplay.contains("运行超时已自动熔断") == true, "timedOut activityDisplay mismatch: \(String(describing: toItem?.activityDisplay))")

// 6. pruneExpiredRuns: 15-day pruned (+ registry pointer) vs 2-day / missing result / live worktree preserved
let pruneRuns = tmpRoot.appendingPathComponent("prune-runs", isDirectory: true)
let pruneReg = tmpRoot.appendingPathComponent("prune-reg", isDirectory: true)
try fm.createDirectory(at: pruneRuns, withIntermediateDirectories: true)
try fm.createDirectory(at: pruneReg, withIntermediateDirectories: true)
let livePruneWt = tmpRoot.appendingPathComponent("live-prune-wt", isDirectory: true)
try fm.createDirectory(at: livePruneWt, withIntermediateDirectories: true)

func makePruneJob(_ name: String, ageDays: Double, hasResult: Bool = true, worktree: String? = nil, pointer: Bool = true) -> URL {
    let fm = FileManager.default
    let dir = pruneRuns.appendingPathComponent(name, isDirectory: true)
    try! fm.createDirectory(at: dir, withIntermediateDirectories: true)
    if hasResult {
        try! JSONSerialization.data(withJSONObject: ["job_id": name, "exit_code": 0, "finished_at": nowTs - ageDays * 86400])
            .write(to: dir.appendingPathComponent("result.json"))
    }
    if let worktree {
        try! JSONSerialization.data(withJSONObject: ["job_id": name, "worktree": worktree, "repo": repoDir.path])
            .write(to: dir.appendingPathComponent("meta.json"))
    }
    if pointer {
        try! JSONSerialization.data(withJSONObject: ["job_id": name, "job_dir": dir.path])
            .write(to: pruneReg.appendingPathComponent("\(name).json"))
    }
    return dir
}

let old15 = makePruneJob("old-15d", ageDays: 15, worktree: repoDir.path)
let young2 = makePruneJob("young-2d", ageDays: 2, worktree: repoDir.path)
let noResult = makePruneJob("no-result", ageDays: 30, hasResult: false, pointer: false)
let liveWtJob = makePruneJob("live-wt-20d", ageDays: 20, worktree: livePruneWt.path)
let pruneCfg = CollectorConfig(runsDirs: [pruneRuns], registryDirs: [pruneReg], includeSystemProcesses: false)

let firstPruneCount = OddjobCollector.pruneExpiredRuns(config: pruneCfg, now: Date(timeIntervalSince1970: nowTs))
check(firstPruneCount == 1, "Expected exactly 1 pruned run, got \(firstPruneCount)")
check(!fm.fileExists(atPath: old15.path) && !fm.fileExists(atPath: pruneReg.appendingPathComponent("old-15d.json").path),
      "15-day job dir and registry pointer must both be removed")
check(fm.fileExists(atPath: young2.path) && fm.fileExists(atPath: pruneReg.appendingPathComponent("young-2d.json").path),
      "2-day job must be preserved")
check(fm.fileExists(atPath: noResult.path), "Job without result.json must be preserved")
check(fm.fileExists(atPath: liveWtJob.path), "Expired job with live dedicated worktree must be preserved")

try fm.removeItem(at: livePruneWt)
let secondPruneCount = OddjobCollector.pruneExpiredRuns(config: pruneCfg, now: Date(timeIntervalSince1970: nowTs))
check(secondPruneCount == 1 && !fm.fileExists(atPath: liveWtJob.path) &&
      !fm.fileExists(atPath: pruneReg.appendingPathComponent("live-wt-20d.json").path),
      "Once dedicated worktree is gone, expired job must be pruned on next pass")

// 7. Read-only default model resolution (root TOML vs section tables, raw ps fallback)
let fakeHome = tmpRoot.appendingPathComponent("fake-home", isDirectory: true)
try fm.createDirectory(at: fakeHome.appendingPathComponent(".codex"), withIntermediateDirectories: true)
try fm.createDirectory(at: fakeHome.appendingPathComponent(".claude"), withIntermediateDirectories: true)
try fm.createDirectory(at: fakeHome.appendingPathComponent(".kimi-code"), withIntermediateDirectories: true)

try """
# codex root config
model = "codex-root-model" # inline comment
model_reasoning_effort = 'high'

[profiles.other]
model = "codex-section-trap"
model_reasoning_effort = "low"
""".write(to: fakeHome.appendingPathComponent(".codex/config.toml"), atomically: true, encoding: .utf8)

try JSONSerialization.data(withJSONObject: [
    "model": "claude-opus-4-7",
    "effortLevel": "high",
]).write(to: fakeHome.appendingPathComponent(".claude/settings.json"))

try """
default_model = "kimi-code/k-root"

[models."kimi-code/other"]
model = "other"

[secondary_model]
default_model = "kimi-code/k-trap"
""".write(to: fakeHome.appendingPathComponent(".kimi-code/config.toml"), atomically: true, encoding: .utf8)

let codexDef = OddjobCollector.resolveClientDefaults(runner: "codex", home: fakeHome, environment: [:])
check(codexDef.model == "codex-root-model" && codexDef.effort == "high",
      "Codex root TOML defaults mismatch: \(codexDef)")
let claudeDef = OddjobCollector.resolveClientDefaults(runner: "claude", home: fakeHome, environment: [:])
check(claudeDef.model == "claude-opus-4-7" && claudeDef.effort == "high",
      "Claude settings.json defaults mismatch: \(claudeDef)")
let kimiDef = OddjobCollector.resolveClientDefaults(runner: "kimi", home: fakeHome, environment: [:])
check(kimiDef.model == "kimi-code/k-root" && kimiDef.effort == nil,
      "Kimi root TOML defaults must ignore [secondary_model]: \(kimiDef)")

let noRootHome = tmpRoot.appendingPathComponent("no-root-home", isDirectory: true)
try fm.createDirectory(at: noRootHome.appendingPathComponent(".kimi-code"), withIntermediateDirectories: true)
try """
[secondary_model]
default_model = "kimi-code/section-only-trap"
""".write(to: noRootHome.appendingPathComponent(".kimi-code/config.toml"), atomically: true, encoding: .utf8)
let noRootKimi = OddjobCollector.resolveClientDefaults(runner: "kimi", home: noRootHome, environment: [:])
check(noRootKimi.model == nil && noRootKimi.effort == nil,
      "Section-only TOML keys must never be treated as root defaults: \(noRootKimi)")

let defProcs: [OSProcessEntry] = [
    OSProcessEntry(pid: 9901, ppid: 1, cpuPercent: 1.0, rssKB: 64_000, elapsedSeconds: 30, elapsedRaw: "00:30",
                   command: "/opt/homebrew/bin/codex exec -C \(repoDir.path) -"),
    OSProcessEntry(pid: 9902, ppid: 1, cpuPercent: 1.0, rssKB: 64_000, elapsedSeconds: 30, elapsedRaw: "00:30",
                   command: "/opt/kimi-code/bin/kimi -p 'audit'"),
    OSProcessEntry(pid: 9903, ppid: 1, cpuPercent: 1.0, rssKB: 64_000, elapsedSeconds: 30, elapsedRaw: "00:30",
                   command: "/usr/local/bin/claude -p 'audit'"),
    OSProcessEntry(pid: 9904, ppid: 1, cpuPercent: 1.0, rssKB: 64_000, elapsedSeconds: 30, elapsedRaw: "00:30",
                   command: "/opt/homebrew/bin/codex exec -C \(repoDir.path) -m explicit-override -"),
]
let defCfg = CollectorConfig(
    runsDirs: [], registryDirs: [],
    includeSystemProcesses: false, clientConfigHome: fakeHome
)
let defItems = try OddjobCollector().collect(config: defCfg, overrideProcesses: defProcs, now: Date(timeIntervalSince1970: nowTs))
check(defItems.first { $0.id == "proc-9901" }?.model == "codex-root-model" &&
      defItems.first { $0.id == "proc-9901" }?.effort == "high",
      "Raw codex without -m must inherit default model & effort")
check(defItems.first { $0.id == "proc-9902" }?.model == "kimi-code/k-root" &&
      defItems.first { $0.id == "proc-9902" }?.effort == nil,
      "Raw kimi without -m must inherit default model")
check(defItems.first { $0.id == "proc-9903" }?.model == "claude-opus-4-7" &&
      defItems.first { $0.id == "proc-9903" }?.effort == "high",
      "Raw claude without -m must inherit settings.json model & effort")
check(defItems.first { $0.id == "proc-9904" }?.model == "explicit-override",
      "Explicit -m on raw process must win over default")

// 8. OJE1 Binary E2EE Envelope: round-trip, tampered ciphertext, wrong sender key, replay msg_id, expired timestamp
let aliceId = DeviceIdentity.generate()
let bobId = DeviceIdentity.generate()
let eveId = DeviceIdentity.generate()
let aliceSignPubRaw = try aliceId.signPubRaw()
let bobEncPubRaw = try bobId.encPubRaw()
let eveSignPubRaw = try eveId.signPubRaw()

let reqHeader: [String: Any] = [
    "v": 1, "kind": "req", "method": "POST", "path": "/v1/jobs", "query": ["wait": "15"]
]
let reqBody = Data([0x00, 0x01, 0x02, 0xfe, 0xff] + Array("binary-git-bundle-payload".utf8))
let fixedNow: Int64 = 1_750_000_000
let fixedMsgId = OddjobCrypto.randomBytes(16)

let sealedEnv = try OJE1.seal(
    from: aliceId,
    toDeviceId: bobId.device_id,
    toEncPubRaw: bobEncPubRaw,
    header: reqHeader,
    body: reqBody,
    timestampSec: fixedNow,
    msgId: fixedMsgId
)
check(sealedEnv.count >= 184 && Data(sealedEnv.prefix(4)) == Data("OJE1".utf8), "OJE1 header layout")

let replayCache = ReplayCache(windowSec: 600)
let opened = try OJE1.open(sealedEnv, localIdentity: bobId, replayCache: replayCache, nowSec: fixedNow + 5) { sender in
    sender == aliceId.device_id ? aliceSignPubRaw : nil
}
check(opened.senderDeviceId == aliceId.device_id, "OJE1 sender_id mismatch")
check((opened.header["method"] as? String) == "POST" && (opened.header["path"] as? String) == "/v1/jobs", "OJE1 inner header mismatch")
check(opened.body == reqBody, "OJE1 inner binary body mismatch")

// Replay of exact same msg_id must be rejected
check((try? OJE1.open(sealedEnv, localIdentity: bobId, replayCache: replayCache, nowSec: fixedNow + 10) { sender in
    sender == aliceId.device_id ? aliceSignPubRaw : nil
}) == nil, "OJE1 replay msg_id must be rejected")

// Tampered ciphertext byte must fail (signature check fails before AEAD)
var tamperedCipher = sealedEnv
tamperedCipher[tamperedCipher.count - 5] ^= 0x5a
check((try? OJE1.open(tamperedCipher, localIdentity: bobId, replayCache: ReplayCache(), nowSec: fixedNow) { sender in
    sender == aliceId.device_id ? aliceSignPubRaw : nil
}) == nil, "OJE1 tampered ciphertext must be rejected")

// Wrong sender key must fail
check((try? OJE1.open(sealedEnv, localIdentity: bobId, replayCache: ReplayCache(), nowSec: fixedNow) { _ in
    eveSignPubRaw
}) == nil, "OJE1 wrong sender key must be rejected")

// Unauthorized / unknown sender must fail
check((try? OJE1.open(sealedEnv, localIdentity: bobId, replayCache: ReplayCache(), nowSec: fixedNow) { _ in nil }) == nil,
      "OJE1 unknown sender must be rejected")

// Wrong recipient identity must fail
check((try? OJE1.open(sealedEnv, localIdentity: eveId, replayCache: ReplayCache(), nowSec: fixedNow) { sender in
    sender == aliceId.device_id ? aliceSignPubRaw : nil
}) == nil, "OJE1 wrong recipient must be rejected")

// Expired timestamps (>300s past or >300s future) must fail
check((try? OJE1.open(sealedEnv, localIdentity: bobId, replayCache: ReplayCache(), nowSec: fixedNow + 301) { sender in
    sender == aliceId.device_id ? aliceSignPubRaw : nil
}) == nil, "OJE1 expired past timestamp must be rejected")
check((try? OJE1.open(sealedEnv, localIdentity: bobId, replayCache: ReplayCache(), nowSec: fixedNow - 301) { sender in
    sender == aliceId.device_id ? aliceSignPubRaw : nil
}) == nil, "OJE1 future timestamp skew must be rejected")

// Poll auth header self-certifying Ed25519 verification
let pollAuth = try OJE1.makePollAuthHeader(identity: bobId, timestampSec: fixedNow)
check(OJE1.verifyPollAuthHeader(pollAuth, expectedDeviceId: bobId.device_id, nowSec: fixedNow + 10), "Valid poll auth must verify")
check(!OJE1.verifyPollAuthHeader(pollAuth, expectedDeviceId: aliceId.device_id, nowSec: fixedNow + 10), "Poll auth with wrong device_id must fail")
check(!OJE1.verifyPollAuthHeader(pollAuth, expectedDeviceId: bobId.device_id, nowSec: fixedNow + 305), "Expired poll auth must fail")

// 9. MITM-proof oj1: pairing crypto round-trip & tampered offer / bad signature rejection
let kPair = OddjobCrypto.randomBytes(16)
let pairSession = try PairProtocol.deriveSession(kPair: kPair)
check(pairSession.slotId.count == 24, "slot_id must be 24 lowercase hex chars")

let pairTokenStr = try PairProtocol.encodeToken(kPair: kPair, relayURL: "https://relay.example.com", lanURLs: ["http://192.168.1.20:47621"])
check(pairTokenStr.hasPrefix("oj1:"), "Pair token must start with oj1:")
let decodedPairToken = try PairProtocol.decodeToken(pairTokenStr)
check(decodedPairToken.kPair == kPair && decodedPairToken.relayURL == "https://relay.example.com" &&
      decodedPairToken.lanURLs == ["http://192.168.1.20:47621"], "Pair token round-trip mismatch")

let workerOffer = PairOffer(
    v: 1,
    device_id: bobId.device_id,
    hostname: "studio-worker",
    platform: "darwin",
    arch: "arm64",
    sign_pub: bobId.sign_pub,
    enc_pub: bobId.enc_pub,
    lan_urls: ["http://192.168.1.20:47621"],
    relay_url: "https://relay.example.com",
    slots: 4,
    tags: ["macos", "arm64"]
)
let sealedOffer = try PairProtocol.sealOffer(workerOffer, slotId: pairSession.slotId, kOffer: pairSession.kOffer)
let openedOffer = try PairProtocol.openOffer(sealedOffer, slotId: pairSession.slotId, kOffer: pairSession.kOffer)
check(openedOffer.device_id == bobId.device_id && openedOffer.slots == 4 && openedOffer.hostname == "studio-worker", "PairOffer round-trip mismatch")

// Tampered offer must fail AEAD authentication
var offerRaw = OddjobCrypto.base64URLDecode(sealedOffer)!
offerRaw[offerRaw.count - 3] ^= 0xff
let tamperedOffer = OddjobCrypto.base64URLEncode(offerRaw)
check((try? PairProtocol.openOffer(tamperedOffer, slotId: pairSession.slotId, kOffer: pairSession.kOffer)) == nil,
      "Tampered PairOffer must be rejected")

// Wrong slotId AAD must fail AEAD authentication
check((try? PairProtocol.openOffer(sealedOffer, slotId: "000000000000000000000000", kOffer: pairSession.kOffer)) == nil,
      "PairOffer opened with wrong slot AAD must be rejected")

// Accept sign + seal + open round-trip + bad signature rejection
let acceptSig = try PairProtocol.signAccept(identity: aliceId, slotId: pairSession.slotId, workerDeviceId: bobId.device_id)
let clientAccept = PairAccept(
    v: 1, device_id: aliceId.device_id, hostname: "air-client", platform: "darwin", arch: "arm64",
    sign_pub: aliceId.sign_pub, enc_pub: aliceId.enc_pub, sig: acceptSig
)
let sealedAccept = try PairProtocol.sealAccept(clientAccept, slotId: pairSession.slotId, kAccept: pairSession.kAccept)
let openedAccept = try PairProtocol.openAccept(sealedAccept, slotId: pairSession.slotId, expectedWorkerDeviceId: bobId.device_id, kAccept: pairSession.kAccept)
check(openedAccept.device_id == aliceId.device_id && openedAccept.hostname == "air-client", "PairAccept round-trip mismatch")
check((try? PairProtocol.openAccept(sealedAccept, slotId: pairSession.slotId, expectedWorkerDeviceId: eveId.device_id, kAccept: pairSession.kAccept)) == nil,
      "PairAccept bound to wrong worker device_id must be rejected")

// 10. Proxy bypass guardrail: private LAN / .local / localhost -> true; public relay / 198.18 -> false
for bypassURL in [
    "http://localhost:47621/v1/e2ee",
    "http://127.0.0.1:47621/v1/e2ee",
    "http://192.168.1.50:47621/v1/e2ee",
    "http://10.0.0.8:47621/v1/e2ee",
    "http://172.16.4.2:47621/v1/e2ee",
    "http://100.64.12.34:47621/v1/e2ee",
    "http://169.254.1.2:47621/v1/e2ee",
    "http://mac-studio.local:47621/v1/e2ee",
    "http://[::1]:47621/v1/e2ee",
] {
    check(RemoteDispatch.shouldBypassSystemProxy(url: URL(string: bypassURL)!), "Expected proxy bypass for \(bypassURL)")
}
for systemProxyURL in [
    "https://relay.example.com/v1/relay/call",
    "https://1.2.3.4:443/v1/relay/call",
    "https://8.8.8.8/v1/health",
    "http://198.18.0.1:47621/v1/e2ee",
    "https://example.com/v1/relay/poll",
] {
    check(!RemoteDispatch.shouldBypassSystemProxy(url: URL(string: systemProxyURL)!), "Must NOT bypass system proxy for \(systemProxyURL)")
}

// Backward-compatible TargetEntry decoding (legacy Bearer + new E2EE relay-only)
let legacyTargetJSON = Data(#"{"url":"http://127.0.0.1:47621","fallback_url":"http://100.64.0.1:47621","token_file":"/tmp/k","slots":2,"tags":["macos"]}"#.utf8)
let legacyEntry = try JSONDecoder().decode(TargetEntry.self, from: legacyTargetJSON)
check(legacyEntry.url == "http://127.0.0.1:47621" && legacyEntry.fallback_url == "http://100.64.0.1:47621" && legacyEntry.device_id == nil, "Legacy TargetEntry decode")

let e2eeTargetJSON = Data(#"{"relay_url":"https://relay.example.com","lan_urls":[],"device_id":"\#(bobId.device_id)","sign_pub":"\#(bobId.sign_pub)","enc_pub":"\#(bobId.enc_pub)","slots":4,"tags":["linux","x64"]}"#.utf8)
let e2eeEntry = try JSONDecoder().decode(TargetEntry.self, from: e2eeTargetJSON)
check(e2eeEntry.url == nil && e2eeEntry.relay_url == "https://relay.example.com" && e2eeEntry.device_id == bobId.device_id, "E2EE TargetEntry decode")

print("OddjobChecks PASS")
