import AppKit
import OddjobCore
import SwiftUI

// MARK: - Store

enum MonitorTab: Int, CaseIterable {
    case active = 0
    case history = 1

    var title: String {
        switch self {
        case .active: return "进行中"
        case .history: return "历史"
        }
    }
}

private final class DirectoryWatchHub: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.openadam.oddjob.dir-watch", qos: .utility)
    private var sources: [DispatchSourceFileSystemObject] = []

    init(directories: [URL], onChange: @escaping @Sendable () -> Void) {
        for dir in directories {
            let fd = open(dir.path, O_EVTONLY | O_CLOEXEC)
            guard fd >= 0 else { continue }
            let source = DispatchSource.makeFileSystemObjectSource(
                fileDescriptor: fd,
                eventMask: [.write, .rename, .delete, .extend],
                queue: queue
            )
            source.setEventHandler(handler: onChange)
            source.setCancelHandler { close(fd) }
            source.resume()
            sources.append(source)
        }
    }

    deinit {
        for source in sources {
            source.cancel()
        }
    }
}

@MainActor
final class OddjobStore: ObservableObject {
    @Published var items: [AgentSessionItem] = []
    @Published private(set) var scanError: String?
    @Published var tab: MonitorTab = .active
    @Published var query: String = ""
    @Published var expandedID: AgentSessionItem.ID?
    @Published var isWindowVisible = false
    @Published var isMenuVisible = false
    @Published var detailCache: [String: AgentJobDetail] = [:]

    private let collector = OddjobCollector()
    private let isDemoMode: Bool
    private let demoDetails: [String: AgentJobDetail]
    private var pollTask: Task<Void, Never>?
    private var watcherDebounceTask: Task<Void, Never>?
    private var dirWatchHub: DirectoryWatchHub?
    private var lastRefreshAt: Date = .distantPast

    init(demoItems: [AgentSessionItem]? = nil, demoDetails: [String: AgentJobDetail] = [:]) {
        self.isDemoMode = demoItems != nil
        self.demoDetails = demoDetails
        if let demoItems {
            self.items = demoItems
        } else {
            dirWatchHub = DirectoryWatchHub(directories: CollectorConfig.watchedDirectories) { [weak self] in
                Task { @MainActor [weak self] in
                    self?.scheduleWatcherRefresh()
                }
            }
            refreshNow()
        }
    }

    private func isLive(_ item: AgentSessionItem) -> Bool {
        item.status == .running || item.status == .stalled || item.status == .notifying
    }

    var liveItems: [AgentSessionItem] {
        items
            .filter(isLive)
            .sorted { $0.sortTimestamp > $1.sortTimestamp }
    }

    var historyItems: [AgentSessionItem] {
        items
            .filter { !isLive($0) }
            .sorted { $0.sortTimestamp > $1.sortTimestamp }
    }

    var liveCount: Int {
        liveItems.count
    }

    var menuBarBadgeText: String? {
        liveCount > 0 ? "\(liveCount)" : nil
    }

    func matchesQuery(_ item: AgentSessionItem) -> Bool {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return true }
        return item.title.lowercased().contains(q)
            || item.executor.lowercased().contains(q)
            || item.runner.lowercased().contains(q)
            || (item.model?.lowercased().contains(q) ?? false)
            || (item.effort?.lowercased().contains(q) ?? false)
            || item.workspaceName.lowercased().contains(q)
            || (item.branch?.lowercased().contains(q) ?? false)
            || item.worktreePath.lowercased().contains(q)
            || (item.activeChildCommand?.lowercased().contains(q) ?? false)
    }

    var filteredLiveItems: [AgentSessionItem] { liveItems }
    var filteredHistoryItems: [AgentSessionItem] { historyItems.filter(matchesQuery) }

    var pollInterval: TimeInterval {
        (isWindowVisible || isMenuVisible || !liveItems.isEmpty) ? 2.5 : 30.0
    }

    private func scheduleWatcherRefresh() {
        watcherDebounceTask?.cancel()
        watcherDebounceTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(250)) } catch { return }
            guard !Task.isCancelled else { return }
            self?.refreshNow()
        }
    }

    func refreshNow() {
        guard !isDemoMode else { return }
        startPollingLoop(immediate: true)
    }

    private var isPollingFast: Bool { pollInterval < 5 }

    func setWindowVisible(_ visible: Bool) {
        let wasFast = isPollingFast
        isWindowVisible = visible
        guard !isDemoMode else { return }
        if visible && Date().timeIntervalSince(lastRefreshAt) > 1.5 {
            startPollingLoop(immediate: true)
        } else if wasFast != isPollingFast {
            startPollingLoop(immediate: false)
        }
    }

    func setMenuVisible(_ visible: Bool) {
        let wasFast = isPollingFast
        isMenuVisible = visible
        guard !isDemoMode else { return }
        if visible && Date().timeIntervalSince(lastRefreshAt) > 1.5 {
            startPollingLoop(immediate: true)
        } else if wasFast != isPollingFast {
            startPollingLoop(immediate: false)
        }
    }

    func toggleExpanded(_ item: AgentSessionItem) {
        if expandedID == item.id {
            expandedID = nil
        } else {
            expandedID = item.id
            loadDetailIfNeeded(for: item)
        }
    }

    func detail(for item: AgentSessionItem) -> AgentJobDetail? {
        demoDetails[item.id] ?? detailCache[item.id]
    }

    func loadDetailIfNeeded(for item: AgentSessionItem) {
        if demoDetails[item.id] != nil || item.jobDir == nil { return }
        let isItemLive = isLive(item)
        if !isItemLive && detailCache[item.id] != nil { return }
        let collector = self.collector
        Task { [weak self] in
            let loaded = await Task.detached(priority: .userInitiated) {
                collector.loadJobDetail(for: item)
            }.value
            guard let self else { return }
            self.detailCache[item.id] = loaded
        }
    }

    private func startPollingLoop(immediate: Bool) {
        pollTask?.cancel()
        let collector = self.collector
        let firstInterval = pollInterval
        pollTask = Task { [weak self] in
            if !immediate {
                do { try await Task.sleep(for: .seconds(firstInterval)) } catch { return }
            }
            while !Task.isCancelled {
                guard let self else { return }
                let result = await Task.detached(priority: .utility) {
                    try collector.collect()
                }.result
                guard !Task.isCancelled else { return }
                switch result {
                case .success(let snapshot):
                    self.items = snapshot
                    self.scanError = nil
                case .failure(let error):
                    self.items = []
                    self.scanError = error.localizedDescription
                }
                self.lastRefreshAt = Date()
                do {
                    try await Task.sleep(for: .seconds(self.pollInterval))
                } catch {
                    return
                }
            }
        }
    }
}

// MARK: - Theme & Read-Only Display Helpers

private enum DeskTheme {
    static let canvasLight = Color(red: 0xF7 / 255, green: 0xF8 / 255, blue: 0xFA / 255)
    static let canvasDark = Color(red: 0x12 / 255, green: 0x14 / 255, blue: 0x19 / 255)
    static let cardDark = Color(red: 0x1A / 255, green: 0x1D / 255, blue: 0x24 / 255)
    static let cardDarkHover = Color(red: 0x20 / 255, green: 0x24 / 255, blue: 0x2D / 255)
    static let inkLight = Color(red: 0x0F / 255, green: 0x17 / 255, blue: 0x2A / 255)
    static let inkDark = Color(red: 0xE6 / 255, green: 0xEA / 255, blue: 0xF2 / 255)

    static func canvas(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? canvasDark : canvasLight
    }

    static func card(_ scheme: ColorScheme, hovering: Bool = false) -> Color {
        if scheme == .dark { return hovering ? cardDarkHover : cardDark }
        return hovering ? Color(red: 0xFE / 255, green: 0xFE / 255, blue: 0xFF / 255) : .white
    }

    static func ink(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? inkDark : inkLight
    }

    static func border(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.075) : Color(red: 0.06, green: 0.09, blue: 0.16).opacity(0.065)
    }

    static func dotColor(for item: AgentSessionItem) -> Color {
        switch item.status {
        case .running, .notifying:
            return Color(red: 0.16, green: 0.72, blue: 0.42)
        case .stalled:
            return Color(red: 0.90, green: 0.56, blue: 0.16)
        case .failed:
            return Color(red: 0.82, green: 0.36, blue: 0.34)
        case .delivered, .callbackMissing, .cancelled:
            if item.status != .cancelled, (item.exitCode ?? 0) != 0 {
                return Color(red: 0.82, green: 0.36, blue: 0.34)
            }
            return Color.secondary.opacity(0.36)
        }
    }

    static func cardBorder(scheme: ColorScheme, hovering: Bool) -> Color {
        hovering ? Color.primary.opacity(0.12) : border(scheme)
    }
}

private func memoryLabel(_ mb: Double) -> String {
    if mb >= 1024.0 { return String(format: "%.2f GB", mb / 1024.0) }
    return String(format: "%.0f MB", max(1, mb))
}

private func cleanModelDisplay(for item: AgentSessionItem) -> String? {
    guard let raw = item.model?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
        return nil
    }
    if item.runner == "kimi", raw.lowercased().hasPrefix("kimi-code/") {
        return String(raw.dropFirst("kimi-code/".count))
    }
    return raw
}

private func cleanEffortDisplay(for item: AgentSessionItem) -> String? {
    guard let raw = item.effort?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
        return nil
    }
    let lowered = raw.lowercased()
    if let model = cleanModelDisplay(for: item)?.lowercased(), model.hasSuffix("-\(lowered)") {
        return nil
    }
    return lowered
}

private func sessionDisplay(for item: AgentSessionItem, maxChars: Int) -> String {
    let raw = item.title.trimmingCharacters(in: .whitespacesAndNewlines)
    let base: String
    if raw.isEmpty || (item.jobDir == nil && raw == item.workspaceName) {
        base = "终端直启"
    } else {
        base = raw
    }
    guard maxChars >= 4, base.count > maxChars else { return base }
    return String(base.prefix(maxChars - 1)) + "…"
}

private func historyAbnormalNote(for item: AgentSessionItem) -> String? {
    switch item.status {
    case .running, .stalled, .notifying:
        return nil
    case .cancelled:
        return "已停止"
    case .failed:
        if item.timedOut { return "超时" }
        if item.verifyStatus == "failed" { return "未通过" }
        return "异常退出"
    case .delivered, .callbackMissing:
        if item.timedOut { return "超时" }
        if (item.exitCode ?? 0) != 0 {
            return item.verifyStatus == "failed" ? "未通过" : "异常退出"
        }
        return nil
    }
}

private func formatClockTime(_ timestamp: Double) -> String {
    let fmt = DateFormatter()
    fmt.dateFormat = "HH:mm"
    return fmt.string(from: Date(timeIntervalSince1970: timestamp))
}

private func formatHistoryTime(_ timestamp: Double) -> String {
    let date = Date(timeIntervalSince1970: timestamp)
    let cal = Calendar.current
    let clock = formatClockTime(timestamp)
    if cal.isDateInToday(date) { return "今天 \(clock)" }
    if cal.isDateInYesterday(date) { return "昨天 \(clock)" }
    let fmt = DateFormatter()
    fmt.dateFormat = "MM-dd HH:mm"
    return fmt.string(from: date)
}

private func splitCommitLine(_ raw: String) -> (sha: String, subject: String) {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let spaceIdx = trimmed.firstIndex(of: " ") else {
        return ("", trimmed)
    }
    let sha = String(trimmed[..<spaceIdx])
    let subject = String(trimmed[trimmed.index(after: spaceIdx)...]).trimmingCharacters(in: .whitespaces)
    if sha.count >= 6 && sha.count <= 12 && sha.allSatisfy(\.isHexDigit) {
        return (String(sha.prefix(7)), subject.isEmpty ? trimmed : subject)
    }
    return ("", trimmed)
}

final class HitFrameRecorder {
    var frames: [String: CGRect] = [:]
}

private struct HitFrameModifier: ViewModifier {
    let key: String
    let recorder: HitFrameRecorder?

    func body(content: Content) -> some View {
        content.background {
            if let recorder {
                GeometryReader { geo in
                    let rect = geo.frame(in: .named("monitorWindow"))
                    Color.clear
                        .onAppear { recorder.frames[key] = rect }
                        .onChange(of: rect) { _, newValue in recorder.frames[key] = newValue }
                }
            }
        }
    }
}

// MARK: - Read-Only Shell-First Row Card

private struct SessionRowCard: View {
    @ObservedObject var store: OddjobStore
    let item: AgentSessionItem
    var hitRecorder: HitFrameRecorder?

    @State private var isHovering = false
    @Environment(\.colorScheme) private var colorScheme

    private var isExpanded: Bool { store.expandedID == item.id }
    private var isLive: Bool {
        item.status == .running || item.status == .stalled || item.status == .notifying
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            primaryRow
            if isExpanded {
                detailDrawer
                    .padding(.top, 12)
            }
        }
        .padding(.horizontal, 15)
        .padding(.vertical, 12)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(DeskTheme.card(colorScheme, hovering: isHovering))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(DeskTheme.cardBorder(scheme: colorScheme, hovering: isHovering), lineWidth: 1)
        )
        .shadow(
            color: Color.black.opacity(colorScheme == .dark ? 0.18 : (isHovering ? 0.045 : 0.02)),
            radius: isHovering ? 8 : 5, x: 0, y: 2
        )
        .onHover { hovering in
            withAnimation(.easeOut(duration: 0.12)) { isHovering = hovering }
        }
    }

    // Layer 1: Single dark anchor (Project) on left, grouped [dot + truncated gray session] behind it,
    // and all-gray Shell + Model + subtle Effort + Duration on right.
    private var primaryRow: some View {
        HStack(spacing: 10) {
            HStack(spacing: 10) {
                Text(item.workspaceName)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(DeskTheme.ink(colorScheme))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .layoutPriority(3)

                HStack(spacing: 5) {
                    Circle()
                        .fill(DeskTheme.dotColor(for: item))
                        .frame(width: 5, height: 5)

                    Text(sessionDisplay(for: item, maxChars: 18))
                        .font(.system(size: 12, weight: .regular))
                        .foregroundStyle(.secondary.opacity(0.66))
                        .lineLimit(1)
                        .truncationMode(.tail)

                    if let abnormal = historyAbnormalNote(for: item) {
                        Text(abnormal)
                            .font(.system(size: 11.5, weight: .regular))
                            .foregroundStyle(
                                item.status == .cancelled
                                    ? Color.secondary.opacity(0.72)
                                    : Color(red: 0.80, green: 0.34, blue: 0.32).opacity(0.84)
                            )
                            .fixedSize()
                    }
                }
            }
            .layoutPriority(2)

            Spacer(minLength: 12)

            HStack(spacing: 8) {
                Text(item.executor)
                    .font(.system(size: 12, weight: .regular))
                    .foregroundStyle(.secondary.opacity(0.72))
                    .fixedSize()

                if let model = cleanModelDisplay(for: item) {
                    Text(model)
                        .font(.system(size: 12, weight: .regular))
                        .foregroundStyle(.secondary.opacity(0.64))
                        .lineLimit(1)
                        .truncationMode(.tail)
                }

                if let effort = cleanEffortDisplay(for: item) {
                    Text(effort)
                        .font(.system(size: 10.5, weight: .regular))
                        .foregroundStyle(.secondary.opacity(0.60))
                        .padding(.horizontal, 6)
                        .frame(height: 17)
                        .background(Capsule().fill(Color.primary.opacity(0.045)))
                        .fixedSize()
                }

                Text(item.elapsedDisplay)
                    .font(.system(size: 12, design: .monospaced).monospacedDigit())
                    .foregroundStyle(.secondary.opacity(0.70))
                    .frame(minWidth: 48, alignment: .trailing)
                    .fixedSize()

                LucideIcon(kind: isExpanded ? .chevronDown : .chevronRight, size: 12.5, lineWidth: 1.75)
                    .foregroundStyle(.tertiary)
                    .frame(width: 18, height: 20)
            }
        }
        .frame(minHeight: 22)
        .contentShape(Rectangle())
        .onTapGesture {
            withAnimation(.easeOut(duration: 0.16)) {
                store.toggleExpanded(item)
            }
        }
        .accessibilityLabel(isExpanded ? "收起 \(item.workspaceName) 详情" : "展开 \(item.workspaceName) 详情")
        .modifier(HitFrameModifier(key: "\(item.id)#row", recorder: hitRecorder))
    }

    // Layer 2: Boxless, smooth-flowing details — 3-column key facts, vertical commit timeline, quiet path footer.
    @ViewBuilder
    private var detailDrawer: some View {
        let detail = store.detail(for: item)
        let commits = Array((detail?.commits ?? []).prefix(5))

        VStack(alignment: .leading, spacing: 14) {
            Divider().overlay(DeskTheme.border(colorScheme))

            HStack(alignment: .top, spacing: 18) {
                factColumn(
                    label: isLive ? "当前动态" : "执行结果",
                    value: statusFactValue,
                    monospaced: false
                )
                .frame(maxWidth: .infinity, alignment: .leading)

                factColumn(
                    label: "代码分支",
                    value: branchFactValue,
                    monospaced: true
                )
                .frame(maxWidth: .infinity, alignment: .leading)

                factColumn(
                    label: isLive ? "启动与内存" : "完成时间",
                    value: timeFactValue,
                    monospaced: false
                )
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            if !commits.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(commits.enumerated()), id: \.offset) { idx, raw in
                        let parsed = splitCommitLine(raw)
                        let isFirst = idx == 0
                        let isLast = idx == commits.count - 1
                        HStack(alignment: .center, spacing: 10) {
                            ZStack {
                                VStack(spacing: 0) {
                                    Rectangle()
                                        .fill(isFirst ? Color.clear : DeskTheme.border(colorScheme))
                                        .frame(width: 1)
                                    Rectangle()
                                        .fill(isLast ? Color.clear : DeskTheme.border(colorScheme))
                                        .frame(width: 1)
                                }
                                Circle()
                                    .fill(DeskTheme.card(colorScheme))
                                    .frame(width: 7, height: 7)
                                    .overlay(
                                        Circle()
                                            .strokeBorder(Color.secondary.opacity(0.42), lineWidth: 1.25)
                                    )
                            }
                            .frame(width: 10, height: 24)

                            Text(parsed.subject)
                                .font(.system(size: 12))
                                .foregroundStyle(DeskTheme.ink(colorScheme).opacity(0.84))
                                .lineLimit(1)
                                .truncationMode(.tail)

                            Spacer(minLength: 10)

                            if !parsed.sha.isEmpty {
                                Text(parsed.sha)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.tertiary)
                                    .fixedSize()
                            }
                        }
                    }
                }
                .padding(.leading, 1)
            }

            if !item.worktreePath.isEmpty {
                HStack(spacing: 6) {
                    LucideIcon(kind: .folder, size: 11.5, lineWidth: 1.6)
                        .foregroundStyle(.tertiary)
                    Text(item.worktreePath)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary.opacity(0.65))
                        .textSelection(.enabled)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        }
        .onAppear { store.loadDetailIfNeeded(for: item) }
    }

    private func factColumn(label: String, value: String, monospaced: Bool) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(.tertiary)
            Text(value)
                .font(monospaced ? .system(size: 11.5, design: .monospaced) : .system(size: 12, weight: .medium))
                .foregroundStyle(DeskTheme.ink(colorScheme).opacity(0.84))
                .lineLimit(1)
                .truncationMode(.tail)
        }
    }

    private var statusFactValue: String {
        if isLive {
            if item.verifyStatus == "verifying" { return "自动验收检查中" }
            if item.verifyStatus == "repairing" { return "自动修复重试中" }
            if let child = item.activeChildCommand, !child.isEmpty { return child }
            if item.status == .stalled { return "等待输出响应" }
            return "正在执行"
        }
        if item.status == .cancelled { return "已停止" }
        if item.timedOut { return "运行超时（退出码 124）" }
        if item.status == .failed || (item.exitCode ?? 0) != 0 {
            if item.verifyStatus == "failed" {
                return item.verifyAttempts > 0 ? "自动修复 \(item.verifyAttempts) 次后未通过" : "自动验收未通过"
            }
            if let code = item.exitCode { return "异常退出（退出码 \(code)）" }
            return "异常退出"
        }
        if item.verifyStatus == "passed" {
            return item.verifyAttempts > 0 ? "自动修复 \(item.verifyAttempts) 次后通过" : "已完成 · 验收通过"
        }
        return "正常完成"
    }

    private var branchFactValue: String {
        let base: String
        if let branch = item.branch, !branch.isEmpty, branch != "HEAD" {
            base = branch
        } else {
            base = "默认工作树"
        }
        if let commits = item.commitDelta, commits > 0 {
            return "\(base) · +\(commits) 提交"
        }
        return base
    }

    private var timeFactValue: String {
        if isLive {
            let start = "\(formatClockTime(item.sortTimestamp)) 启动"
            if item.memoryMB > 0.1 {
                return "\(start) · \(memoryLabel(item.memoryMB))"
            }
            return start
        }
        return formatHistoryTime(item.sortTimestamp)
    }
}

// MARK: - Monitor Window

struct AgentMonitorWindowView: View {
    @ObservedObject var store: OddjobStore
    var hitRecorder: HitFrameRecorder? = nil

    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            contentArea
        }
        .coordinateSpace(name: "monitorWindow")
        .frame(minWidth: 560, minHeight: 360)
        .background(DeskTheme.canvas(colorScheme))
        .onAppear { store.setWindowVisible(true) }
        .onDisappear { store.setWindowVisible(false) }
        .background {
            Group {
                Button("") {
                    withAnimation(.easeOut(duration: 0.15)) { store.tab = .history }
                }
                .keyboardShortcut("f", modifiers: .command)
                Button("") {
                    store.refreshNow()
                }
                .keyboardShortcut("r", modifiers: .command)
            }
            .opacity(0)
            .allowsHitTesting(false)
        }
    }

    private var headerBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 3) {
                tabButton(
                    .active,
                    title: "进行中",
                    count: store.liveCount > 0 ? store.liveCount : nil,
                    hitKey: "tab:active"
                )
                tabButton(
                    .history,
                    title: "历史",
                    count: nil,
                    hitKey: "tab:history"
                )
            }
            .padding(3)
            .background(Capsule().fill(Color.primary.opacity(0.05)))
            .fixedSize()

            Spacer(minLength: 8)

            if store.tab == .history {
                HStack(spacing: 6) {
                    LucideIcon(kind: .search, size: 12.5)
                        .foregroundStyle(.tertiary)
                    TextField("搜索项目、会话或模型", text: $store.query)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12))
                        .foregroundStyle(DeskTheme.ink(colorScheme))
                    if !store.query.isEmpty {
                        Button {
                            store.query = ""
                        } label: {
                            LucideIcon(kind: .x, size: 11.5, lineWidth: 1.8)
                                .foregroundStyle(.secondary)
                                .frame(width: 18, height: 18)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help("清空搜索")
                    }
                }
                .padding(.horizontal, 10)
                .frame(width: 196, height: 28)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(DeskTheme.card(colorScheme)))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(DeskTheme.border(colorScheme), lineWidth: 1))
                .modifier(HitFrameModifier(key: "header:search", recorder: hitRecorder))
            }
        }
        .padding(.horizontal, 18)
        .padding(.top, 14)
        .padding(.bottom, 6)
    }

    private func tabButton(_ tab: MonitorTab, title: String, count: Int?, hitKey: String) -> some View {
        let selected = store.tab == tab
        return Button {
            withAnimation(.easeOut(duration: 0.14)) { store.tab = tab }
        } label: {
            HStack(spacing: 5) {
                Text(title)
                    .font(.system(size: 12, weight: selected ? .semibold : .medium))
                    .foregroundStyle(selected ? DeskTheme.ink(colorScheme) : Color.secondary)
                if let count {
                    Text("\(count)")
                        .font(.system(size: 11, weight: .medium).monospacedDigit())
                        .foregroundStyle(selected ? DeskTheme.ink(colorScheme).opacity(0.65) : Color.secondary.opacity(0.75))
                }
            }
            .padding(.horizontal, 12)
            .frame(height: 27)
            .background(Capsule().fill(selected ? DeskTheme.card(colorScheme) : Color.clear))
            .overlay(Capsule().strokeBorder(selected ? DeskTheme.border(colorScheme) : Color.clear, lineWidth: 1))
            .shadow(color: selected ? Color.black.opacity(0.05) : .clear, radius: 2, y: 1)
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .modifier(HitFrameModifier(key: hitKey, recorder: hitRecorder))
    }

    @ViewBuilder
    private var contentArea: some View {
        let rows = store.tab == .active ? store.filteredLiveItems : store.filteredHistoryItems

        if rows.isEmpty {
            VStack(spacing: 10) {
                ZStack {
                    Circle()
                        .fill(DeskTheme.card(colorScheme))
                        .frame(width: 48, height: 48)
                        .overlay(Circle().strokeBorder(DeskTheme.border(colorScheme), lineWidth: 1))
                    LucideIcon(kind: store.scanError != nil ? .triangleAlert : .activity, size: 20, lineWidth: 1.6)
                        .foregroundStyle(Color.secondary)
                }
                Text(store.scanError ?? (store.tab == .active ? "当前没有运行中的任务" : "暂无历史记录"))
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .padding(.bottom, 24)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 9) {
                    ForEach(rows) { item in
                        SessionRowCard(store: store, item: item, hitRecorder: hitRecorder)
                    }
                }
                .padding(.horizontal, 18)
                .padding(.top, 8)
                .padding(.bottom, 18)
            }
        }
    }
}

// MARK: - Menu Bar Dropdown

struct MenuBarDropdownView: View {
    @ObservedObject var store: OddjobStore
    @Environment(\.openWindow) private var openWindow
    @Environment(\.colorScheme) private var colorScheme

    private func openMonitor(selecting itemID: AgentSessionItem.ID? = nil) {
        if let itemID {
            store.tab = .active
            store.expandedID = itemID
        }
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            let live = store.liveItems
            if live.isEmpty {
                Text(store.scanError ?? "当前没有运行中的任务")
                    .font(.system(size: 12.5))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 12)
            } else {
                ForEach(live.prefix(6)) { item in
                    dropdownRow(for: item)
                }
                if live.count > 6 {
                    Button { openMonitor() } label: {
                        Text("另有 \(live.count - 6) 项…")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            Divider()
                .overlay(DeskTheme.border(colorScheme))
                .padding(.vertical, 2)

            HStack(spacing: 12) {
                Button { openMonitor() } label: {
                    Text("打开窗口")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(DeskTheme.ink(colorScheme).opacity(0.84))
                        .padding(.horizontal, 6)
                        .frame(minHeight: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Spacer()

                Button { NSApp.terminate(nil) } label: {
                    Text("退出")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .frame(minHeight: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 2)
        }
        .padding(10)
        .frame(width: 388)
        .background(DeskTheme.canvas(colorScheme))
        .onAppear { store.setMenuVisible(true) }
        .onDisappear { store.setMenuVisible(false) }
    }

    private func dropdownRow(for item: AgentSessionItem) -> some View {
        Button { openMonitor(selecting: item.id) } label: {
            HStack(spacing: 7) {
                Text(item.workspaceName)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(DeskTheme.ink(colorScheme))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .layoutPriority(3)

                HStack(spacing: 4.5) {
                    Circle()
                        .fill(DeskTheme.dotColor(for: item))
                        .frame(width: 4.5, height: 4.5)

                    Text(sessionDisplay(for: item, maxChars: 13))
                        .font(.system(size: 11.5, weight: .regular))
                        .foregroundStyle(.secondary.opacity(0.64))
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .padding(.leading, 2)

                Spacer(minLength: 10)

                Text(item.executor)
                    .font(.system(size: 11.5, weight: .regular))
                    .foregroundStyle(.secondary.opacity(0.72))
                    .fixedSize()

                if let model = cleanModelDisplay(for: item) {
                    Text(model)
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary.opacity(0.64))
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .layoutPriority(1)
                }

                Text(item.elapsedDisplay)
                    .font(.system(size: 11.5, design: .monospaced).monospacedDigit())
                    .foregroundStyle(.secondary.opacity(0.70))
                    .fixedSize()
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(DeskTheme.card(colorScheme))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(DeskTheme.border(colorScheme), lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Screenshot Verification Harness (--render-screenshots <dir>)

@MainActor
enum ScreenshotHarness {
    private static func fail(_ message: String) -> Never {
        FileHandle.standardError.write(Data("ScreenshotHarness FAIL: \(message)\n".utf8))
        exit(1)
    }

    static func runIfRequested() -> Bool {
        let args = CommandLine.arguments
        guard let idx = args.firstIndex(of: "--render-screenshots"), idx + 1 < args.count else {
            return false
        }
        NSApplication.shared.setActivationPolicy(.accessory)
        let outDir = URL(fileURLWithPath: args[idx + 1], isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
        } catch {
            fail("cannot create output dir: \(error.localizedDescription)")
        }

        checkLucideGlyphs()

        let size = CGSize(width: 680, height: 460)
        for spec in makeMonitorSpecs() {
            renderWindow(
                view: spec.view,
                size: size,
                dark: spec.dark,
                to: outDir.appendingPathComponent(spec.name)
            )
        }

        let dropdownStore = OddjobStore(demoItems: demoItems(now: Date().timeIntervalSince1970))
        renderFittingWidthWindow(
            view: MenuBarDropdownView(store: dropdownStore).environment(\.colorScheme, .light),
            width: 388,
            dark: false,
            to: outDir.appendingPathComponent("menubar-dropdown-light.png")
        )

        let barPreview = HStack(spacing: 40) {
            Image(nsImage: OddjobApp.menuBarIcon)
            HStack(spacing: 4) {
                Image(nsImage: OddjobApp.menuBarIcon)
                Text("3").font(.system(size: 12, weight: .medium).monospacedDigit())
            }
        }
        .foregroundStyle(.white)
        .padding(.horizontal, 24)
        .frame(width: 360, height: 56)
        .background(Color(red: 0.14, green: 0.16, blue: 0.20))
        .environment(\.colorScheme, .dark)
        renderWindow(
            view: barPreview,
            size: CGSize(width: 360, height: 56),
            dark: true,
            to: outDir.appendingPathComponent("menubar-preview.png")
        )

        checkHitRegions()
        return true
    }

    private static func checkLucideGlyphs() {
        for kind in LucideGlyphKind.allCases {
            guard let path = kind.localPath24 else {
                fail("Lucide path failed to parse: \(kind)")
            }
            let bounds = path.boundingRect
            let vals = [bounds.origin.x, bounds.origin.y, bounds.width, bounds.height]
            guard vals.allSatisfy(\.isFinite), !bounds.isEmpty,
                  bounds.width > 4, bounds.height > 4 else {
                fail("Lucide glyph bounding box invalid for \(kind): \(bounds)")
            }
        }
    }

    private static func makeMonitorSpecs() -> [(name: String, view: AnyView, dark: Bool)] {
        let now = Date().timeIntervalSince1970
        let items = demoItems(now: now)
        let expandedDetail = AgentJobDetail(
            fullMessage: nil,
            stderrTail: nil,
            commits: [
                "9f3c2a1 refactor: simplify canvas layer cache",
                "b71d004 feat: wire official lucide path renderer",
                "4e8a62c test: cover viewport hit-test bounds",
            ],
            headSha: "9f3c2a1b84d0",
            finishedAt: nil
        )
        let expandedStore = OddjobStore(
            demoItems: items,
            demoDetails: ["demo-1": expandedDetail]
        )
        expandedStore.expandedID = "demo-1"

        let historyStore = OddjobStore(demoItems: items)
        historyStore.tab = .history

        return [
            ("monitor-active-light.png", AnyView(
                AgentMonitorWindowView(store: OddjobStore(demoItems: items))
                    .environment(\.colorScheme, .light)
            ), false),
            ("monitor-expanded-light.png", AnyView(
                AgentMonitorWindowView(store: expandedStore)
                    .environment(\.colorScheme, .light)
            ), false),
            ("monitor-history-light.png", AnyView(
                AgentMonitorWindowView(store: historyStore)
                    .environment(\.colorScheme, .light)
            ), false),
            ("monitor-active-dark.png", AnyView(
                AgentMonitorWindowView(store: OddjobStore(demoItems: items))
                    .environment(\.colorScheme, .dark)
            ), true),
            ("monitor-empty-light.png", AnyView(
                AgentMonitorWindowView(store: OddjobStore(demoItems: []))
                    .environment(\.colorScheme, .light)
            ), false),
        ]
    }

    private static func demoItems(now: Double) -> [AgentSessionItem] {
        [
            AgentSessionItem(
                id: "demo-1",
                title: "canvas-layer-cache",
                pipeline: "photon-canvas",
                runner: "codex",
                model: "gpt-5.4",
                worktreePath: "/Users/alex/workspace/photon-canvas-worktrees/canvas-layer-cache",
                worktreeName: "canvas-layer-cache",
                branch: "exp/canvas-layer-cache",
                pid: 48210,
                status: .running,
                exitCode: nil,
                callbackDelivered: false,
                returnRoute: .codex,
                receipt: .pending,
                elapsedSeconds: 1935,
                elapsedDisplay: "32:15",
                lastActivitySeconds: 4,
                activeChildCommand: "swift-frontend (74%)",
                commitDelta: 3,
                cpuPercent: 74.5,
                memoryMB: 982,
                sessionId: "13d3fdc8-9729-497b-92f5-000000000001",
                jobDir: "/tmp/demo-job-1",
                summarySnippet: nil,
                sortTimestamp: now - 1935,
                verifyStatus: nil,
                effort: "high",
                workspaceName: "photon-canvas"
            ),
            AgentSessionItem(
                id: "demo-2",
                title: "index-compaction",
                pipeline: "query-engine",
                runner: "agy",
                model: "gemini-2.5-pro",
                worktreePath: "/Users/alex/workspace/query-engine-worktrees/index-compaction",
                worktreeName: "index-compaction",
                branch: "exp/index-compaction",
                pid: 49102,
                status: .running,
                exitCode: nil,
                callbackDelivered: false,
                returnRoute: .wait,
                receipt: .pending,
                elapsedSeconds: 848,
                elapsedDisplay: "14:08",
                lastActivitySeconds: 6,
                activeChildCommand: nil,
                commitDelta: 2,
                cpuPercent: 18.2,
                memoryMB: 428,
                sessionId: nil,
                jobDir: "/tmp/demo-job-2",
                summarySnippet: nil,
                sortTimestamp: now - 848,
                verifyStatus: "verifying",
                effort: "high",
                workspaceName: "query-engine"
            ),
            AgentSessionItem(
                id: "demo-3",
                title: "menubar-layout",
                pipeline: "oddjob",
                runner: "kimi",
                model: "kimi-code/kimi-for-coding",
                worktreePath: "/Users/alex/workspace/oddjob-worktrees/menubar-layout",
                worktreeName: "menubar-layout",
                branch: "exp/menubar-layout",
                pid: 51904,
                status: .running,
                exitCode: nil,
                callbackDelivered: false,
                returnRoute: .wait,
                receipt: .pending,
                elapsedSeconds: 522,
                elapsedDisplay: "08:42",
                lastActivitySeconds: 9,
                activeChildCommand: nil,
                commitDelta: 1,
                cpuPercent: 0.4,
                memoryMB: 312,
                sessionId: nil,
                jobDir: "/tmp/demo-job-3",
                summarySnippet: nil,
                sortTimestamp: now - 522,
                effort: nil,
                workspaceName: "oddjob"
            ),
            AgentSessionItem(
                id: "demo-4",
                title: "webhook-idempotency",
                pipeline: "billing-api",
                runner: "opencode",
                model: "anthropic/claude-sonnet-4",
                worktreePath: "/Users/alex/workspace/billing-api-worktrees/webhook-idempotency",
                worktreeName: "webhook-idempotency",
                branch: "exp/webhook-idempotency",
                pid: nil,
                status: .delivered,
                exitCode: 0,
                callbackDelivered: true,
                returnRoute: .opencode,
                receipt: .delivered,
                elapsedSeconds: 1160,
                elapsedDisplay: "19:20",
                lastActivitySeconds: 180,
                activeChildCommand: nil,
                commitDelta: 3,
                cpuPercent: 0,
                memoryMB: 0,
                sessionId: "ses_demo_001",
                jobDir: "/tmp/demo-job-4",
                summarySnippet: nil,
                sortTimestamp: now - 180,
                verifyStatus: "passed",
                verifyAttempts: 1,
                effort: nil,
                workspaceName: "billing-api"
            ),
            AgentSessionItem(
                id: "demo-5",
                title: "search-indexer",
                pipeline: "docs-portal",
                runner: "mcode",
                model: "MiniMax-M1",
                worktreePath: "/Users/alex/workspace/docs-portal-worktrees/search-indexer",
                worktreeName: "search-indexer",
                branch: "exp/search-indexer",
                pid: nil,
                status: .callbackMissing,
                exitCode: 0,
                callbackDelivered: false,
                returnRoute: .wait,
                receipt: .pending,
                elapsedSeconds: 664,
                elapsedDisplay: "11:04",
                lastActivitySeconds: 600,
                activeChildCommand: nil,
                commitDelta: 1,
                cpuPercent: 0,
                memoryMB: 0,
                sessionId: nil,
                jobDir: "/tmp/demo-job-5",
                summarySnippet: nil,
                sortTimestamp: now - 600,
                verifyStatus: "passed",
                verifyAttempts: 0,
                effort: "medium",
                workspaceName: "docs-portal"
            ),
            AgentSessionItem(
                id: "demo-6",
                title: "codec-fuzz-suite",
                pipeline: "media-pipeline",
                runner: "codex",
                model: "gpt-5.4",
                worktreePath: "/Users/alex/workspace/media-pipeline-worktrees/codec-fuzz-suite",
                worktreeName: "codec-fuzz-suite",
                branch: "exp/codec-fuzz-suite",
                pid: nil,
                status: .failed,
                exitCode: 124,
                callbackDelivered: false,
                returnRoute: .wait,
                receipt: .pending,
                elapsedSeconds: 1800,
                elapsedDisplay: "30:00",
                lastActivitySeconds: 1500,
                activeChildCommand: nil,
                commitDelta: 1,
                cpuPercent: 0,
                memoryMB: 0,
                sessionId: nil,
                jobDir: "/tmp/demo-job-6",
                summarySnippet: nil,
                sortTimestamp: now - 1500,
                timedOut: true,
                verifyStatus: "failed",
                verifyAttempts: 1,
                effort: "high",
                workspaceName: "media-pipeline"
            ),
        ]
    }

    private static func renderFittingWidthWindow<V: View>(view: V, width: CGFloat, dark: Bool, to url: URL) {
        let measuring = NSHostingView(rootView: view.frame(width: width))
        let fittingHeight = ceil(measuring.fittingSize.height)
        renderWindow(view: view, size: CGSize(width: width, height: max(60, fittingHeight)), dark: dark, to: url)
    }

    private static func renderWindow<V: View>(view: V, size: CGSize, dark: Bool, to url: URL) {
        let hosting = NSHostingView(rootView: view.frame(width: size.width, height: size.height))
        hosting.frame = CGRect(origin: .zero, size: size)
        let window = NSWindow(
            contentRect: CGRect(origin: .zero, size: size),
            styleMask: [.titled, .closable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        window.contentView = hosting
        window.setContentSize(size)
        window.layoutIfNeeded()
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.35))

        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: Int(size.width * 2),
            pixelsHigh: Int(size.height * 2),
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else {
            fail("failed to allocate bitmap for \(url.lastPathComponent)")
        }
        rep.size = size
        hosting.cacheDisplay(in: hosting.bounds, to: rep)
        guard rep.pixelsWide == Int(size.width * 2), rep.pixelsHigh == Int(size.height * 2),
              let png = rep.representation(using: .png, properties: [:]) else {
            fail("failed to encode 2x png for \(url.lastPathComponent)")
        }
        do {
            try png.write(to: url)
        } catch {
            fail("failed to write \(url.lastPathComponent): \(error.localizedDescription)")
        }
        window.orderOut(nil)
        window.close()
    }

    private static func checkHitRegions() {
        let recorder = HitFrameRecorder()
        let items = demoItems(now: Date().timeIntervalSince1970)
        let store = OddjobStore(demoItems: items)
        let view = AgentMonitorWindowView(store: store, hitRecorder: recorder)
            .frame(width: 680, height: 460)
            .environment(\.colorScheme, .light)
        let hosting = NSHostingView(rootView: view)
        hosting.frame = CGRect(x: 0, y: 0, width: 680, height: 460)
        let window = NSWindow(
            contentRect: CGRect(x: 0, y: 0, width: 680, height: 460),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.contentView = hosting
        window.layoutIfNeeded()
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.35))

        defer {
            window.orderOut(nil)
            window.close()
        }

        guard store.liveItems.count == 3, store.historyItems.count == 3 else {
            fail("Expected 3 live and 3 history items, got \(store.liveItems.count) / \(store.historyItems.count)")
        }
        guard store.menuBarBadgeText == "3" else {
            fail("Expected menuBarBadgeText == \"3\", got \(String(describing: store.menuBarBadgeText))")
        }

        let idleStore = OddjobStore(demoItems: Array(items.dropFirst(3)))
        guard idleStore.liveItems.isEmpty, idleStore.menuBarBadgeText == nil else {
            fail("Idle store with only finished jobs must have nil menuBarBadgeText, got \(String(describing: idleStore.menuBarBadgeText))")
        }

        guard store.tab == .active, recorder.frames["header:search"] == nil else {
            fail("Active tab must not render any search control or header:search hit frame")
        }

        let frames = recorder.frames
        let requiredKeys = ["tab:active", "tab:history", "demo-1#row", "demo-2#row", "demo-3#row"]
        for key in requiredKeys {
            guard let frame = frames[key] else {
                fail("Missing hit frame for \(key)")
            }
            let minWidth: CGFloat = key.hasPrefix("tab:") ? 44 : 580
            let minHeight: CGFloat = key.hasPrefix("tab:") ? 24 : 20
            guard frame.width >= minWidth, frame.height >= minHeight else {
                fail("Hit region too small for \(key): \(frame)")
            }
        }

        let forbidden = frames.keys.filter { $0.contains("#action:") || $0.contains("#drawer:") }
        guard forbidden.isEmpty else {
            fail("Read-only UI must not render manual action buttons: \(forbidden)")
        }

        for i in 0..<requiredKeys.count {
            for j in (i + 1)..<requiredKeys.count {
                let k1 = requiredKeys[i], k2 = requiredKeys[j]
                if let f1 = frames[k1], let f2 = frames[k2], overlaps(f1, f2) {
                    fail("Hit regions overlap: \(k1) (\(f1)) vs \(k2) (\(f2))")
                }
            }
        }

        let beforeRow2 = frames["demo-2#row"]!
        let firstLive = store.liveItems[0]
        store.toggleExpanded(firstLive)
        guard store.expandedID == firstLive.id else { fail("Expand toggle did not expand row") }
        window.layoutIfNeeded()
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.3))

        let forbiddenAfter = recorder.frames.keys.filter { $0.contains("#action:") || $0.contains("#drawer:") }
        guard forbiddenAfter.isEmpty else {
            fail("Expanded read-only drawer must not render action buttons: \(forbiddenAfter)")
        }
        guard let afterRow1 = recorder.frames["demo-1#row"],
              let afterRow2 = recorder.frames["demo-2#row"] else {
            fail("Missing row frames after expanding demo-1")
        }
        guard afterRow2.minY > beforeRow2.minY + 30, !overlaps(afterRow1, afterRow2) else {
            fail("Row 2 did not shift cleanly below expanded Row 1: before=\(beforeRow2) after=\(afterRow2)")
        }

        store.toggleExpanded(firstLive)
        guard store.expandedID == nil else { fail("Expand toggle did not collapse row") }

        store.tab = .history
        window.layoutIfNeeded()
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.25))

        guard let searchFrame = recorder.frames["header:search"] else {
            fail("History tab must render header:search")
        }
        guard searchFrame.width >= 180, searchFrame.height >= 26 else {
            fail("History search hit region too small: \(searchFrame)")
        }
        if let activeFrame = recorder.frames["tab:active"], overlaps(searchFrame, activeFrame) {
            fail("History search overlaps tab:active")
        }
        if let historyFrame = recorder.frames["tab:history"], overlaps(searchFrame, historyFrame) {
            fail("History search overlaps tab:history")
        }
    }

    private static func overlaps(_ a: CGRect, _ b: CGRect) -> Bool {
        let r = a.intersection(b)
        return !r.isNull && r.width > 0.5 && r.height > 0.5
    }
}

// MARK: - App Entry

@MainActor
private final class OddjobDelegate: NSObject, NSApplicationDelegate {
    var openWindow: OpenWindowAction?
    var suppressInitialWindow = CommandLine.arguments.contains("--background")

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard suppressInitialWindow else { return }
        for window in NSApp.windows where window.title == "Oddjob" {
            window.orderOut(nil)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        suppressInitialWindow = false
        guard let openWindow else { return true }
        openWindow(id: "main")
        return false
    }
}

@main
struct OddjobApp: App {
    @NSApplicationDelegateAdaptor(OddjobDelegate.self) private var delegate
    @Environment(\.openWindow) private var openWindow
    @StateObject private var store: OddjobStore

    // Native @2x Retina template NSImage for NSStatusBarButton (MenuBarExtra drops SwiftUI Canvas).
    static let menuBarIcon: NSImage = {
        let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: 36,
            pixelsHigh: 36,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )!
        rep.size = NSSize(width: 18, height: 18)
        NSGraphicsContext.saveGraphicsState()
        if let ctx = NSGraphicsContext(bitmapImageRep: rep) {
            NSGraphicsContext.current = ctx
            ctx.shouldAntialias = true
            NSColor.black.setFill()
            NSBezierPath(
                roundedRect: NSRect(x: 1.5, y: 1.5, width: 15.0, height: 15.0),
                xRadius: 3.6,
                yRadius: 3.6
            ).fill()
            ctx.compositingOperation = .clear
            let pulse = NSBezierPath()
            pulse.move(to: NSPoint(x: 3.2, y: 8.8))
            pulse.line(to: NSPoint(x: 5.7, y: 8.8))
            pulse.line(to: NSPoint(x: 7.5, y: 13.5))
            pulse.line(to: NSPoint(x: 10.5, y: 4.5))
            pulse.line(to: NSPoint(x: 12.3, y: 9.2))
            pulse.line(to: NSPoint(x: 14.8, y: 9.2))
            pulse.lineWidth = 1.9
            pulse.lineCapStyle = .round
            pulse.lineJoinStyle = .round
            pulse.stroke()
            ctx.flushGraphics()
        }
        NSGraphicsContext.restoreGraphicsState()
        let image = NSImage(size: NSSize(width: 18, height: 18))
        image.addRepresentation(rep)
        image.isTemplate = true
        return image
    }()

    init() {
        if ScreenshotHarness.runIfRequested() {
            exit(0)
        }
        _store = StateObject(wrappedValue: OddjobStore())
    }

    var body: some Scene {
        Window("Oddjob", id: "main") {
            AgentMonitorWindowView(store: store)
                .onAppear {
                    delegate.openWindow = openWindow
                    if delegate.suppressInitialWindow {
                        delegate.suppressInitialWindow = false
                        DispatchQueue.main.async {
                            for window in NSApp.windows where window.title == "Oddjob" {
                                window.orderOut(nil)
                            }
                        }
                    }
                }
        }
        .defaultSize(width: 680, height: 460)
        .windowResizability(.automatic)

        MenuBarExtra {
            MenuBarDropdownView(store: store)
        } label: {
            HStack(spacing: 4) {
                Image(nsImage: Self.menuBarIcon)
                if let badge = store.menuBarBadgeText {
                    Text(badge)
                        .font(.system(size: 12, weight: .medium).monospacedDigit())
                }
            }
            .accessibilityLabel(store.menuBarBadgeText.map { "Oddjob \($0)" } ?? "Oddjob")
        }
        .menuBarExtraStyle(.window)
    }
}
