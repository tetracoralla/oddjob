import AppKit
import OddjobCore
import SwiftUI

// MARK: - Static Snapshot Environment Key

private struct OddjobStaticSnapshotKey: EnvironmentKey {
    static let defaultValue = false
}

extension EnvironmentValues {
    var oddjobStaticSnapshot: Bool {
        get { self[OddjobStaticSnapshotKey.self] }
        set { self[OddjobStaticSnapshotKey.self] = newValue }
    }
}

// MARK: - Store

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
    @Published var isHistoryPresented = false
    @Published var isZenCleared = false
    @Published var query: String = ""
    @Published var expandedID: AgentSessionItem.ID?
    @Published var expandedHistoryID: AgentSessionItem.ID?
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

    var liveCount: Int { liveItems.count }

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

    var filteredHistoryItems: [AgentSessionItem] { historyItems.filter(matchesQuery) }

    var pollInterval: TimeInterval {
        if isWindowVisible || isMenuVisible { return 2.5 }
        return liveItems.isEmpty ? 30.0 : 15.0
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

    func openHistory() {
        isZenCleared = false
        isHistoryPresented = true
    }

    func closeHistory() {
        isHistoryPresented = false
        expandedHistoryID = nil
    }

    func toggleZenClear() {
        if !isZenCleared {
            isHistoryPresented = false
            expandedID = nil
            expandedHistoryID = nil
            isZenCleared = true
        } else {
            isZenCleared = false
        }
    }

    func handleEscape() {
        if isHistoryPresented {
            if !query.isEmpty {
                query = ""
            } else {
                closeHistory()
            }
        } else if expandedID != nil {
            expandedID = nil
        } else if isZenCleared {
            isZenCleared = false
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

    func toggleHistoryExpanded(_ item: AgentSessionItem) {
        if expandedHistoryID == item.id {
            expandedHistoryID = nil
        } else {
            expandedHistoryID = item.id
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

// MARK: - Gallery Minimalist Line-Art Theme (Aligned with Restpad)

private enum GalleryTheme {
    // Pure gallery-white canvas (Light) & obsidian drafting slate (Dark)
    static let canvasLightCenter = Color.white
    static let canvasLightEdge = Color(red: 0.969, green: 0.976, blue: 0.988) // #F7F9FC
    static let canvasDarkCenter = Color(red: 0.055, green: 0.067, blue: 0.090) // #0E1117
    static let canvasDarkEdge = Color(red: 0.035, green: 0.043, blue: 0.063) // #090B10

    // Signal accents
    static let emerald = Color(red: 0.020, green: 0.588, blue: 0.412) // #059669
    static let cobalt = Color(red: 0.000, green: 0.400, blue: 1.000) // #0066FF
    static let amber = Color(red: 0.851, green: 0.467, blue: 0.024) // #D97706
    static let coral = Color(red: 0.882, green: 0.114, blue: 0.282) // #E11D48

    static func canvasGradient(_ scheme: ColorScheme) -> RadialGradient {
        RadialGradient(
            colors: scheme == .dark
                ? [canvasDarkCenter, canvasDarkEdge]
                : [canvasLightCenter, canvasLightEdge],
            center: UnitPoint(x: 0.5, y: 0.46),
            startRadius: 20,
            endRadius: 480
        )
    }

    static func canvasBase(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? canvasDarkCenter : canvasLightCenter
    }

    static func surface(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 0.078, green: 0.094, blue: 0.129) : .white
    }

    static func pillFill(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.098, green: 0.118, blue: 0.160).opacity(0.95)
            : Color.white.opacity(0.95)
    }

    static func subtleFill(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color.white.opacity(0.05)
            : Color(red: 0.969, green: 0.976, blue: 0.988)
    }

    static func hoverBand(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color.white.opacity(0.038)
            : Color(red: 0.962, green: 0.972, blue: 0.986)
    }

    static func ink(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.910, green: 0.925, blue: 0.957) // #E8ECF4
            : Color(red: 0.067, green: 0.094, blue: 0.153) // #111827
    }

    static func inkSecondary(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.580, green: 0.639, blue: 0.722) // #94A3B8
            : Color(red: 0.322, green: 0.376, blue: 0.467) // #526077
    }

    static func inkMuted(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.412, green: 0.471, blue: 0.557) // #69788E
            : Color(red: 0.553, green: 0.608, blue: 0.690) // #8D9BB0
    }

    static func hairline(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color.white.opacity(0.085)
            : Color(red: 0.886, green: 0.910, blue: 0.941) // #E2E8F0
    }

    static func leaderLine(_ scheme: ColorScheme, emphasized: Bool = false) -> Color {
        if scheme == .dark {
            return emphasized ? Color.white.opacity(0.30) : Color.white.opacity(0.13)
        }
        return emphasized
            ? Color(red: 0.580, green: 0.639, blue: 0.722) // #94A3B8
            : Color(red: 0.835, green: 0.875, blue: 0.925) // #D5DFEC
    }

    static func pillShadow(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color.black.opacity(0.36)
            : Color(red: 0.059, green: 0.090, blue: 0.165).opacity(0.065)
    }

    static func modalShadow(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color.black.opacity(0.55)
            : Color(red: 0.059, green: 0.090, blue: 0.165).opacity(0.13)
    }
}

// MARK: - Formatting & Display Helpers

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

// MARK: - Hit Frame Tracking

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

// MARK: - Instant Floating Whisper Tooltip (Zero Hit-Testing Interference)

private struct SpatialWhisperTooltipModifier: ViewModifier {
    let text: String?
    let edge: VerticalEdge
    let anchor: HorizontalAlignment

    @Environment(\.oddjobStaticSnapshot) private var staticSnapshot
    @Environment(\.colorScheme) private var colorScheme
    @State private var isHovered = false
    @State private var showTip = false
    @State private var hoverTask: Task<Void, Never>?

    private var overlayAlignment: Alignment {
        switch (edge, anchor) {
        case (.bottom, .leading): return .bottomLeading
        case (.bottom, .trailing): return .bottomTrailing
        case (.bottom, _): return .bottom
        case (.top, .leading): return .topLeading
        case (.top, .trailing): return .topTrailing
        case (.top, _): return .top
        }
    }

    func body(content: Content) -> some View {
        content
            .onHover { over in
                isHovered = over
                hoverTask?.cancel()
                hoverTask = nil
                if over, !staticSnapshot, let text, !text.isEmpty {
                    hoverTask = Task { @MainActor in
                        do { try await Task.sleep(for: .milliseconds(140)) } catch { return }
                        withAnimation(.easeOut(duration: 0.12)) { showTip = true }
                    }
                } else {
                    withAnimation(.easeOut(duration: 0.10)) { showTip = false }
                }
            }
            .onDisappear {
                hoverTask?.cancel()
                hoverTask = nil
                showTip = false
            }
            .overlay(alignment: overlayAlignment) {
                if showTip, !staticSnapshot, let text, !text.isEmpty {
                    Text(text)
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(GalleryTheme.ink(colorScheme))
                        .lineLimit(1)
                        .fixedSize()
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4.5)
                        .background(
                            Capsule()
                                .fill(GalleryTheme.pillFill(colorScheme))
                                .shadow(color: GalleryTheme.pillShadow(colorScheme), radius: 10, x: 0, y: 4)
                        )
                        .overlay(
                            Capsule()
                                .strokeBorder(GalleryTheme.hairline(colorScheme), lineWidth: 1)
                        )
                        .alignmentGuide(.bottom) { d in
                            edge == .bottom ? d[.top] - 6 : d[.bottom]
                        }
                        .alignmentGuide(.top) { d in
                            edge == .top ? d[.bottom] + 6 : d[.top]
                        }
                        .allowsHitTesting(false)
                        .transition(.opacity.combined(with: .scale(scale: 0.94)))
                }
            }
            .zIndex(isHovered || showTip ? 120 : 0)
    }
}

private extension View {
    func spatialTooltip(
        _ text: String?,
        edge: VerticalEdge = .bottom,
        anchor: HorizontalAlignment = .center
    ) -> some View {
        modifier(SpatialWhisperTooltipModifier(text: text, edge: edge, anchor: anchor))
    }
}

// MARK: - Drag-to-Move Pure Gallery Canvas Background

private struct CanvasBackgroundView: View {
    @Environment(\.oddjobStaticSnapshot) private var staticSnapshot
    let onTapBackground: () -> Void

    var body: some View {
        if staticSnapshot {
            Color.clear
        } else {
            CanvasBackgroundRepresentable(onTapBackground: onTapBackground)
        }
    }
}

private struct CanvasBackgroundRepresentable: NSViewRepresentable {
    let onTapBackground: () -> Void

    func makeNSView(context: Context) -> CanvasBackgroundNSView {
        let view = CanvasBackgroundNSView()
        view.onTapBackground = onTapBackground
        return view
    }

    func updateNSView(_ nsView: CanvasBackgroundNSView, context: Context) {
        nsView.onTapBackground = onTapBackground
    }
}

private final class CanvasBackgroundNSView: NSView {
    var onTapBackground: (() -> Void)?
    private var downEvent: NSEvent?
    private var didDragWindow = false

    override var isOpaque: Bool { false }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    override func mouseDown(with event: NSEvent) {
        downEvent = event
        didDragWindow = false
    }

    override func mouseDragged(with event: NSEvent) {
        guard !didDragWindow, let down = downEvent else { return }
        let dx = event.locationInWindow.x - down.locationInWindow.x
        let dy = event.locationInWindow.y - down.locationInWindow.y
        guard hypot(dx, dy) >= 3.0 else { return }
        didDragWindow = true
        window?.performDrag(with: down)
    }

    override func mouseUp(with event: NSEvent) {
        if !didDragWindow {
            onTapBackground?()
        }
        downEvent = nil
        didDragWindow = false
    }
}

// MARK: - Architectural Line-Art Primitives

private struct OpticalReticle: View {
    let item: AgentSessionItem
    @Environment(\.colorScheme) private var colorScheme

    private var isLive: Bool {
        item.status == .running || item.status == .stalled || item.status == .notifying
    }

    private var isAbnormalHistory: Bool {
        guard !isLive, item.status != .cancelled else { return false }
        return item.status == .failed || item.timedOut || (item.exitCode ?? 0) != 0
    }

    private var liveAccent: Color {
        if item.status == .stalled { return GalleryTheme.amber }
        if item.verifyStatus == "verifying" || item.verifyStatus == "repairing" {
            return GalleryTheme.cobalt
        }
        return GalleryTheme.emerald
    }

    var body: some View {
        Canvas { ctx, size in
            let cx = size.width * 0.5
            let cy = size.height * 0.5

            if isLive {
                let accent = liveAccent
                let outerR: CGFloat = 5.0
                let outerRect = CGRect(x: cx - outerR, y: cy - outerR, width: outerR * 2, height: outerR * 2)
                ctx.stroke(
                    Path(ellipseIn: outerRect),
                    with: .color(accent.opacity(colorScheme == .dark ? 0.42 : 0.30)),
                    lineWidth: 0.85
                )
                let coreR: CGFloat = 2.1
                let coreRect = CGRect(x: cx - coreR, y: cy - coreR, width: coreR * 2, height: coreR * 2)
                ctx.fill(Path(ellipseIn: coreRect), with: .color(accent))
            } else if item.status == .cancelled {
                var dash = Path()
                dash.move(to: CGPoint(x: cx - 3.0, y: cy))
                dash.addLine(to: CGPoint(x: cx + 3.0, y: cy))
                ctx.stroke(
                    dash,
                    with: .color(GalleryTheme.inkMuted(colorScheme).opacity(0.72)),
                    style: StrokeStyle(lineWidth: 1.25, lineCap: .round)
                )
            } else if isAbnormalHistory {
                let outerR: CGFloat = 4.6
                let outerRect = CGRect(x: cx - outerR, y: cy - outerR, width: outerR * 2, height: outerR * 2)
                ctx.stroke(
                    Path(ellipseIn: outerRect),
                    with: .color(GalleryTheme.coral.opacity(colorScheme == .dark ? 0.36 : 0.26)),
                    lineWidth: 0.85
                )
                let coreR: CGFloat = 2.0
                let coreRect = CGRect(x: cx - coreR, y: cy - coreR, width: coreR * 2, height: coreR * 2)
                ctx.fill(Path(ellipseIn: coreRect), with: .color(GalleryTheme.coral.opacity(0.84)))
            } else {
                let ringR: CGFloat = 2.6
                let ringRect = CGRect(x: cx - ringR, y: cy - ringR, width: ringR * 2, height: ringR * 2)
                ctx.stroke(
                    Path(ellipseIn: ringRect),
                    with: .color(GalleryTheme.inkMuted(colorScheme).opacity(0.58)),
                    lineWidth: 1.15
                )
            }
        }
        .frame(width: 12, height: 12)
        .accessibilityHidden(true)
    }
}

private struct ArchitecturalLeaderLine: View {
    let emphasized: Bool
    let isExpanded: Bool
    let centerFill: Color

    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        Canvas { ctx, size in
            let w = size.width
            guard w >= 12 else { return }
            let y = floor(size.height * 0.5) + 0.5
            let leftX: CGFloat = 2.5
            let rightX: CGFloat = w - 2.5
            let strokeColor = GalleryTheme.leaderLine(colorScheme, emphasized: emphasized)
            let style = StrokeStyle(lineWidth: 0.75, lineCap: .round, lineJoin: .round)

            var line = Path()
            line.move(to: CGPoint(x: leftX, y: y))
            line.addLine(to: CGPoint(x: rightX, y: y))
            // Perpendicular terminal vernier ticks
            line.move(to: CGPoint(x: leftX, y: y - 1.8))
            line.addLine(to: CGPoint(x: leftX, y: y + 1.8))
            line.move(to: CGPoint(x: rightX, y: y - 1.8))
            line.addLine(to: CGPoint(x: rightX, y: y + 1.8))
            ctx.stroke(line, with: .color(strokeColor), style: style)

            if isExpanded && w >= 36 {
                let mx = floor(w * 0.5) + 0.5
                let d: CGFloat = 2.4
                var diamond = Path()
                diamond.move(to: CGPoint(x: mx, y: y - d))
                diamond.addLine(to: CGPoint(x: mx + d, y: y))
                diamond.addLine(to: CGPoint(x: mx, y: y + d))
                diamond.addLine(to: CGPoint(x: mx - d, y: y))
                diamond.closeSubpath()
                ctx.fill(diamond, with: .color(centerFill))
                ctx.stroke(diamond, with: .color(strokeColor), style: StrokeStyle(lineWidth: 0.85, lineJoin: .round))
            }
        }
        .frame(minWidth: 8, maxWidth: .infinity, maxHeight: 14)
        .accessibilityHidden(true)
    }
}

private struct EmptyStageDatumView: View {
    let scanError: String?
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        VStack(spacing: 14) {
            Canvas { ctx, size in
                let cx = size.width * 0.5
                let cy = floor(size.height * 0.5) + 0.5
                let baseColor = GalleryTheme.inkMuted(colorScheme)
                let isDark = (colorScheme == .dark)
                let innerAlpha: Double = isDark ? 0.34 : 0.44
                let outerAlpha: Double = isDark ? 0.04 : 0.06
                let gap: CGFloat = 22

                // Left & right fading architectural horizon rules
                let leftStart = CGPoint(x: 8, y: cy)
                let leftEnd = CGPoint(x: cx - gap, y: cy)
                var leftRule = Path()
                leftRule.move(to: leftStart)
                leftRule.addLine(to: leftEnd)
                ctx.stroke(
                    leftRule,
                    with: .linearGradient(
                        Gradient(colors: [baseColor.opacity(outerAlpha), baseColor.opacity(innerAlpha)]),
                        startPoint: leftStart,
                        endPoint: leftEnd
                    ),
                    lineWidth: 0.75
                )

                let rightStart = CGPoint(x: cx + gap, y: cy)
                let rightEnd = CGPoint(x: size.width - 8, y: cy)
                var rightRule = Path()
                rightRule.move(to: rightStart)
                rightRule.addLine(to: rightEnd)
                ctx.stroke(
                    rightRule,
                    with: .linearGradient(
                        Gradient(colors: [baseColor.opacity(innerAlpha), baseColor.opacity(outerAlpha)]),
                        startPoint: rightStart,
                        endPoint: rightEnd
                    ),
                    lineWidth: 0.75
                )

                // Vernier graduation ticks along both wings
                let ticks: [(offset: CGFloat, halfLen: CGFloat, alpha: Double)] = [
                    (36, 2.8, isDark ? 0.36 : 0.46),
                    (64, 1.8, isDark ? 0.28 : 0.36),
                    (92, 2.8, isDark ? 0.20 : 0.26),
                    (120, 1.8, isDark ? 0.12 : 0.16),
                ]
                for tick in ticks {
                    for sign in [-1.0, 1.0] as [CGFloat] {
                        let x = floor(cx + sign * tick.offset) + 0.5
                        var p = Path()
                        p.move(to: CGPoint(x: x, y: cy - tick.halfLen))
                        p.addLine(to: CGPoint(x: x, y: cy + tick.halfLen))
                        ctx.stroke(
                            p,
                            with: .color(baseColor.opacity(tick.alpha)),
                            style: StrokeStyle(lineWidth: 0.75, lineCap: .round)
                        )
                    }
                }

                // Segmented 4-arc optical reticle with 16-degree axial breathing gaps
                let reticleTint = scanError != nil ? GalleryTheme.amber : baseColor
                let r: CGFloat = 13.5
                let arcSegments: [(Double, Double)] = [
                    (10, 80), (100, 170), (190, 260), (280, 350),
                ]
                for (startDeg, endDeg) in arcSegments {
                    var arc = Path()
                    arc.addArc(
                        center: CGPoint(x: cx, y: cy),
                        radius: r,
                        startAngle: .degrees(startDeg),
                        endAngle: .degrees(endDeg),
                        clockwise: false
                    )
                    ctx.stroke(
                        arc,
                        with: .color(reticleTint.opacity(scanError != nil ? 0.65 : (isDark ? 0.45 : 0.52))),
                        style: StrokeStyle(lineWidth: 0.9, lineCap: .round)
                    )
                }

                // Centered hollow origin ring
                let originR: CGFloat = 2.6
                let originRect = CGRect(x: cx - originR, y: cy - originR, width: originR * 2, height: originR * 2)
                ctx.stroke(
                    Path(ellipseIn: originRect),
                    with: .color(reticleTint.opacity(scanError != nil ? 0.90 : (isDark ? 0.66 : 0.72))),
                    lineWidth: 1.1
                )
            }
            .frame(width: 300, height: 52)
            .accessibilityHidden(true)

            Text(scanError ?? "当前无运行任务")
                .font(.system(size: 12, weight: .regular))
                .tracking(0.3)
                .foregroundStyle(scanError != nil ? GalleryTheme.amber : GalleryTheme.inkMuted(colorScheme))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

// MARK: - Unboxed Architectural Track Row (Main Stage & History Modal)

private struct ArchitecturalTrackRow: View {
    @ObservedObject var store: OddjobStore
    let item: AgentSessionItem
    let inModal: Bool
    var hitRecorder: HitFrameRecorder?

    @State private var isHovering = false
    @Environment(\.colorScheme) private var colorScheme

    private var isExpanded: Bool {
        inModal ? (store.expandedHistoryID == item.id) : (store.expandedID == item.id)
    }

    private var isLive: Bool {
        item.status == .running || item.status == .stalled || item.status == .notifying
    }

    private var hitKey: String {
        inModal ? "\(item.id)#historyRow" : "\(item.id)#row"
    }

    private var backdropColor: Color {
        inModal ? GalleryTheme.surface(colorScheme) : GalleryTheme.canvasBase(colorScheme)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            primaryTrack
            if isExpanded {
                plumbLineDrawer
                    .padding(.top, 2)
                    .padding(.bottom, 8)
            }
        }
    }

    private var primaryTrack: some View {
        HStack(spacing: 9) {
            OpticalReticle(item: item)

            HStack(spacing: 7) {
                Text(item.workspaceName)
                    .font(.system(size: inModal ? 13 : 13.5, weight: .semibold))
                    .foregroundStyle(GalleryTheme.ink(colorScheme))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .layoutPriority(3)

                Text(sessionDisplay(for: item, maxChars: 18))
                    .font(.system(size: 11.5, weight: .regular))
                    .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .layoutPriority(1)

                if let abnormal = historyAbnormalNote(for: item) {
                    Text(abnormal)
                        .font(.system(size: 11, weight: .regular))
                        .foregroundStyle(
                            item.status == .cancelled
                                ? GalleryTheme.inkMuted(colorScheme)
                                : GalleryTheme.coral.opacity(0.84)
                        )
                        .fixedSize()
                }
            }
            .layoutPriority(2)

            ArchitecturalLeaderLine(
                emphasized: isHovering || isExpanded,
                isExpanded: isExpanded,
                centerFill: isHovering ? GalleryTheme.hoverBand(colorScheme) : backdropColor
            )
            .layoutPriority(0)

            HStack(spacing: 6) {
                Text(item.executor)
                    .font(.system(size: 12, weight: .regular))
                    .foregroundStyle(GalleryTheme.inkSecondary(colorScheme))
                    .fixedSize()

                if let model = cleanModelDisplay(for: item) {
                    Text("·")
                        .font(.system(size: 11))
                        .foregroundStyle(GalleryTheme.inkMuted(colorScheme).opacity(0.55))
                        .fixedSize()
                    Text(model)
                        .font(.system(size: 11.5, weight: .regular))
                        .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }

                if let effort = cleanEffortDisplay(for: item) {
                    Text(effort)
                        .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                        .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                        .padding(.horizontal, 4.5)
                        .frame(height: 15)
                        .overlay(
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .strokeBorder(GalleryTheme.hairline(colorScheme), lineWidth: 0.75)
                        )
                        .fixedSize()
                }

                Text(item.elapsedDisplay)
                    .font(.system(size: 12, weight: .medium, design: .monospaced).monospacedDigit())
                    .foregroundStyle(GalleryTheme.inkSecondary(colorScheme))
                    .frame(minWidth: 44, alignment: .trailing)
                    .fixedSize()
            }
            .layoutPriority(2)
        }
        .padding(.horizontal, 10)
        .frame(minHeight: 34)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(isHovering ? GalleryTheme.hoverBand(colorScheme) : Color.clear)
        )
        .contentShape(Rectangle())
        .onHover { over in
            withAnimation(.easeOut(duration: 0.12)) { isHovering = over }
        }
        .onTapGesture {
            withAnimation(.easeOut(duration: 0.16)) {
                if inModal {
                    store.toggleHistoryExpanded(item)
                } else {
                    store.toggleExpanded(item)
                }
            }
        }
        .accessibilityLabel(isExpanded ? "收起 \(item.workspaceName) 详情" : "展开 \(item.workspaceName) 详情")
        .modifier(HitFrameModifier(key: hitKey, recorder: hitRecorder))
    }

    // Continuous 0.85pt architectural plumb line descending directly beneath the OpticalReticle center
    @ViewBuilder
    private var plumbLineDrawer: some View {
        let detail = store.detail(for: item)
        let commits = Array((detail?.commits ?? []).prefix(5))
        let stemColor = GalleryTheme.leaderLine(colorScheme, emphasized: false)

        VStack(alignment: .leading, spacing: 0) {
            // Section 1: 3-column key facts with horizontal branch tick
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
            .padding(.leading, 21)
            .padding(.top, 8)
            .padding(.bottom, 10)
            .background(alignment: .leading) {
                plumbSegment(stemColor: stemColor, tickY: 16, continuesBelow: !commits.isEmpty || !item.worktreePath.isEmpty)
            }

            // Section 2: Commit timeline threaded alongside the plumb stem
            if !commits.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(commits.enumerated()), id: \.offset) { idx, raw in
                        let parsed = splitCommitLine(raw)
                        let isFirst = idx == 0
                        let isLast = idx == commits.count - 1
                        HStack(alignment: .center, spacing: 8) {
                            ZStack {
                                VStack(spacing: 0) {
                                    Rectangle()
                                        .fill(isFirst ? Color.clear : GalleryTheme.hairline(colorScheme))
                                        .frame(width: 0.85)
                                    Rectangle()
                                        .fill(isLast ? Color.clear : GalleryTheme.hairline(colorScheme))
                                        .frame(width: 0.85)
                                }
                                Circle()
                                    .fill(backdropColor)
                                    .frame(width: 5.5, height: 5.5)
                                    .overlay(
                                        Circle()
                                            .strokeBorder(GalleryTheme.inkMuted(colorScheme).opacity(0.68), lineWidth: 1.1)
                                    )
                            }
                            .frame(width: 9, height: 22)

                            Text(parsed.subject)
                                .font(.system(size: 11.5))
                                .foregroundStyle(GalleryTheme.ink(colorScheme).opacity(0.84))
                                .lineLimit(1)
                                .truncationMode(.tail)

                            Spacer(minLength: 10)

                            if !parsed.sha.isEmpty {
                                Text(parsed.sha)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                                    .fixedSize()
                            }
                        }
                    }
                }
                .padding(.leading, 21)
                .padding(.vertical, 4)
                .background(alignment: .leading) {
                    plumbSegment(stemColor: stemColor, tickY: 15, continuesBelow: !item.worktreePath.isEmpty)
                }
            }

            // Section 3: Worktree path terminus (└─ corner turn)
            if !item.worktreePath.isEmpty {
                HStack(spacing: 6) {
                    LucideIcon(kind: .folder, size: 11.5, lineWidth: 1.7)
                        .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                    Text(item.worktreePath)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                        .textSelection(.enabled)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .padding(.leading, 21)
                .frame(height: 24, alignment: .center)
                .background(alignment: .leading) {
                    plumbSegment(stemColor: stemColor, tickY: 12, continuesBelow: false)
                }
            }
        }
        .padding(.horizontal, 10)
        .onAppear { store.loadDetailIfNeeded(for: item) }
    }

    private func plumbSegment(stemColor: Color, tickY: CGFloat, continuesBelow: Bool) -> some View {
        Canvas { ctx, size in
            let x: CGFloat = 6.0
            let ty = min(size.height - 1, tickY)
            var p = Path()
            p.move(to: CGPoint(x: x, y: 0))
            p.addLine(to: CGPoint(x: x, y: continuesBelow ? size.height : ty))
            p.move(to: CGPoint(x: x, y: ty))
            p.addLine(to: CGPoint(x: size.width, y: ty))
            ctx.stroke(
                p,
                with: .color(stemColor),
                style: StrokeStyle(lineWidth: 0.85, lineCap: .round, lineJoin: .round)
            )
        }
        .frame(width: 12)
        .accessibilityHidden(true)
    }

    private func factColumn(label: String, value: String, monospaced: Bool) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
            Text(value)
                .font(monospaced ? .system(size: 11.5, design: .monospaced) : .system(size: 12, weight: .medium))
                .foregroundStyle(GalleryTheme.ink(colorScheme).opacity(0.86))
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

// MARK: - Layer 2: Centered Pure-White History & Search Modal over Full-Window Frosted Glass

private struct FrostedHistoryModalBackdrop<ModalContent: View>: View {
    let onDismiss: () -> Void
    @ViewBuilder var modalContent: () -> ModalContent

    @Environment(\.oddjobStaticSnapshot) private var staticSnapshot
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        ZStack {
            Group {
                if staticSnapshot {
                    // Offscreen cacheDisplay cannot sample live CABackdropLayer;
                    // luminous frost over the SwiftUI-blurred main stage preserves true glass depth.
                    Rectangle()
                        .fill(
                            colorScheme == .dark
                                ? Color(red: 0.04, green: 0.05, blue: 0.08).opacity(0.60)
                                : Color.white.opacity(0.66)
                        )
                } else {
                    Rectangle()
                        .fill(.ultraThinMaterial)
                        .overlay(
                            colorScheme == .dark
                                ? Color.black.opacity(0.36)
                                : Color.white.opacity(0.46)
                        )
                }
            }
            .ignoresSafeArea()
            .contentShape(Rectangle())
            .onTapGesture {
                onDismiss()
            }

            modalContent()
                .background(
                    RoundedRectangle(cornerRadius: 20, style: .continuous)
                        .fill(GalleryTheme.surface(colorScheme))
                        .shadow(color: GalleryTheme.modalShadow(colorScheme), radius: 36, x: 0, y: 16)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 20, style: .continuous)
                        .strokeBorder(GalleryTheme.hairline(colorScheme), lineWidth: 1)
                )
                .transition(.scale(scale: 0.96).combined(with: .opacity))
        }
        .transition(.opacity)
    }
}

private struct HistoryModalView: View {
    @ObservedObject var store: OddjobStore
    var hitRecorder: HitFrameRecorder?
    let onClose: () -> Void

    @Environment(\.colorScheme) private var colorScheme
    @FocusState private var isSearchFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            // Modal header
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Text("历史")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(GalleryTheme.ink(colorScheme))

                    if !store.historyItems.isEmpty {
                        Text("\(store.historyItems.count)")
                            .font(.system(size: 11, weight: .medium, design: .monospaced).monospacedDigit())
                            .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                    }
                }

                Spacer(minLength: 10)

                HStack(spacing: 6) {
                    LucideIcon(kind: .search, size: 12.5, lineWidth: 1.8)
                        .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                    TextField("搜索项目、会话或模型", text: $store.query)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5))
                        .foregroundStyle(GalleryTheme.ink(colorScheme))
                        .focused($isSearchFocused)
                    if !store.query.isEmpty {
                        Button {
                            store.query = ""
                        } label: {
                            LucideIcon(kind: .x, size: 11, lineWidth: 1.9)
                                .foregroundStyle(GalleryTheme.inkSecondary(colorScheme))
                                .frame(width: 18, height: 18)
                                .contentShape(Circle())
                        }
                        .buttonStyle(.plain)
                        .help("清空搜索")
                    }
                }
                .padding(.horizontal, 10)
                .frame(width: 218, height: 28)
                .background(Capsule().fill(GalleryTheme.subtleFill(colorScheme)))
                .overlay(Capsule().strokeBorder(GalleryTheme.hairline(colorScheme), lineWidth: 1))
                .modifier(HitFrameModifier(key: "header:search", recorder: hitRecorder))

                Button(action: onClose) {
                    LucideIcon(kind: .x, size: 13.5, lineWidth: 1.85)
                        .foregroundStyle(GalleryTheme.inkSecondary(colorScheme))
                        .frame(width: 28, height: 28)
                        .background(Circle().fill(GalleryTheme.subtleFill(colorScheme)))
                        .overlay(Circle().strokeBorder(GalleryTheme.hairline(colorScheme), lineWidth: 0.85))
                        .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .spatialTooltip("关闭  Esc", edge: .bottom, anchor: .trailing)
                .modifier(HitFrameModifier(key: "modal:close", recorder: hitRecorder))
            }
            .padding(.horizontal, 20)
            .frame(height: 52)
            .overlay(alignment: .bottom) {
                Rectangle()
                    .fill(GalleryTheme.hairline(colorScheme))
                    .frame(height: 1)
            }

            // History architectural tracks
            let rows = store.filteredHistoryItems
            if rows.isEmpty {
                VStack(spacing: 8) {
                    Text(store.query.isEmpty ? "暂无历史记录" : "无匹配记录")
                        .font(.system(size: 12.5))
                        .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView(.vertical, showsIndicators: false) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(rows) { item in
                            ArchitecturalTrackRow(
                                store: store,
                                item: item,
                                inModal: true,
                                hitRecorder: hitRecorder
                            )
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 14)
                }
            }
        }
        .frame(width: 624, height: 376)
        .onAppear {
            if !store.query.isEmpty {
                isSearchFocused = true
            }
        }
    }
}

// MARK: - Monitor Window (Pure Gallery Stage + Top-Right Whisper Pill + Frosted History Modal)

struct AgentMonitorWindowView: View {
    @ObservedObject var store: OddjobStore
    var hitRecorder: HitFrameRecorder? = nil

    @Environment(\.colorScheme) private var colorScheme
    @State private var isHistoryButtonHovering = false

    var body: some View {
        ZStack {
            // Layer 1: Pure Gallery-White Architectural Stage (blurs smoothly beneath centered modal)
            ZStack {
                GalleryTheme.canvasGradient(colorScheme)
                    .ignoresSafeArea()

                CanvasBackgroundView {
                    if store.expandedID != nil {
                        withAnimation(.easeOut(duration: 0.16)) {
                            store.expandedID = nil
                        }
                    }
                }
                .ignoresSafeArea()

                activeStageContent

                // Peripheral chrome: single top-right whisper pill, hidden cleanly on ⌘\
                if !store.isZenCleared {
                    VStack {
                        HStack {
                            Spacer()
                            topRightHistoryPill
                                .padding(.top, 14)
                                .padding(.trailing, 20)
                        }
                        Spacer()
                    }
                    .transition(.opacity)
                } else {
                    VStack {
                        Spacer()
                        HStack {
                            Spacer()
                            zenRestorePill
                                .padding(.trailing, 20)
                                .padding(.bottom, 16)
                        }
                    }
                    .transition(.opacity)
                }
            }
            .blur(radius: store.isHistoryPresented ? 7 : 0)
            .animation(.easeOut(duration: 0.18), value: store.isHistoryPresented)

            // Layer 2: Centered Pure-White History & Search Modal over Full-Window Frosted Glass
            if store.isHistoryPresented {
                FrostedHistoryModalBackdrop {
                    withAnimation(.easeOut(duration: 0.16)) {
                        store.closeHistory()
                    }
                } modalContent: {
                    HistoryModalView(store: store, hitRecorder: hitRecorder) {
                        withAnimation(.easeOut(duration: 0.16)) {
                            store.closeHistory()
                        }
                    }
                }
                .zIndex(20)
            }
        }
        .coordinateSpace(name: "monitorWindow")
        .frame(minWidth: 600, minHeight: 380)
        .onAppear { store.setWindowVisible(true) }
        .onDisappear { store.setWindowVisible(false) }
        .background {
            Group {
                Button("") {
                    withAnimation(.spring(response: 0.26, dampingFraction: 0.88)) {
                        store.openHistory()
                    }
                }
                .keyboardShortcut("f", modifiers: .command)

                Button("") {
                    store.refreshNow()
                }
                .keyboardShortcut("r", modifiers: .command)

                Button("") {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.86)) {
                        store.toggleZenClear()
                    }
                }
                .keyboardShortcut("\\", modifiers: .command)

                Button("") {
                    withAnimation(.easeOut(duration: 0.16)) {
                        store.handleEscape()
                    }
                }
                .keyboardShortcut(.escape, modifiers: [])
            }
            .opacity(0)
            .allowsHitTesting(false)
        }
    }

    @ViewBuilder
    private var activeStageContent: some View {
        let rows = store.liveItems
        if rows.isEmpty {
            EmptyStageDatumView(scanError: store.scanError)
        } else {
            GeometryReader { geo in
                ScrollView(.vertical, showsIndicators: false) {
                    VStack(alignment: .leading, spacing: 14) {
                        ForEach(rows) { item in
                            ArchitecturalTrackRow(
                                store: store,
                                item: item,
                                inModal: false,
                                hitRecorder: hitRecorder
                            )
                        }
                    }
                    .frame(maxWidth: 616, alignment: .leading)
                    .padding(.horizontal, 44)
                    .padding(.vertical, 52)
                    .frame(
                        maxWidth: .infinity,
                        minHeight: max(1, geo.size.height),
                        alignment: .center
                    )
                }
            }
        }
    }

    private var topRightHistoryPill: some View {
        Button {
            withAnimation(.spring(response: 0.26, dampingFraction: 0.88)) {
                store.openHistory()
            }
        } label: {
            LucideIcon(kind: .history, size: 14.5, lineWidth: 1.75)
                .foregroundStyle(
                    isHistoryButtonHovering
                        ? GalleryTheme.ink(colorScheme)
                        : GalleryTheme.inkSecondary(colorScheme)
                )
                .frame(width: 30, height: 30)
                .background(
                    Circle()
                        .fill(isHistoryButtonHovering ? GalleryTheme.subtleFill(colorScheme) : GalleryTheme.pillFill(colorScheme))
                        .shadow(color: GalleryTheme.pillShadow(colorScheme), radius: 12, x: 0, y: 4)
                )
                .overlay(
                    Circle()
                        .strokeBorder(GalleryTheme.hairline(colorScheme), lineWidth: 1)
                )
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { isHistoryButtonHovering = $0 }
        .spatialTooltip("历史记录  ⌘F", edge: .bottom, anchor: .trailing)
        .accessibilityLabel("历史记录")
        .modifier(HitFrameModifier(key: "nav:history", recorder: hitRecorder))
    }

    private var zenRestorePill: some View {
        Button {
            withAnimation(.spring(response: 0.28, dampingFraction: 0.86)) {
                store.toggleZenClear()
            }
        } label: {
            HStack(spacing: 6) {
                LucideIcon(kind: .eye, size: 13.5, lineWidth: 1.75)
                    .foregroundStyle(GalleryTheme.inkSecondary(colorScheme))
                Text("恢复")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(GalleryTheme.inkSecondary(colorScheme))
                Text("⌘\\")
                    .font(.system(size: 10.5, weight: .medium, design: .rounded))
                    .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(
                Capsule()
                    .fill(GalleryTheme.pillFill(colorScheme))
                    .shadow(color: GalleryTheme.pillShadow(colorScheme), radius: 12, x: 0, y: 4)
            )
            .overlay(
                Capsule()
                    .strokeBorder(GalleryTheme.hairline(colorScheme), lineWidth: 1)
            )
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("恢复界面控件")
        .modifier(HitFrameModifier(key: "zen:restore", recorder: hitRecorder))
    }
}

// MARK: - Menu Bar Dropdown (Pure-White Minimalist Line-Art Popover)

struct MenuBarDropdownView: View {
    @ObservedObject var store: OddjobStore
    @Environment(\.openWindow) private var openWindow
    @Environment(\.colorScheme) private var colorScheme

    private func openMonitor(selecting itemID: AgentSessionItem.ID? = nil, openHistory: Bool = false) {
        if openHistory {
            store.openHistory()
        } else {
            store.closeHistory()
            if let itemID {
                store.expandedID = itemID
            }
        }
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            let live = store.liveItems
            if live.isEmpty {
                VStack(spacing: 8) {
                    Canvas { ctx, size in
                        let cx = size.width * 0.5
                        let cy = floor(size.height * 0.5) + 0.5
                        let tint = GalleryTheme.inkMuted(colorScheme)
                        var p = Path()
                        p.move(to: CGPoint(x: 16, y: cy))
                        p.addLine(to: CGPoint(x: cx - 8, y: cy))
                        p.move(to: CGPoint(x: cx + 8, y: cy))
                        p.addLine(to: CGPoint(x: size.width - 16, y: cy))
                        ctx.stroke(p, with: .color(tint.opacity(0.32)), lineWidth: 0.75)
                        let r: CGFloat = 2.5
                        ctx.stroke(
                            Path(ellipseIn: CGRect(x: cx - r, y: cy - r, width: r * 2, height: r * 2)),
                            with: .color(tint.opacity(0.62)),
                            lineWidth: 1.0
                        )
                    }
                    .frame(height: 14)

                    Text(store.scanError ?? "当前无运行任务")
                        .font(.system(size: 11.5))
                        .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
            } else {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(live.prefix(6)) { item in
                        MenuBarTrackRow(item: item) {
                            openMonitor(selecting: item.id)
                        }
                    }
                    if live.count > 6 {
                        Button { openMonitor() } label: {
                            Text("另有 \(live.count - 6) 项…")
                                .font(.system(size: 11))
                                .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            Rectangle()
                .fill(GalleryTheme.hairline(colorScheme))
                .frame(height: 1)

            HStack(spacing: 8) {
                Button { openMonitor() } label: {
                    HStack(spacing: 6) {
                        LucideIcon(kind: .appWindowMac, size: 13.5, lineWidth: 1.75)
                            .foregroundStyle(GalleryTheme.inkSecondary(colorScheme))
                        Text("观察窗")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(GalleryTheme.ink(colorScheme))
                    }
                    .padding(.horizontal, 11)
                    .frame(height: 26)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(GalleryTheme.subtleFill(colorScheme))
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(GalleryTheme.hairline(colorScheme), lineWidth: 1)
                    )
                    .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .buttonStyle(.plain)

                Spacer()

                menuBarIconButton(
                    icon: .history,
                    tint: GalleryTheme.inkSecondary(colorScheme),
                    tooltip: "历史记录  ⌘F"
                ) {
                    openMonitor(openHistory: true)
                }

                menuBarIconButton(
                    icon: .power,
                    tint: GalleryTheme.inkMuted(colorScheme),
                    hoverTint: GalleryTheme.coral,
                    tooltip: "退出 Oddjob",
                    anchor: .trailing
                ) {
                    NSApp.terminate(nil)
                }
            }
        }
        .padding(14)
        .frame(width: 396)
        .background(GalleryTheme.surface(colorScheme))
        .onAppear { store.setMenuVisible(true) }
        .onDisappear { store.setMenuVisible(false) }
    }

    private func menuBarIconButton(
        icon: LucideGlyphKind,
        tint: Color,
        hoverTint: Color? = nil,
        tooltip: String,
        anchor: HorizontalAlignment = .center,
        action: @escaping () -> Void
    ) -> some View {
        MenuBarCircleIconButton(
            icon: icon,
            tint: tint,
            hoverTint: hoverTint ?? GalleryTheme.ink(colorScheme),
            tooltip: tooltip,
            anchor: anchor,
            action: action
        )
    }
}

private struct MenuBarCircleIconButton: View {
    let icon: LucideGlyphKind
    let tint: Color
    let hoverTint: Color
    let tooltip: String
    let anchor: HorizontalAlignment
    let action: () -> Void

    @State private var isHovering = false
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        Button(action: action) {
            LucideIcon(kind: icon, size: 13.5, lineWidth: 1.75)
                .foregroundStyle(isHovering ? hoverTint : tint)
                .frame(width: 26, height: 26)
                .background(Circle().fill(GalleryTheme.subtleFill(colorScheme)))
                .overlay(Circle().strokeBorder(GalleryTheme.hairline(colorScheme), lineWidth: 0.9))
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { isHovering = $0 }
        .spatialTooltip(tooltip, edge: .top, anchor: anchor)
    }
}

private struct MenuBarTrackRow: View {
    let item: AgentSessionItem
    let action: () -> Void

    @State private var isHovering = false
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        Button(action: action) {
            HStack(spacing: 7) {
                OpticalReticle(item: item)

                Text(item.workspaceName)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(GalleryTheme.ink(colorScheme))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .layoutPriority(3)

                Text(sessionDisplay(for: item, maxChars: 11))
                    .font(.system(size: 11, weight: .regular))
                    .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .layoutPriority(1)

                ArchitecturalLeaderLine(
                    emphasized: isHovering,
                    isExpanded: false,
                    centerFill: isHovering ? GalleryTheme.hoverBand(colorScheme) : GalleryTheme.surface(colorScheme)
                )
                .layoutPriority(0)

                HStack(spacing: 5) {
                    Text(item.executor)
                        .font(.system(size: 11, weight: .regular))
                        .foregroundStyle(GalleryTheme.inkSecondary(colorScheme))
                        .fixedSize()

                    if let model = cleanModelDisplay(for: item) {
                        Text(model)
                            .font(.system(size: 11))
                            .foregroundStyle(GalleryTheme.inkMuted(colorScheme))
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }

                    Text(item.elapsedDisplay)
                        .font(.system(size: 11, weight: .medium, design: .monospaced).monospacedDigit())
                        .foregroundStyle(GalleryTheme.inkSecondary(colorScheme))
                        .fixedSize()
                }
                .layoutPriority(2)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 7)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(isHovering ? GalleryTheme.hoverBand(colorScheme) : Color.clear)
            )
            .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { over in
            withAnimation(.easeOut(duration: 0.12)) { isHovering = over }
        }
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

        let size = CGSize(width: 720, height: 480)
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
            view: MenuBarDropdownView(store: dropdownStore)
                .environment(\.colorScheme, .light)
                .environment(\.oddjobStaticSnapshot, true),
            width: 396,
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
        historyStore.isHistoryPresented = true

        return [
            ("monitor-active-light.png", AnyView(
                AgentMonitorWindowView(store: OddjobStore(demoItems: items))
                    .environment(\.colorScheme, .light)
                    .environment(\.oddjobStaticSnapshot, true)
            ), false),
            ("monitor-expanded-light.png", AnyView(
                AgentMonitorWindowView(store: expandedStore)
                    .environment(\.colorScheme, .light)
                    .environment(\.oddjobStaticSnapshot, true)
            ), false),
            ("monitor-history-light.png", AnyView(
                AgentMonitorWindowView(store: historyStore)
                    .environment(\.colorScheme, .light)
                    .environment(\.oddjobStaticSnapshot, true)
            ), false),
            ("monitor-active-dark.png", AnyView(
                AgentMonitorWindowView(store: OddjobStore(demoItems: items))
                    .environment(\.colorScheme, .dark)
                    .environment(\.oddjobStaticSnapshot, true)
            ), true),
            ("monitor-empty-light.png", AnyView(
                AgentMonitorWindowView(store: OddjobStore(demoItems: []))
                    .environment(\.colorScheme, .light)
                    .environment(\.oddjobStaticSnapshot, true)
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
                worktreePath: "~/workspace/photon-canvas-worktrees/canvas-layer-cache",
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
                runner: "claude",
                model: "claude-opus-4-7",
                worktreePath: "~/workspace/query-engine-worktrees/index-compaction",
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
                runner: "dsh",
                model: nil,
                worktreePath: "~/workspace/oddjob-worktrees/menubar-layout",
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
                worktreePath: "~/workspace/billing-api-worktrees/webhook-idempotency",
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
                worktreePath: "~/workspace/docs-portal-worktrees/search-indexer",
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
                worktreePath: "~/workspace/media-pipeline-worktrees/codec-fuzz-suite",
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
            .frame(width: 720, height: 480)
            .environment(\.colorScheme, .light)
            .environment(\.oddjobStaticSnapshot, true)
        let hosting = NSHostingView(rootView: view)
        hosting.frame = CGRect(x: 0, y: 0, width: 720, height: 480)
        let window = NSWindow(
            contentRect: CGRect(x: 0, y: 0, width: 720, height: 480),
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

        guard !store.isHistoryPresented, recorder.frames["header:search"] == nil else {
            fail("Active stage must not render any search control or header:search hit frame")
        }

        let activeKeys = ["nav:history", "demo-1#row", "demo-2#row", "demo-3#row"]
        for key in activeKeys {
            guard let frame = recorder.frames[key] else {
                fail("Missing hit frame for \(key)")
            }
            let minWidth: CGFloat = key == "nav:history" ? 28 : 540
            let minHeight: CGFloat = key == "nav:history" ? 28 : 28
            guard frame.width >= minWidth, frame.height >= minHeight else {
                fail("Hit region too small for \(key): \(frame)")
            }
        }

        let forbidden = recorder.frames.keys.filter { $0.contains("#action:") || $0.contains("#drawer:") }
        guard forbidden.isEmpty else {
            fail("Read-only UI must not render manual action buttons: \(forbidden)")
        }

        assertNoPairwiseOverlap(keys: activeKeys, frames: recorder.frames)

        // Expand top-most live row (sorted descending by sortTimestamp -> demo-3 is top, demo-2 is middle, demo-1 is bottom)
        let firstLive = store.liveItems[0]
        let secondLive = store.liveItems[1]
        let beforeSecond = recorder.frames["\(secondLive.id)#row"]!
        let beforeFirst = recorder.frames["\(firstLive.id)#row"]!
        let beforeGap = beforeSecond.minY - beforeFirst.minY

        store.toggleExpanded(firstLive)
        guard store.expandedID == firstLive.id else { fail("Expand toggle did not expand row") }
        window.layoutIfNeeded()
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.3))

        let forbiddenAfter = recorder.frames.keys.filter { $0.contains("#action:") || $0.contains("#drawer:") }
        guard forbiddenAfter.isEmpty else {
            fail("Expanded read-only drawer must not render action buttons: \(forbiddenAfter)")
        }
        guard let afterFirst = recorder.frames["\(firstLive.id)#row"],
              let afterSecond = recorder.frames["\(secondLive.id)#row"] else {
            fail("Missing row frames after expanding \(firstLive.id)")
        }
        let afterGap = afterSecond.minY - afterFirst.minY
        guard afterGap > beforeGap + 30, !overlaps(afterFirst, afterSecond) else {
            fail("Next row did not shift cleanly below expanded row: beforeGap=\(beforeGap) afterGap=\(afterGap)")
        }

        store.toggleExpanded(firstLive)
        guard store.expandedID == nil else { fail("Expand toggle did not collapse row") }

        // Open centered History & Search modal
        store.openHistory()
        window.layoutIfNeeded()
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.3))

        let modalKeys = ["header:search", "modal:close", "demo-4#historyRow", "demo-5#historyRow", "demo-6#historyRow"]
        for key in modalKeys {
            guard let frame = recorder.frames[key] else {
                fail("History modal missing hit frame for \(key)")
            }
            let minWidth: CGFloat = key == "modal:close" ? 26 : (key == "header:search" ? 180 : 520)
            let minHeight: CGFloat = key == "modal:close" ? 26 : (key == "header:search" ? 26 : 28)
            guard frame.width >= minWidth, frame.height >= minHeight else {
                fail("History modal hit region too small for \(key): \(frame)")
            }
        }
        assertNoPairwiseOverlap(keys: modalKeys, frames: recorder.frames)

        // Close modal and verify Zen Clear (⌘\)
        store.closeHistory()
        store.toggleZenClear()
        window.layoutIfNeeded()
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.25))

        guard let restoreFrame = recorder.frames["zen:restore"] else {
            fail("Zen mode must render zen:restore hit frame")
        }
        guard restoreFrame.width >= 56, restoreFrame.height >= 24 else {
            fail("Zen restore hit region too small: \(restoreFrame)")
        }
        assertNoPairwiseOverlap(keys: ["zen:restore", "demo-1#row", "demo-2#row", "demo-3#row"], frames: recorder.frames)
    }

    private static func assertNoPairwiseOverlap(keys: [String], frames: [String: CGRect]) {
        for i in 0..<keys.count {
            for j in (i + 1)..<keys.count {
                let k1 = keys[i], k2 = keys[j]
                if let f1 = frames[k1], let f2 = frames[k2], overlaps(f1, f2) {
                    fail("Hit regions overlap: \(k1) (\(f1)) vs \(k2) (\(f2))")
                }
            }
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
        for window in NSApp.windows where window.identifier?.rawValue == "main" || window.title == "Oddjob" || window.title == "Agent 监视器" {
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
                            for window in NSApp.windows where window.identifier?.rawValue == "main" || window.title == "Oddjob" || window.title == "Agent 监视器" {
                                window.orderOut(nil)
                            }
                        }
                    }
                }
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 720, height: 480)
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
