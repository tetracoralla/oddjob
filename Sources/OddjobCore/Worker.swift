import Foundation

enum Worker: String, Codable {
    case codex, claude, dsh, agy, opencode, zcode, mcode, kimi

    var name: String {
        switch self {
        case .codex: "Codex"
        case .claude: "Claude Code"
        case .dsh: "DeepSeek Harness"
        case .agy: "Antigravity CLI"
        case .opencode: "OpenCode"
        case .zcode: "ZCode"
        case .mcode: "MiniMax Code"
        case .kimi: "Kimi Code"
        }
    }

    static let zcodeBundle = "/Applications/ZCode.app/Contents/Resources"
    static let zcodeScript = zcodeBundle + "/glm/zcode.cjs"
    static let zcodeProviders = zcodeBundle + "/config/provider/zcode-builtin.json"

    func command() throws -> [String] {
        if let executable = AgentJob.findExecutable(rawValue) { return [executable] }
        if self == .zcode && FileManager.default.isReadableFile(atPath: Self.zcodeScript) {
            guard FileManager.default.isReadableFile(atPath: Self.zcodeProviders) else {
                throw WatchError("ZCode.app 缺少自带的模型配置")
            }
            return [try AgentJob.executable("node"), Self.zcodeScript]
        }
        throw WatchError("未找到 \(name) 执行器（\(rawValue)）")
    }

    func validate(model: String, effort: String, extra: [String]) throws {
        if (self == .zcode || self == .dsh) && !model.isEmpty {
            throw WatchError("\(name) 使用客户端配置的模型，不支持 --model")
        }
        if !effort.isEmpty {
            guard [.codex, .claude, .agy, .mcode].contains(self) else { throw WatchError("\(name) 不支持 --effort") }
            guard effort.wholeMatch(of: /[A-Za-z0-9_-]+/) != nil else { throw WatchError("无效的 --effort 参数") }
        }
        if !extra.isEmpty && ![.codex, .claude, .dsh, .agy, .kimi].contains(self) {
            throw WatchError("\(name) 不支持 --extra-dir")
        }
    }

    func normalizeModel(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard self == .codex, !trimmed.isEmpty else { return trimmed }
        if trimmed.wholeMatch(of: /\d+(?:\.\d+)?-[A-Za-z0-9._-]+/) != nil {
            return "gpt-\(trimmed)"
        }
        return trimmed
    }

    func normalizeSpeed(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed.isEmpty { return "" }
        guard self == .codex else {
            throw WatchError("\(name) 不支持 --speed")
        }
        switch trimmed {
        case "fast", "priority":
            return "priority"
        case "standard", "default":
            return "default"
        default:
            throw WatchError("无效的 --speed，仅支持 fast 或 standard")
        }
    }

    static func validateCollectPatterns(_ patterns: [String]) throws -> [String] {
        var out: [String] = []
        for raw in patterns {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else {
                throw WatchError("无效的 --collect 规则：不能为空")
            }
            if trimmed.hasPrefix("/") || trimmed.hasPrefix("\\") || trimmed.hasPrefix("~") {
                throw WatchError("无效的 --collect 规则（必须为相对路径）：\(trimmed)")
            }
            if trimmed.count >= 2 {
                let first = trimmed[trimmed.startIndex]
                let second = trimmed[trimmed.index(after: trimmed.startIndex)]
                if first.isASCII && first.isLetter && second == ":" {
                    throw WatchError("无效的 --collect 规则（禁止盘符路径）：\(trimmed)")
                }
            }
            let normalized = trimmed.replacingOccurrences(of: "\\", with: "/")
            let parts = normalized.split(separator: "/", omittingEmptySubsequences: false)
            if parts.contains(where: { $0 == ".." }) {
                throw WatchError("无效的 --collect 规则（禁止 .. 越界）：\(trimmed)")
            }
            let cleaned = normalized.hasPrefix("./") ? String(normalized.dropFirst(2)) : normalized
            guard !cleaned.isEmpty else {
                throw WatchError("无效的 --collect 规则：\(trimmed)")
            }
            out.append(cleaned)
        }
        return out
    }
}
