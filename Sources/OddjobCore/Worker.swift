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
}
