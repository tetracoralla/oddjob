import CryptoKit
import Darwin
import Foundation
import os

// MARK: - Private Network Boundary Guard

package enum PrivateNetworkGuard {
    static func isAllowedIPv4(_ b0: UInt8, _ b1: UInt8, _ b2: UInt8, _ b3: UInt8) -> Bool {
        if b0 == 127 { return true }                           // Loopback 127.0.0.0/8
        if b0 == 169 && b1 == 254 { return true }              // Thunderbolt / USB-C link-local 169.254.0.0/16
        if b0 == 10 { return true }                            // RFC1918 10.0.0.0/8
        if b0 == 172 && (16...31).contains(b1) { return true } // RFC1918 172.16.0.0/12
        if b0 == 192 && b1 == 168 { return true }              // RFC1918 192.168.0.0/16
        if b0 == 100 && (64...127).contains(b1) { return true } // Tailscale CGNAT 100.64.0.0/10
        _ = (b2, b3)
        return false
    }

    package static func isAllowedIP(_ raw: String) -> Bool {
        var ip = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if ip.hasPrefix("[") && ip.hasSuffix("]") {
            ip = String(ip.dropFirst().dropLast())
        }
        if let pct = ip.firstIndex(of: "%") {
            ip = String(ip[..<pct])
        }
        guard !ip.isEmpty, ip != "0.0.0.0", ip != "::" else { return false }

        var v4 = in_addr()
        if ip.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            let addr = UInt32(bigEndian: v4.s_addr)
            return isAllowedIPv4(
                UInt8((addr >> 24) & 0xff),
                UInt8((addr >> 16) & 0xff),
                UInt8((addr >> 8) & 0xff),
                UInt8(addr & 0xff)
            )
        }

        var v6 = in6_addr()
        if ip.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            let bytes = withUnsafeBytes(of: &v6) { Array($0) }
            guard bytes.count == 16 else { return false }
            // ::1 loopback
            if bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1 { return true }
            // fe80::/10 link-local
            if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { return true }
            // fc00::/7 unique local (includes Tailscale fd7a:115c:a1e0::/48)
            if (bytes[0] & 0xfe) == 0xfc { return true }
            // ::ffff:a.b.c.d IPv4-mapped IPv6
            if bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xff && bytes[11] == 0xff {
                return isAllowedIPv4(bytes[12], bytes[13], bytes[14], bytes[15])
            }
            return false
        }
        return false
    }

    package static func parseBind(_ spec: String) throws -> (host: String?, port: UInt16, privateOnlyAllInterfaces: Bool) {
        let trimmed = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let colon = trimmed.lastIndex(of: ":") else {
            throw WatchError("无效的 --bind 地址（需要 <private-ip>:<port> 或 private:<port>）：\(spec)")
        }
        let hostPart = String(trimmed[..<colon])
        let portPart = String(trimmed[trimmed.index(after: colon)...])
        guard let port = UInt16(portPart) else {
            throw WatchError("无效的监听端口：\(portPart)")
        }
        if hostPart.lowercased() == "private" {
            return (nil, port, true)
        }
        var cleanHost = hostPart
        if cleanHost.hasPrefix("[") && cleanHost.hasSuffix("]") {
            cleanHost = String(cleanHost.dropFirst().dropLast())
        }
        guard isAllowedIP(cleanHost) else {
            throw WatchError("拒绝绑定公网或通配地址（\(cleanHost)）；worker-serve 仅允许回环、雷电直连 169.254.x.x、局域网或 Tailscale 私网地址，或使用 private:<port>")
        }
        return (cleanHost, port, false)
    }

    static func parsePublicBind(_ spec: String) throws -> (host: String?, port: UInt16) {
        let trimmed = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let colon = trimmed.lastIndex(of: ":") else {
            throw WatchError("无效的 --bind 地址（需要 <host>:<port>）：\(spec)")
        }
        let hostPart = String(trimmed[..<colon]).trimmingCharacters(in: .whitespacesAndNewlines)
        let portPart = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = UInt16(portPart) else {
            throw WatchError("无效的监听端口：\(portPart)")
        }
        if hostPart.isEmpty || hostPart == "0.0.0.0" || hostPart == "*" {
            return (nil, port)
        }
        if hostPart.lowercased() == "localhost" {
            return ("127.0.0.1", port)
        }
        var v4 = in_addr()
        guard hostPart.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 else {
            throw WatchError("relay-serve 仅支持 IPv4 绑定地址（如 127.0.0.1:47622 或 0.0.0.0:47622）：\(hostPart)")
        }
        return (hostPart, port)
    }

    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        if a.count != b.count || a.isEmpty { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }
}

// MARK: - Crypto Encodings, Atomic 0600 IO & Local Network Helpers

package enum OddjobCrypto {
    package static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    package static func base64URLDecode(_ raw: String) -> Data? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = s.count % 4
        if rem == 1 { return nil }
        if rem > 0 {
            s.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: s)
    }

    package static func hexEncode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    package static func hexDecode(_ hex: String) -> Data? {
        let s = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let byte = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(byte)
            idx = next
        }
        return out
    }

    package static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        if count > 0 {
            let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
            if status != errSecSuccess {
                for i in 0..<count { bytes[i] = UInt8.random(in: 0...255) }
            }
        }
        return Data(bytes)
    }

    package static func deriveDeviceId(signPubRaw: Data) -> String {
        let digest = Data(SHA256.hash(data: signPubRaw))
        return hexEncode(Data(digest.prefix(16)))
    }

    static func encodeUInt32BE(_ value: UInt32) -> Data {
        var be = value.bigEndian
        return withUnsafeBytes(of: &be) { Data($0) }
    }

    static func decodeUInt32BE(_ data: Data) -> UInt32 {
        var val: UInt32 = 0
        for b in data { val = (val << 8) | UInt32(b) }
        return val
    }

    static func encodeInt64BE(_ value: Int64) -> Data {
        var be = value.bigEndian
        return withUnsafeBytes(of: &be) { Data($0) }
    }

    static func decodeInt64BE(_ data: Data) -> Int64 {
        var val: UInt64 = 0
        for b in data { val = (val << 8) | UInt64(b) }
        return Int64(bitPattern: val)
    }

    static func isValidDeviceId(_ s: String) -> Bool {
        s.wholeMatch(of: /[0-9a-f]{32}/) != nil
    }

    static func isValidSlotId(_ s: String) -> Bool {
        s.wholeMatch(of: /[0-9a-f]{24}/) != nil
    }

    static func isValidReqId(_ s: String) -> Bool {
        s.wholeMatch(of: /[A-Za-z0-9._-]{8,96}/) != nil
    }

    static func writeFileAtomic0600(_ data: Data, to destination: URL) throws {
        let fm = FileManager.default
        let dir = destination.deletingLastPathComponent()
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let tmp = dir.appendingPathComponent(".\(destination.lastPathComponent).tmp-\(UUID().uuidString)")
        let fd = open(tmp.path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw WatchError("无法写入状态文件 \(destination.path)：\(String(cString: strerror(errno)))")
        }
        var writeErr: Int32 = 0
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < data.count {
                let n = Darwin.write(fd, base.advanced(by: sent), data.count - sent)
                if n < 0 {
                    if errno == EINTR { continue }
                    writeErr = errno
                    break
                }
                sent += n
            }
        }
        _ = fchmod(fd, 0o600)
        close(fd)
        if writeErr != 0 {
            try? fm.removeItem(at: tmp)
            throw WatchError("写入状态文件失败 \(destination.path)：\(String(cString: strerror(writeErr)))")
        }
        if Darwin.rename(tmp.path, destination.path) != 0 {
            let err = errno
            try? fm.removeItem(at: tmp)
            throw WatchError("替换状态文件失败 \(destination.path)：\(String(cString: strerror(err)))")
        }
    }

    static func localArch() -> String {
        #if arch(x86_64)
        return "x64"
        #else
        return "arm64"
        #endif
    }

    static func localHostname() -> String {
        Host.current().localizedName ?? ProcessInfo.processInfo.hostName
    }

    static func localBonjourHost() -> String? {
        var buf = [CChar](repeating: 0, count: 256)
        guard gethostname(&buf, buf.count) == 0 else { return nil }
        let utf8Bytes = buf.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }
        let raw = String(decoding: utf8Bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty, raw.lowercased() != "localhost" else { return nil }
        if raw.lowercased().hasSuffix(".local") { return raw }
        if !raw.contains(".") { return "\(raw).local" }
        return nil
    }

    static func detectPrivateLANIPv4s() -> [String] {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return [] }
        defer { freeifaddrs(first) }

        var preferred: [String] = []
        var others: [String] = []
        var seen = Set<String>()

        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let ifa = cur {
            defer { cur = ifa.pointee.ifa_next }
            let flags = Int32(ifa.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_RUNNING) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
            guard let addrPtr = ifa.pointee.ifa_addr, addrPtr.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let sin = addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let ipNum = UInt32(bigEndian: sin.sin_addr.s_addr)
            let b0 = UInt8((ipNum >> 24) & 0xff)
            let b1 = UInt8((ipNum >> 16) & 0xff)
            let b2 = UInt8((ipNum >> 8) & 0xff)
            let b3 = UInt8(ipNum & 0xff)
            // Exclude loopback 127/8 and Clash fake-IP 198.18/16
            if b0 == 127 || (b0 == 198 && b1 == 18) { continue }
            guard PrivateNetworkGuard.isAllowedIPv4(b0, b1, b2, b3) else { continue }
            let ip = "\(b0).\(b1).\(b2).\(b3)"
            guard seen.insert(ip).inserted else { continue }
            let name = String(cString: ifa.pointee.ifa_name)
            if name == "en0" || name == "en1" {
                preferred.append(ip)
            } else {
                others.append(ip)
            }
        }
        return preferred + others
    }
}

// MARK: - Persistent Identity, Authorized Peers & Worker Config

package struct DeviceIdentity: Codable, Sendable {
    package let version: Int
    package let device_id: String
    package let sign_priv: String
    package let sign_pub: String
    package let enc_priv: String
    package let enc_pub: String
    package let created_at: Int64

    enum CodingKeys: String, CodingKey {
        case version, device_id, sign_priv, sign_pub, enc_priv, enc_pub, created_at
    }

    package init(
        version: Int = 1,
        device_id: String,
        sign_priv: String,
        sign_pub: String,
        enc_priv: String,
        enc_pub: String,
        created_at: Int64
    ) {
        self.version = version
        self.device_id = device_id
        self.sign_priv = sign_priv
        self.sign_pub = sign_pub
        self.enc_priv = enc_priv
        self.enc_pub = enc_pub
        self.created_at = created_at
    }

    package init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decodeIfPresent(Int.self, forKey: .version) ?? 1
        device_id = try c.decode(String.self, forKey: .device_id)
        sign_priv = try c.decode(String.self, forKey: .sign_priv)
        sign_pub = try c.decode(String.self, forKey: .sign_pub)
        enc_priv = try c.decode(String.self, forKey: .enc_priv)
        enc_pub = try c.decode(String.self, forKey: .enc_pub)
        if let i = try? c.decode(Int64.self, forKey: .created_at) {
            created_at = i
        } else if let d = try? c.decode(Double.self, forKey: .created_at) {
            created_at = Int64(d)
        } else {
            created_at = 0
        }
    }

    package static func generate() -> DeviceIdentity {
        let sPriv = Curve25519.Signing.PrivateKey()
        let ePriv = Curve25519.KeyAgreement.PrivateKey()
        let sPubRaw = sPriv.publicKey.rawRepresentation
        let ePubRaw = ePriv.publicKey.rawRepresentation
        return DeviceIdentity(
            version: 1,
            device_id: OddjobCrypto.deriveDeviceId(signPubRaw: sPubRaw),
            sign_priv: OddjobCrypto.base64URLEncode(sPriv.rawRepresentation),
            sign_pub: OddjobCrypto.base64URLEncode(sPubRaw),
            enc_priv: OddjobCrypto.base64URLEncode(ePriv.rawRepresentation),
            enc_pub: OddjobCrypto.base64URLEncode(ePubRaw),
            created_at: Int64(Date().timeIntervalSince1970)
        )
    }

    package static func loadOrCreate(at root: URL = AgentJob.root) throws -> DeviceIdentity {
        let file = root.appendingPathComponent("identity.json")
        if FileManager.default.fileExists(atPath: file.path) {
            let data = try Data(contentsOf: file)
            let id = try JSONDecoder().decode(DeviceIdentity.self, from: data)
            try id.validate()
            return id
        }
        let fresh = generate()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        try OddjobCrypto.writeFileAtomic0600(encoder.encode(fresh), to: file)
        return fresh
    }

    func validate() throws {
        guard let spRaw = OddjobCrypto.base64URLDecode(sign_pub), spRaw.count == 32,
              let skRaw = OddjobCrypto.base64URLDecode(sign_priv), skRaw.count == 32,
              let epRaw = OddjobCrypto.base64URLDecode(enc_pub), epRaw.count == 32,
              let ekRaw = OddjobCrypto.base64URLDecode(enc_priv), ekRaw.count == 32 else {
            throw WatchError("identity.json 密钥格式损坏")
        }
        guard OddjobCrypto.deriveDeviceId(signPubRaw: spRaw) == device_id else {
            throw WatchError("identity.json device_id 与公钥不匹配")
        }
        _ = try Curve25519.Signing.PrivateKey(rawRepresentation: skRaw)
        _ = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: ekRaw)
    }

    package func signPrivateKey() throws -> Curve25519.Signing.PrivateKey {
        guard let raw = OddjobCrypto.base64URLDecode(sign_priv), raw.count == 32 else {
            throw WatchError("无效的 Ed25519 私钥")
        }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
    }

    package func encPrivateKey() throws -> Curve25519.KeyAgreement.PrivateKey {
        guard let raw = OddjobCrypto.base64URLDecode(enc_priv), raw.count == 32 else {
            throw WatchError("无效的 X25519 私钥")
        }
        return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw)
    }

    package func signPubRaw() throws -> Data {
        guard let raw = OddjobCrypto.base64URLDecode(sign_pub), raw.count == 32 else {
            throw WatchError("无效的 Ed25519 公钥")
        }
        return raw
    }

    package func encPubRaw() throws -> Data {
        guard let raw = OddjobCrypto.base64URLDecode(enc_pub), raw.count == 32 else {
            throw WatchError("无效的 X25519 公钥")
        }
        return raw
    }
}

package struct AuthorizedPeer: Codable, Sendable {
    package let device_id: String
    package let name: String
    package let platform: String
    package let arch: String
    package let sign_pub: String
    package let enc_pub: String
    package let paired_at: Int64

    enum CodingKeys: String, CodingKey {
        case device_id, name, platform, arch, sign_pub, enc_pub, paired_at
    }

    package init(
        device_id: String,
        name: String,
        platform: String,
        arch: String,
        sign_pub: String,
        enc_pub: String,
        paired_at: Int64
    ) {
        self.device_id = device_id
        self.name = name
        self.platform = platform
        self.arch = arch
        self.sign_pub = sign_pub
        self.enc_pub = enc_pub
        self.paired_at = paired_at
    }

    package init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        device_id = try c.decode(String.self, forKey: .device_id)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        platform = try c.decodeIfPresent(String.self, forKey: .platform) ?? ""
        arch = try c.decodeIfPresent(String.self, forKey: .arch) ?? ""
        sign_pub = try c.decode(String.self, forKey: .sign_pub)
        enc_pub = try c.decode(String.self, forKey: .enc_pub)
        if let i = try? c.decode(Int64.self, forKey: .paired_at) {
            paired_at = i
        } else if let d = try? c.decode(Double.self, forKey: .paired_at) {
            paired_at = Int64(d)
        } else {
            paired_at = 0
        }
    }
}

private struct AuthorizedPeersFile: Codable {
    var peers: [String: AuthorizedPeer]
}

package enum AuthorizedPeersStore {
    static func fileURL(at root: URL = AgentJob.root) -> URL {
        root.appendingPathComponent("authorized_peers.json")
    }

    package static func loadAll(at root: URL = AgentJob.root) throws -> [String: AuthorizedPeer] {
        let url = fileURL(at: root)
        guard FileManager.default.fileExists(atPath: url.path) else { return [:] }
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(AuthorizedPeersFile.self, from: data).peers
    }

    package static func upsert(_ peer: AuthorizedPeer, at root: URL = AgentJob.root) throws {
        var peers = (try? loadAll(at: root)) ?? [:]
        peers[peer.device_id] = peer
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        try OddjobCrypto.writeFileAtomic0600(encoder.encode(AuthorizedPeersFile(peers: peers)), to: fileURL(at: root))
    }

    package static func find(deviceId: String, at root: URL = AgentJob.root) -> AuthorizedPeer? {
        (try? loadAll(at: root))?[deviceId]
    }
}

package struct WorkerConfig: Codable, Sendable {
    package var bind: String?
    package var relay_url: String?
    package var slots: Int?
    package var tags: [String]?

    static func fileURL(at root: URL = AgentJob.root) -> URL {
        root.appendingPathComponent("worker_config.json")
    }

    static func load(at root: URL = AgentJob.root) -> WorkerConfig? {
        let url = fileURL(at: root)
        guard FileManager.default.fileExists(atPath: url.path),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(WorkerConfig.self, from: data)
    }

    func save(at root: URL = AgentJob.root) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        try OddjobCrypto.writeFileAtomic0600(encoder.encode(self), to: Self.fileURL(at: root))
    }
}

// MARK: - MITM-Proof Pairing Protocol v1 (oj1:)

package struct PairToken: Sendable {
    package let kPair: Data
    package let relayURL: String?
    package let lanURLs: [String]
}

package struct PairOffer: Codable, Sendable {
    package let v: Int
    package let device_id: String
    package let hostname: String
    package let platform: String
    package let arch: String
    package let sign_pub: String
    package let enc_pub: String
    package let lan_urls: [String]
    package let relay_url: String
    package let slots: Int
    package let tags: [String]

    enum CodingKeys: String, CodingKey {
        case v, device_id, hostname, platform, arch, sign_pub, enc_pub, lan_urls, relay_url, slots, tags
    }

    package init(
        v: Int = 1,
        device_id: String,
        hostname: String,
        platform: String,
        arch: String,
        sign_pub: String,
        enc_pub: String,
        lan_urls: [String],
        relay_url: String,
        slots: Int,
        tags: [String]
    ) {
        self.v = v
        self.device_id = device_id
        self.hostname = hostname
        self.platform = platform
        self.arch = arch
        self.sign_pub = sign_pub
        self.enc_pub = enc_pub
        self.lan_urls = lan_urls
        self.relay_url = relay_url
        self.slots = slots
        self.tags = tags
    }

    package init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        device_id = try c.decode(String.self, forKey: .device_id)
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        platform = try c.decodeIfPresent(String.self, forKey: .platform) ?? ""
        arch = try c.decodeIfPresent(String.self, forKey: .arch) ?? ""
        sign_pub = try c.decode(String.self, forKey: .sign_pub)
        enc_pub = try c.decode(String.self, forKey: .enc_pub)
        lan_urls = try c.decodeIfPresent([String].self, forKey: .lan_urls) ?? []
        relay_url = try c.decodeIfPresent(String.self, forKey: .relay_url) ?? ""
        slots = max(1, try c.decodeIfPresent(Int.self, forKey: .slots) ?? 2)
        tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
    }
}

package struct PairAccept: Codable, Sendable {
    package let v: Int
    package let device_id: String
    package let hostname: String
    package let platform: String
    package let arch: String
    package let sign_pub: String
    package let enc_pub: String
    package let sig: String

    package init(
        v: Int = 1,
        device_id: String,
        hostname: String,
        platform: String,
        arch: String,
        sign_pub: String,
        enc_pub: String,
        sig: String
    ) {
        self.v = v
        self.device_id = device_id
        self.hostname = hostname
        self.platform = platform
        self.arch = arch
        self.sign_pub = sign_pub
        self.enc_pub = enc_pub
        self.sig = sig
    }
}

private struct PairTokenWire: Codable {
    let s: String
    let r: String?
    let u: [String]?
}

package enum PairProtocol {
    static let pairSalt = Data("oddjob-pair-salt-v1".utf8)

    package static func deriveSession(kPair: Data) throws -> (slotId: String, kOffer: SymmetricKey, kAccept: SymmetricKey) {
        guard kPair.count == 16 else {
            throw WatchError("无效的配对密钥长度（需要 16 字节）")
        }
        let slotHash = Data(SHA256.hash(data: Data("oddjob-pair-slot-v1:".utf8) + kPair))
        let slotId = OddjobCrypto.hexEncode(Data(slotHash.prefix(12)))
        let ikm = SymmetricKey(data: kPair)
        let kOffer = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: pairSalt, info: Data("offer".utf8), outputByteCount: 32)
        let kAccept = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: pairSalt, info: Data("accept".utf8), outputByteCount: 32)
        return (slotId, kOffer, kAccept)
    }

    package static func encodeToken(kPair: Data, relayURL: String?, lanURLs: [String]) throws -> String {
        guard kPair.count == 16 else { throw WatchError("无效的配对密钥长度") }
        let wire = PairTokenWire(s: OddjobCrypto.base64URLEncode(kPair), r: relayURL ?? "", u: lanURLs)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(wire)
        return "oj1:" + OddjobCrypto.base64URLEncode(data)
    }

    package static func decodeToken(_ raw: String) throws -> PairToken {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("oj1:") else {
            throw WatchError("无效的配对码（需要以 oj1: 开头）")
        }
        let b64 = String(trimmed.dropFirst(4))
        guard let jsonData = OddjobCrypto.base64URLDecode(b64) else {
            throw WatchError("配对码 base64url 解码失败")
        }
        let wire = try JSONDecoder().decode(PairTokenWire.self, from: jsonData)
        guard let kPair = OddjobCrypto.base64URLDecode(wire.s), kPair.count == 16 else {
            throw WatchError("配对码缺少有效的 16 字节密钥")
        }
        let relay = wire.r.map(TargetsRegistry.normalizeURL).flatMap { $0.isEmpty ? nil : $0 }
        let lans = (wire.u ?? []).map(TargetsRegistry.normalizeURL).filter { !$0.isEmpty }
        return PairToken(kPair: kPair, relayURL: relay, lanURLs: lans)
    }

    package static func sealOffer(_ offer: PairOffer, slotId: String, kOffer: SymmetricKey) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let plaintext = try encoder.encode(offer)
        let box = try ChaChaPoly.seal(plaintext, using: kOffer, nonce: ChaChaPoly.Nonce(), authenticating: Data("offer:\(slotId)".utf8))
        return OddjobCrypto.base64URLEncode(box.combined)
    }

    package static func openOffer(_ sealed: String, slotId: String, kOffer: SymmetricKey) throws -> PairOffer {
        guard let combined = OddjobCrypto.base64URLDecode(sealed), combined.count >= 28 else {
            throw WatchError("配对 offer 密文格式无效")
        }
        let box = try ChaChaPoly.SealedBox(combined: combined)
        let plaintext = try ChaChaPoly.open(box, using: kOffer, authenticating: Data("offer:\(slotId)".utf8))
        let offer = try JSONDecoder().decode(PairOffer.self, from: plaintext)
        guard offer.v == 1 else { throw WatchError("不支持的配对协议版本：\(offer.v)") }
        guard let spRaw = OddjobCrypto.base64URLDecode(offer.sign_pub), spRaw.count == 32,
              let epRaw = OddjobCrypto.base64URLDecode(offer.enc_pub), epRaw.count == 32 else {
            throw WatchError("配对 offer 公钥长度无效")
        }
        _ = try Curve25519.Signing.PublicKey(rawRepresentation: spRaw)
        _ = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: epRaw)
        guard OddjobCrypto.deriveDeviceId(signPubRaw: spRaw) == offer.device_id else {
            throw WatchError("配对 offer device_id 与签名公钥不匹配")
        }
        return offer
    }

    package static func signAccept(identity: DeviceIdentity, slotId: String, workerDeviceId: String) throws -> String {
        let msg = Data("oddjob-pair-accept-v1:\(slotId):\(workerDeviceId):\(identity.device_id)".utf8)
        let sig = try identity.signPrivateKey().signature(for: msg)
        return OddjobCrypto.base64URLEncode(sig)
    }

    package static func sealAccept(_ accept: PairAccept, slotId: String, kAccept: SymmetricKey) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let plaintext = try encoder.encode(accept)
        let box = try ChaChaPoly.seal(plaintext, using: kAccept, nonce: ChaChaPoly.Nonce(), authenticating: Data("accept:\(slotId)".utf8))
        return OddjobCrypto.base64URLEncode(box.combined)
    }

    package static func openAccept(
        _ sealed: String,
        slotId: String,
        expectedWorkerDeviceId: String,
        kAccept: SymmetricKey
    ) throws -> PairAccept {
        guard let combined = OddjobCrypto.base64URLDecode(sealed), combined.count >= 28 else {
            throw WatchError("配对 accept 密文格式无效")
        }
        let box = try ChaChaPoly.SealedBox(combined: combined)
        let plaintext = try ChaChaPoly.open(box, using: kAccept, authenticating: Data("accept:\(slotId)".utf8))
        let accept = try JSONDecoder().decode(PairAccept.self, from: plaintext)
        guard accept.v == 1 else { throw WatchError("不支持的配对协议版本：\(accept.v)") }
        guard let spRaw = OddjobCrypto.base64URLDecode(accept.sign_pub), spRaw.count == 32,
              let epRaw = OddjobCrypto.base64URLDecode(accept.enc_pub), epRaw.count == 32,
              let sigData = OddjobCrypto.base64URLDecode(accept.sig), sigData.count == 64 else {
            throw WatchError("配对 accept 公钥或签名长度无效")
        }
        guard OddjobCrypto.deriveDeviceId(signPubRaw: spRaw) == accept.device_id else {
            throw WatchError("配对 accept device_id 与签名公钥不匹配")
        }
        _ = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: epRaw)
        let signPub = try Curve25519.Signing.PublicKey(rawRepresentation: spRaw)
        let msg = Data("oddjob-pair-accept-v1:\(slotId):\(expectedWorkerDeviceId):\(accept.device_id)".utf8)
        guard signPub.isValidSignature(sigData, for: msg) else {
            throw WatchError("配对 accept Ed25519 签名校验失败")
        }
        return accept
    }
}

// MARK: - Binary E2EE Envelope v1 (OJE1)

package final class ReplayCache: @unchecked Sendable {
    package static let shared = ReplayCache()
    private let lock = NSLock()
    private let windowSec: Int64
    private var seen: [Data: Int64] = [:]

    package init(windowSec: Int64 = 600) {
        self.windowSec = windowSec
    }

    private func pruneLocked(nowSec: Int64) {
        if seen.isEmpty { return }
        let cutoff = nowSec - windowSec
        seen = seen.filter { $0.value >= cutoff }
    }

    package func contains(_ msgId: Data, nowSec: Int64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(nowSec: nowSec)
        return seen[msgId] != nil
    }

    package func recordIfNew(_ msgId: Data, nowSec: Int64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(nowSec: nowSec)
        if seen[msgId] != nil { return false }
        seen[msgId] = nowSec
        return true
    }
}

package enum OJE1 {
    static let contentType = "application/x-oddjob-e2ee"
    static let magic = Data("OJE1".utf8)
    static let maxSkewSec: Int64 = 300

    package static func seal(
        from sender: DeviceIdentity,
        toDeviceId: String,
        toEncPubRaw: Data,
        header: [String: Any],
        body: Data = Data(),
        timestampSec: Int64? = nil,
        msgId: Data? = nil
    ) throws -> Data {
        guard let senderIdBytes = OddjobCrypto.hexDecode(sender.device_id), senderIdBytes.count == 16,
              let recipientIdBytes = OddjobCrypto.hexDecode(toDeviceId), recipientIdBytes.count == 16 else {
            throw WatchError("OJE1 无效的 device_id")
        }
        guard toEncPubRaw.count == 32 else {
            throw WatchError("OJE1 接收方 X25519 公钥长度无效")
        }
        let headerData = try JSONSerialization.data(withJSONObject: header, options: [.sortedKeys, .withoutEscapingSlashes])
        guard headerData.count <= Int(UInt32.max) else {
            throw WatchError("OJE1 内层头过大")
        }
        var innerPlaintext = Data(capacity: 4 + headerData.count + body.count)
        innerPlaintext.append(OddjobCrypto.encodeUInt32BE(UInt32(headerData.count)))
        innerPlaintext.append(headerData)
        innerPlaintext.append(body)

        let ts = timestampSec ?? Int64(Date().timeIntervalSince1970)
        let msgIdBytes = msgId ?? OddjobCrypto.randomBytes(16)
        guard msgIdBytes.count == 16 else { throw WatchError("OJE1 msg_id 必须为 16 字节") }

        let ephPriv = Curve25519.KeyAgreement.PrivateKey()
        let ephPubRaw = ephPriv.publicKey.rawRepresentation
        let nonce = OddjobCrypto.randomBytes(12)

        var prefix92 = Data(capacity: 92)
        prefix92.append(magic)                                 // 0..<4
        prefix92.append(senderIdBytes)                         // 4..<20
        prefix92.append(recipientIdBytes)                      // 20..<36
        prefix92.append(OddjobCrypto.encodeInt64BE(ts))        // 36..<44
        prefix92.append(msgIdBytes)                            // 44..<60
        prefix92.append(ephPubRaw)                             // 60..<92

        let recipientEncPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: toEncPubRaw)
        let shared = try ephPriv.sharedSecretFromKeyAgreement(with: recipientEncPub)
        let info = Data("oddjob-oje1-key".utf8) + senderIdBytes + recipientIdBytes
        let aeadKey = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: nonce, sharedInfo: info, outputByteCount: 32)

        let box = try ChaChaPoly.seal(
            innerPlaintext,
            using: aeadKey,
            nonce: try ChaChaPoly.Nonce(data: nonce),
            authenticating: prefix92
        )
        let ciphertextAndTag = box.ciphertext + box.tag

        var prefix104 = Data(capacity: 104)
        prefix104.append(prefix92)
        prefix104.append(nonce)                                // 92..<104

        let ctHash = Data(SHA256.hash(data: ciphertextAndTag))
        let sigInput = prefix104 + ctHash                      // 136 bytes
        let sig = try sender.signPrivateKey().signature(for: sigInput) // 64 bytes

        var envelope = Data(capacity: 168 + ciphertextAndTag.count)
        envelope.append(prefix104)                             // 0..<104
        envelope.append(sig)                                   // 104..<168
        envelope.append(ciphertextAndTag)                      // 168..<end
        return envelope
    }

    package static func open(
        _ envelope: Data,
        localIdentity: DeviceIdentity,
        replayCache: ReplayCache = .shared,
        nowSec: Int64? = nil,
        lookupSenderSignPubRaw: (String) -> Data?
    ) throws -> (senderDeviceId: String, header: [String: Any], body: Data) {
        let bytes = Data(envelope)
        guard bytes.count >= 184 else {
            throw WatchError("OJE1 报文长度不足（\(bytes.count) < 184）")
        }
        guard Data(bytes[0..<4]) == magic else {
            throw WatchError("OJE1 魔数不匹配")
        }
        let senderIdBytes = Data(bytes[4..<20])
        let recipientIdBytes = Data(bytes[20..<36])
        let senderDeviceId = OddjobCrypto.hexEncode(senderIdBytes)
        let recipientDeviceId = OddjobCrypto.hexEncode(recipientIdBytes)
        guard recipientDeviceId == localIdentity.device_id else {
            throw WatchError("OJE1 接收方 device_id 不匹配")
        }

        let ts = OddjobCrypto.decodeInt64BE(Data(bytes[36..<44]))
        let now = nowSec ?? Int64(Date().timeIntervalSince1970)
        guard abs(now - ts) <= maxSkewSec else {
            throw WatchError("OJE1 时间戳超出允许窗口（±300s）")
        }

        let msgId = Data(bytes[44..<60])
        guard !replayCache.contains(msgId, nowSec: now) else {
            throw WatchError("OJE1 重放报文已拒绝")
        }

        guard let senderSignPubRaw = lookupSenderSignPubRaw(senderDeviceId), senderSignPubRaw.count == 32 else {
            throw WatchError("OJE1 未授权的发送方设备：\(senderDeviceId)")
        }

        let ephPubRaw = Data(bytes[60..<92])
        let nonce = Data(bytes[92..<104])
        let sig = Data(bytes[104..<168])
        let ciphertextAndTag = Data(bytes[168..<bytes.count])

        // Step 4: Verify Ed25519 signature BEFORE AEAD open
        let ctHash = Data(SHA256.hash(data: ciphertextAndTag))
        let sigInput = Data(bytes[0..<104]) + ctHash
        let senderSignPub = try Curve25519.Signing.PublicKey(rawRepresentation: senderSignPubRaw)
        guard senderSignPub.isValidSignature(sig, for: sigInput) else {
            throw WatchError("OJE1 Ed25519 签名校验失败")
        }

        // Step 5: Derive AEAD key & open ChaCha20-Poly1305
        let ephPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephPubRaw)
        let shared = try localIdentity.encPrivateKey().sharedSecretFromKeyAgreement(with: ephPub)
        let info = Data("oddjob-oje1-key".utf8) + senderIdBytes + recipientIdBytes
        let aeadKey = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: nonce, sharedInfo: info, outputByteCount: 32)

        let cipher = Data(ciphertextAndTag.dropLast(16))
        let tag = Data(ciphertextAndTag.suffix(16))
        let box = try ChaChaPoly.SealedBox(nonce: try ChaChaPoly.Nonce(data: nonce), ciphertext: cipher, tag: tag)
        let aad = Data(bytes[0..<92])
        let plaintext = Data(try ChaChaPoly.open(box, using: aeadKey, authenticating: aad))

        // Step 6: Commit msg_id to replay cache
        guard replayCache.recordIfNew(msgId, nowSec: now) else {
            throw WatchError("OJE1 重放报文已拒绝")
        }

        guard plaintext.count >= 4 else {
            throw WatchError("OJE1 内层帧长度不足")
        }
        let headerLen = Int(OddjobCrypto.decodeUInt32BE(Data(plaintext[0..<4])))
        guard headerLen >= 2, 4 + headerLen <= plaintext.count else {
            throw WatchError("OJE1 内层帧头长度非法")
        }
        let headerData = Data(plaintext[4..<(4 + headerLen)])
        guard let header = (try? JSONSerialization.jsonObject(with: headerData)) as? [String: Any] else {
            throw WatchError("OJE1 内层头 JSON 解析失败")
        }
        let body = Data(plaintext[(4 + headerLen)..<plaintext.count])
        return (senderDeviceId, header, body)
    }

    package static func makePollAuthHeader(identity: DeviceIdentity, timestampSec: Int64? = nil) throws -> String {
        let ts = timestampSec ?? Int64(Date().timeIntervalSince1970)
        let msg = Data("oddjob-relay-poll-v1:\(identity.device_id):\(ts)".utf8)
        let sig = try identity.signPrivateKey().signature(for: msg)
        return "\(identity.sign_pub).\(ts).\(OddjobCrypto.base64URLEncode(sig))"
    }

    package static func verifyPollAuthHeader(_ header: String, expectedDeviceId: String, nowSec: Int64? = nil) -> Bool {
        let parts = header.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return false }
        guard let signPubRaw = OddjobCrypto.base64URLDecode(String(parts[0])), signPubRaw.count == 32,
              let ts = Int64(parts[1]),
              let sigData = OddjobCrypto.base64URLDecode(String(parts[2])), sigData.count == 64 else {
            return false
        }
        let now = nowSec ?? Int64(Date().timeIntervalSince1970)
        guard abs(now - ts) <= maxSkewSec else { return false }
        guard OddjobCrypto.deriveDeviceId(signPubRaw: signPubRaw) == expectedDeviceId else { return false }
        guard let signPub = try? Curve25519.Signing.PublicKey(rawRepresentation: signPubRaw) else { return false }
        let msg = Data("oddjob-relay-poll-v1:\(expectedDeviceId):\(ts)".utf8)
        return signPub.isValidSignature(sigData, for: msg)
    }
}

// MARK: - Targets Registry

package struct TargetEntry: Codable, Sendable {
    package let url: String?
    package let fallback_url: String?
    package let token_file: String?
    package let slots: Int?
    package let tags: [String]?
    package let lan_urls: [String]?
    package let relay_url: String?
    package let device_id: String?
    package let sign_pub: String?
    package let enc_pub: String?

    package init(
        url: String? = nil,
        fallback_url: String? = nil,
        token_file: String? = nil,
        slots: Int? = nil,
        tags: [String]? = nil,
        lan_urls: [String]? = nil,
        relay_url: String? = nil,
        device_id: String? = nil,
        sign_pub: String? = nil,
        enc_pub: String? = nil
    ) {
        self.url = url
        self.fallback_url = fallback_url
        self.token_file = token_file
        self.slots = slots
        self.tags = tags
        self.lan_urls = lan_urls
        self.relay_url = relay_url
        self.device_id = device_id
        self.sign_pub = sign_pub
        self.enc_pub = enc_pub
    }
}

private struct TargetsFile: Codable {
    var targets: [String: TargetEntry]
}

package struct ResolvedTarget: Codable, Sendable {
    package let name: String
    package let url: String
    package let fallback_url: String?
    package let token_file: String?
    package let slots: Int
    package let tags: [String]
    package let lan_urls: [String]
    package let relay_url: String?
    package let device_id: String?
    package let sign_pub: String?
    package let enc_pub: String?
    package let prefer_relay: Bool

    package init(
        name: String,
        url: String,
        fallback_url: String?,
        token_file: String?,
        slots: Int,
        tags: [String],
        lan_urls: [String] = [],
        relay_url: String? = nil,
        device_id: String? = nil,
        sign_pub: String? = nil,
        enc_pub: String? = nil,
        prefer_relay: Bool = false
    ) {
        self.name = name
        self.url = url
        self.fallback_url = fallback_url
        self.token_file = token_file
        self.slots = slots
        self.tags = tags
        self.lan_urls = lan_urls
        self.relay_url = relay_url
        self.device_id = device_id
        self.sign_pub = sign_pub
        self.enc_pub = enc_pub
        self.prefer_relay = prefer_relay
    }

    var isSSH: Bool { url.lowercased().hasPrefix("ssh://") }

    var isE2EE: Bool {
        guard let did = device_id, !did.isEmpty,
              let sp = sign_pub, !sp.isEmpty,
              let ep = enc_pub, !ep.isEmpty else {
            return false
        }
        return true
    }
}

package enum TargetsRegistry {
    static var targetsFileURL: URL {
        if let raw = ProcessInfo.processInfo.environment["ODDJOB_TARGETS_FILE"]?
            .trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            return URL(fileURLWithPath: (raw as NSString).expandingTildeInPath)
        }
        return AgentJob.root.appendingPathComponent("targets.json")
    }

    static var defaultTokenFilePath: String {
        AgentJob.root.appendingPathComponent("worker.key").path
    }

    static func loadAll() throws -> [String: TargetEntry] {
        let url = targetsFileURL
        guard FileManager.default.fileExists(atPath: url.path) else { return [:] }
        let data = try Data(contentsOf: url)
        let decoded = try JSONDecoder().decode(TargetsFile.self, from: data)
        return decoded.targets
    }

    static func saveAll(_ targets: [String: TargetEntry]) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(TargetsFile(targets: targets))
        try OddjobCrypto.writeFileAtomic0600(data, to: targetsFileURL)
    }

    package static func upsert(name: String, entry: TargetEntry) throws {
        var all = (try? loadAll()) ?? [:]
        all[name] = entry
        try saveAll(all)
    }

    package static func remove(name: String) throws -> [String: Any] {
        var all = try loadAll()
        guard all.removeValue(forKey: name) != nil else {
            throw WatchError("在 \(targetsFileURL.path) 中找不到远端目标 \(name)")
        }
        try saveAll(all)
        return ["removed": true, "name": name]
    }

    package static func setRelay(name: String, relayURL: String) throws -> [String: Any] {
        var all = try loadAll()
        guard let existing = all[name] else {
            throw WatchError("在 \(targetsFileURL.path) 中找不到远端目标 \(name)")
        }
        let trimmed = relayURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedRelay: String? = (trimmed.isEmpty || trimmed.lowercased() == "none") ? nil : normalizeURL(trimmed)
        if let r = normalizedRelay {
            guard r.lowercased().hasPrefix("http://") || r.lowercased().hasPrefix("https://") else {
                throw WatchError("无效的 relay 地址，需要 http:// 或 https://：\(r)")
            }
        }
        let existingLan = existing.lan_urls ?? []
        let primaryURL: String?
        if let firstLan = existingLan.first, !firstLan.isEmpty {
            primaryURL = firstLan
        } else if let r = normalizedRelay {
            primaryURL = r
        } else {
            primaryURL = existing.url
        }
        let updated = TargetEntry(
            url: primaryURL,
            fallback_url: existing.fallback_url,
            token_file: existing.token_file,
            slots: existing.slots,
            tags: existing.tags,
            lan_urls: existing.lan_urls,
            relay_url: normalizedRelay,
            device_id: existing.device_id,
            sign_pub: existing.sign_pub,
            enc_pub: existing.enc_pub
        )
        all[name] = updated
        try saveAll(all)
        return [
            "status": "updated",
            "name": name,
            "relay_url": normalizedRelay ?? "",
            "lan_urls": existingLan,
        ]
    }

    static func normalizeURL(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("tcp://") {
            return "http://" + trimmed.dropFirst("tcp://".count)
        }
        return trimmed.hasSuffix("/") ? String(trimmed.dropLast()) : trimmed
    }

    static func loadToken(tokenFile: String?) throws -> String {
        let path = ((tokenFile?.isEmpty == false ? tokenFile! : defaultTokenFilePath) as NSString).expandingTildeInPath
        guard FileManager.default.fileExists(atPath: path) else {
            throw WatchError("缺少远端 worker 密钥文件：\(path)")
        }
        let raw = try String(contentsOfFile: path, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        guard raw.utf8.count >= 16 else {
            throw WatchError("远端 worker 密钥长度不足（至少 16 字节）：\(path)")
        }
        return raw
    }

    private static func makeResolved(name: String, entry: TargetEntry, tokenFileOverride: String?) -> ResolvedTarget {
        let normalizedURL = entry.url.map(normalizeURL) ?? ""
        let normalizedRelay = entry.relay_url.map(normalizeURL).flatMap { $0.isEmpty ? nil : $0 }
        let isE2EE = !(entry.device_id ?? "").isEmpty && !(entry.sign_pub ?? "").isEmpty && !(entry.enc_pub ?? "").isEmpty
        var lans = (entry.lan_urls ?? []).map(normalizeURL).filter { !$0.isEmpty }
        if isE2EE && entry.lan_urls == nil && !normalizedURL.isEmpty && !normalizedURL.lowercased().hasPrefix("ssh://") {
            lans = [normalizedURL]
        }
        let isSSH = normalizedURL.lowercased().hasPrefix("ssh://")
        let tokenFile = tokenFileOverride ?? entry.token_file ?? ((isSSH || isE2EE) ? nil : defaultTokenFilePath)
        return ResolvedTarget(
            name: name,
            url: normalizedURL,
            fallback_url: entry.fallback_url.map(normalizeURL).flatMap { $0.isEmpty ? nil : $0 },
            token_file: tokenFile,
            slots: max(1, entry.slots ?? 2),
            tags: entry.tags ?? [],
            lan_urls: lans,
            relay_url: normalizedRelay,
            device_id: entry.device_id,
            sign_pub: entry.sign_pub,
            enc_pub: entry.enc_pub
        )
    }

    package static func resolve(_ raw: String, tokenFileOverride: String?) throws -> ResolvedTarget {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw WatchError("无效的 --target") }

        let lower = trimmed.lowercased()
        if lower.hasPrefix("http://") || lower.hasPrefix("tcp://") || lower.hasPrefix("ssh://") {
            return ResolvedTarget(
                name: trimmed,
                url: normalizeURL(trimmed),
                fallback_url: nil,
                token_file: tokenFileOverride ?? (lower.hasPrefix("ssh://") ? nil : defaultTokenFilePath),
                slots: 2,
                tags: []
            )
        }

        let entries = try loadAll()
        if lower.hasPrefix("tag:") {
            let wanted = String(trimmed.dropFirst("tag:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !wanted.isEmpty else { throw WatchError("tag: 后面需要指定能力标签") }
            var best: (target: ResolvedTarget, load: Double)?
            for (name, entry) in entries.sorted(by: { $0.key < $1.key }) {
                let tags = entry.tags ?? []
                guard tags.contains(wanted) else { continue }
                let candidate = makeResolved(name: name, entry: entry, tokenFileOverride: tokenFileOverride)
                if let ping = try? RemoteDispatch.ping(target: candidate, timeoutSec: 6) {
                    let active = Double((ping["active_jobs"] as? Int) ?? 0)
                    let slots = Double(max(1, (ping["slots"] as? Int) ?? candidate.slots))
                    let ratio = active / slots
                    if best == nil || ratio < best!.load {
                        best = (candidate, ratio)
                    }
                }
            }
            guard let chosen = best?.target else {
                throw WatchError("没有在线的远端节点匹配标签 tag:\(wanted)")
            }
            return chosen
        }

        guard let entry = entries[trimmed] else {
            throw WatchError("在 \(targetsFileURL.path) 中找不到远端目标 \(trimmed)")
        }
        return makeResolved(name: trimmed, entry: entry, tokenFileOverride: tokenFileOverride)
    }

    package static func listWithHealth() throws -> [[String: Any]] {
        let entries = try loadAll()
        var out: [[String: Any]] = []
        for (name, entry) in entries.sorted(by: { $0.key < $1.key }) {
            let target = makeResolved(name: name, entry: entry, tokenFileOverride: nil)
            var row: [String: Any] = [
                "name": name,
                "slots": target.slots,
                "tags": target.tags,
            ]
            if !target.url.isEmpty { row["url"] = target.url }
            if let fb = target.fallback_url { row["fallback_url"] = fb }
            if !target.lan_urls.isEmpty { row["lan_urls"] = target.lan_urls }
            if let relay = target.relay_url { row["relay_url"] = relay }
            if let did = target.device_id { row["device_id"] = did }
            do {
                let info = try RemoteDispatch.ping(target: target, timeoutSec: 6)
                row["online"] = true
                row["hostname"] = info["hostname"] ?? ""
                row["platform"] = info["platform"] ?? ""
                row["arch"] = info["arch"] ?? ""
                row["active_jobs"] = info["active_jobs"] ?? 0
                row["runners"] = info["runners"] ?? []
                if let usedUrl = info["_resolved_url"] as? String {
                    row["resolved_url"] = usedUrl
                }
                if let transport = info["_transport"] as? String {
                    row["transport"] = transport
                } else {
                    row["transport"] = target.isSSH ? "ssh" : "lan"
                }
            } catch {
                row["online"] = false
                row["error"] = error.localizedDescription
                if target.isSSH {
                    row["transport"] = "ssh"
                } else if target.isE2EE && target.lan_urls.isEmpty && target.relay_url != nil {
                    row["transport"] = "relay"
                } else {
                    row["transport"] = "lan"
                }
            }
            out.append(row)
        }
        return out
    }
}

// MARK: - Blind Relay In-Memory State (9 Endpoints)

private final class BlindRelayState: @unchecked Sendable {
    private final class PairSlot {
        let slotId: String
        let sealedOffer: String
        var sealedAccept: String?
        var expiresAt: Date
        var waiters: [DispatchSemaphore] = []

        init(slotId: String, sealedOffer: String, expiresAt: Date) {
            self.slotId = slotId
            self.sealedOffer = sealedOffer
            self.expiresAt = expiresAt
        }
    }

    private final class RelayRequest {
        let reqId: String
        let toDevice: String
        let requestEnvelope: Data
        var replyEnvelope: Data?
        var expiresAt: Date
        var replyWaiters: [DispatchSemaphore] = []

        init(reqId: String, toDevice: String, requestEnvelope: Data, expiresAt: Date) {
            self.reqId = reqId
            self.toDevice = toDevice
            self.requestEnvelope = requestEnvelope
            self.expiresAt = expiresAt
        }
    }

    private final class DeviceInbox {
        var pendingReqIds: [String] = []
        var pollWaiters: [DispatchSemaphore] = []
    }

    private let lock = NSLock()
    private var pairSlots: [String: PairSlot] = [:]
    private var requests: [String: RelayRequest] = [:]
    private var inboxes: [String: DeviceInbox] = [:]

    private func pruneLocked(now: Date) {
        pairSlots = pairSlots.filter { _, slot in
            if slot.expiresAt <= now {
                for w in slot.waiters { w.signal() }
                slot.waiters.removeAll()
                return false
            }
            return true
        }
        requests = requests.filter { _, req in
            if req.expiresAt <= now {
                for w in req.replyWaiters { w.signal() }
                req.replyWaiters.removeAll()
                return false
            }
            return true
        }
        for (dev, inbox) in inboxes {
            inbox.pendingReqIds.removeAll { requests[$0] == nil }
            if inbox.pendingReqIds.isEmpty && inbox.pollWaiters.isEmpty {
                inboxes.removeValue(forKey: dev)
            }
        }
    }

    func postOffer(slotId: String, sealedOffer: String, ttlSec: Int) -> (status: Int, body: [String: Any]) {
        guard OddjobCrypto.isValidSlotId(slotId), !sealedOffer.isEmpty, sealedOffer.count <= 16384 else {
            return (400, ["ok": false, "error": "invalid_offer"])
        }
        let ttl = max(10, min(ttlSec, 600))
        let now = Date()
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(now: now)
        if let existing = pairSlots[slotId], existing.sealedOffer != sealedOffer {
            return (409, ["ok": false, "error": "slot_exists"])
        }
        pairSlots[slotId] = PairSlot(slotId: slotId, sealedOffer: sealedOffer, expiresAt: now.addingTimeInterval(Double(ttl)))
        return (200, ["ok": true, "slot_id": slotId, "expires_in": ttl])
    }

    func getOffer(slotId: String) -> (status: Int, body: [String: Any]) {
        guard OddjobCrypto.isValidSlotId(slotId) else {
            return (400, ["ok": false, "error": "invalid_slot_id"])
        }
        let now = Date()
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(now: now)
        guard let slot = pairSlots[slotId] else {
            return (404, ["ok": false, "error": "slot_not_found"])
        }
        return (200, ["ok": true, "slot_id": slotId, "sealed_offer": slot.sealedOffer])
    }

    func postAccept(slotId: String, sealedAccept: String) -> (status: Int, body: [String: Any]) {
        guard OddjobCrypto.isValidSlotId(slotId), !sealedAccept.isEmpty, sealedAccept.count <= 16384 else {
            return (400, ["ok": false, "error": "invalid_accept"])
        }
        let now = Date()
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(now: now)
        guard let slot = pairSlots[slotId] else {
            return (404, ["ok": false, "error": "slot_not_found"])
        }
        if slot.sealedAccept != nil {
            return (409, ["ok": false, "error": "already_accepted"])
        }
        slot.sealedAccept = sealedAccept
        slot.expiresAt = max(slot.expiresAt, now.addingTimeInterval(30))
        for w in slot.waiters { w.signal() }
        slot.waiters.removeAll()
        return (200, ["ok": true, "slot_id": slotId])
    }

    func getAccept(slotId: String, waitSec: Int) -> (status: Int, body: [String: Any]?) {
        guard OddjobCrypto.isValidSlotId(slotId) else {
            return (400, ["ok": false, "error": "invalid_slot_id"])
        }
        let clampedWait = max(0, min(waitSec, 30))
        let deadline = Date().addingTimeInterval(Double(clampedWait))

        while true {
            let now = Date()
            lock.lock()
            pruneLocked(now: now)
            guard let slot = pairSlots[slotId] else {
                lock.unlock()
                return (404, ["ok": false, "error": "slot_not_found"])
            }
            if let sa = slot.sealedAccept {
                lock.unlock()
                return (200, ["ok": true, "slot_id": slotId, "sealed_accept": sa])
            }
            let remaining = deadline.timeIntervalSince(now)
            if remaining <= 0 {
                lock.unlock()
                return (204, nil)
            }
            let sem = DispatchSemaphore(value: 0)
            slot.waiters.append(sem)
            lock.unlock()

            _ = sem.wait(timeout: .now() + remaining)
            lock.lock()
            if let curSlot = pairSlots[slotId] {
                curSlot.waiters.removeAll { $0 === sem }
            }
            lock.unlock()
        }
    }

    func postCall(toDevice: String, reqId: String, envelope: Data, waitSec: Int) -> (status: Int, contentType: String, body: Data) {
        guard OddjobCrypto.isValidDeviceId(toDevice), OddjobCrypto.isValidReqId(reqId) else {
            return (400, "application/json", Data("{\"ok\":false,\"error\":\"invalid_params\"}".utf8))
        }
        guard envelope.count >= 184, Data(envelope.prefix(4)) == OJE1.magic else {
            return (400, "application/json", Data("{\"ok\":false,\"error\":\"invalid_oje1\"}".utf8))
        }
        let recipientHex = OddjobCrypto.hexEncode(Data(envelope[envelope.index(envelope.startIndex, offsetBy: 20)..<envelope.index(envelope.startIndex, offsetBy: 36)]))
        guard recipientHex == toDevice else {
            return (400, "application/json", Data("{\"ok\":false,\"error\":\"recipient_mismatch\"}".utf8))
        }

        let now = Date()
        lock.lock()
        pruneLocked(now: now)
        if requests[reqId] != nil {
            lock.unlock()
            return (409, "application/json", Data("{\"ok\":false,\"error\":\"req_exists\"}".utf8))
        }
        let inbox = inboxes[toDevice] ?? {
            let fresh = DeviceInbox()
            inboxes[toDevice] = fresh
            return fresh
        }()
        if inbox.pendingReqIds.count >= 128 {
            lock.unlock()
            return (429, "application/json", Data("{\"ok\":false,\"error\":\"queue_full\"}".utf8))
        }
        let entry = RelayRequest(reqId: reqId, toDevice: toDevice, requestEnvelope: envelope, expiresAt: now.addingTimeInterval(240))
        requests[reqId] = entry
        inbox.pendingReqIds.append(reqId)
        for waiter in inbox.pollWaiters {
            waiter.signal()
        }
        inbox.pollWaiters.removeAll()
        lock.unlock()

        return waitForResult(reqId: reqId, waitSec: waitSec)
    }

    func waitForResult(reqId: String, waitSec: Int) -> (status: Int, contentType: String, body: Data) {
        guard OddjobCrypto.isValidReqId(reqId) else {
            return (400, "application/json", Data("{\"ok\":false,\"error\":\"invalid_req_id\"}".utf8))
        }
        let clampedWait = max(0, min(waitSec, 30))
        let deadline = Date().addingTimeInterval(Double(clampedWait))

        while true {
            let now = Date()
            lock.lock()
            pruneLocked(now: now)
            guard let entry = requests[reqId] else {
                lock.unlock()
                return (404, "application/json", Data("{\"ok\":false,\"error\":\"request_not_found\"}".utf8))
            }
            if let reply = entry.replyEnvelope {
                requests.removeValue(forKey: reqId)
                lock.unlock()
                return (200, OJE1.contentType, reply)
            }
            let remaining = deadline.timeIntervalSince(now)
            if remaining <= 0 {
                lock.unlock()
                let pendingJSON = (try? JSONSerialization.data(
                    withJSONObject: ["ok": true, "status": "pending", "req": reqId],
                    options: [.sortedKeys]
                )) ?? Data("{\"ok\":true,\"status\":\"pending\"}".utf8)
                return (202, "application/json", pendingJSON)
            }
            let sem = DispatchSemaphore(value: 0)
            entry.replyWaiters.append(sem)
            lock.unlock()

            _ = sem.wait(timeout: .now() + remaining)
            lock.lock()
            if let cur = requests[reqId] {
                cur.replyWaiters.removeAll { $0 === sem }
            }
            lock.unlock()
        }
    }

    private static func isPeerDisconnected(_ fd: Int32) -> Bool {
        guard fd >= 0 else { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLIN | POLLHUP | POLLERR), revents: 0)
        let rc = Darwin.poll(&pfd, 1, 0)
        if rc <= 0 { return false }
        if (pfd.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 { return true }
        if (pfd.revents & Int16(POLLIN)) != 0 {
            var byte: UInt8 = 0
            let peek = Darwin.recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
            if peek == 0 { return true }
            if peek < 0 && errno != EAGAIN && errno != EWOULDBLOCK { return true }
        }
        return false
    }

    func requeue(deviceId: String, reqId: String) {
        let now = Date()
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(now: now)
        guard requests[reqId] != nil else { return }
        let inbox = inboxes[deviceId] ?? {
            let fresh = DeviceInbox()
            inboxes[deviceId] = fresh
            return fresh
        }()
        if !inbox.pendingReqIds.contains(reqId) {
            inbox.pendingReqIds.insert(reqId, at: 0)
        }
        for waiter in inbox.pollWaiters {
            waiter.signal()
        }
        inbox.pollWaiters.removeAll()
    }

    func poll(deviceId: String, waitSec: Int, clientFd: Int32 = -1) -> (status: Int, reqId: String?, envelope: Data?) {
        guard OddjobCrypto.isValidDeviceId(deviceId) else { return (400, nil, nil) }
        let clampedWait = max(0, min(waitSec, 30))
        let deadline = Date().addingTimeInterval(Double(clampedWait))

        while true {
            if Self.isPeerDisconnected(clientFd) {
                return (204, nil, nil)
            }
            let now = Date()
            lock.lock()
            pruneLocked(now: now)
            let inbox = inboxes[deviceId] ?? {
                let fresh = DeviceInbox()
                inboxes[deviceId] = fresh
                return fresh
            }()
            while !inbox.pendingReqIds.isEmpty {
                let nextReqId = inbox.pendingReqIds.removeFirst()
                if let entry = requests[nextReqId] {
                    lock.unlock()
                    return (200, nextReqId, entry.requestEnvelope)
                }
            }
            let remaining = deadline.timeIntervalSince(now)
            if remaining <= 0 {
                lock.unlock()
                return (204, nil, nil)
            }
            let sem = DispatchSemaphore(value: 0)
            inbox.pollWaiters.append(sem)
            lock.unlock()

            let slice = min(remaining, 1.0)
            _ = sem.wait(timeout: .now() + slice)
            lock.lock()
            inboxes[deviceId]?.pollWaiters.removeAll { $0 === sem }
            lock.unlock()
        }
    }

    func postReply(reqId: String, envelope: Data, pollAuthHeader: String?) -> (status: Int, body: [String: Any]) {
        guard OddjobCrypto.isValidReqId(reqId) else {
            return (400, ["ok": false, "error": "invalid_req_id"])
        }
        guard envelope.count >= 184, Data(envelope.prefix(4)) == OJE1.magic else {
            return (400, ["ok": false, "error": "invalid_oje1"])
        }
        let senderHex = OddjobCrypto.hexEncode(Data(envelope[envelope.index(envelope.startIndex, offsetBy: 4)..<envelope.index(envelope.startIndex, offsetBy: 20)]))

        let now = Date()
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(now: now)
        guard let entry = requests[reqId] else {
            return (404, ["ok": false, "error": "request_not_found"])
        }
        guard senderHex == entry.toDevice else {
            return (401, ["ok": false, "error": "sender_mismatch"])
        }
        if let auth = pollAuthHeader, !auth.isEmpty,
           !OJE1.verifyPollAuthHeader(auth, expectedDeviceId: entry.toDevice) {
            return (401, ["ok": false, "error": "unauthorized"])
        }
        entry.replyEnvelope = envelope
        entry.expiresAt = max(entry.expiresAt, now.addingTimeInterval(60))
        for w in entry.replyWaiters { w.signal() }
        entry.replyWaiters.removeAll()
        return (200, ["ok": true, "req": reqId])
    }
}

// MARK: - Remote Dispatch Core (Client + Server + Relay + Pairing + Install + SSH RPC)

package enum RemoteDispatch {
    static let allowedArtifacts: Set<String> = [
        "changes.bundle", "changes.diff", "uncommitted.patch",
        "verify.log", "last_message.txt", "codex_stderr.log",
        "deliverables.json",
    ]

    static let deliverableChunkBytes: Int = 4 * 1024 * 1024
    static let maxDeliverablesTotalBytes: Int = 512 * 1024 * 1024

    static func isAllowedArtifactName(_ name: String) -> Bool {
        if allowedArtifacts.contains(name) { return true }
        return name.wholeMatch(of: /deliverables\.part\d{4}/) != nil
    }

    static func isSafeRelativePosixPath(_ rel: String) -> Bool {
        guard !rel.isEmpty, !rel.hasPrefix("/"), !rel.contains("\\"), !rel.contains("\0") else { return false }
        if rel.count >= 2 {
            let first = rel[rel.startIndex]
            let second = rel[rel.index(after: rel.startIndex)]
            if first.isASCII && first.isLetter && second == ":" { return false }
        }
        let parts = rel.split(separator: "/", omittingEmptySubsequences: false)
        for p in parts {
            if p.isEmpty || p == "." || p == ".." { return false }
        }
        return true
    }

    private static func globToRegex(_ pattern: String) -> NSRegularExpression? {
        let norm = pattern.replacingOccurrences(of: "\\", with: "/")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !norm.isEmpty else { return nil }
        var regex = "^"
        var i = norm.startIndex
        while i < norm.endIndex {
            let ch = norm[i]
            if ch == "*" {
                let next = norm.index(after: i)
                if next < norm.endIndex && norm[next] == "*" {
                    let after = norm.index(after: next)
                    if after < norm.endIndex && norm[after] == "/" {
                        regex += "(?:.*/)?"
                        i = norm.index(after: after)
                        continue
                    } else {
                        regex += ".*"
                        i = after
                        continue
                    }
                } else {
                    regex += "[^/]*"
                }
            } else if ch == "?" {
                regex += "[^/]"
            } else {
                regex += NSRegularExpression.escapedPattern(for: String(ch))
            }
            i = norm.index(after: i)
        }
        regex += "$"
        return try? NSRegularExpression(pattern: regex)
    }

    private static func matchesCollectPattern(_ relPath: String, pattern: String) -> Bool {
        let clean = pattern.replacingOccurrences(of: "\\", with: "/")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !clean.isEmpty else { return false }
        if !clean.contains("*") && !clean.contains("?") {
            return relPath == clean || relPath.hasPrefix(clean + "/")
        }
        guard let re = globToRegex(clean) else { return false }
        let range = NSRange(relPath.startIndex..<relPath.endIndex, in: relPath)
        return re.firstMatch(in: relPath, range: range) != nil
    }

    private static func isSymlinkPath(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    private static func collectRegularFilesNoSymlink(
        rootDir: URL,
        filter: ((String) -> Bool)? = nil
    ) -> [(relPath: String, fileURL: URL)] {
        let fm = FileManager.default
        guard fm.fileExists(atPath: rootDir.path) else { return [] }
        let realRoot = rootDir.standardizedFileURL.resolvingSymlinksInPath().path
        var results: [(String, URL)] = []

        func walk(_ currentDir: URL, relPrefix: String) {
            guard !isSymlinkPath(currentDir.path) else { return }
            guard let items = try? fm.contentsOfDirectory(atPath: currentDir.path) else { return }
            for name in items.sorted() {
                if relPrefix.isEmpty && name == ".git" { continue }
                let childURL = currentDir.appendingPathComponent(name)
                var st = stat()
                guard lstat(childURL.path, &st) == 0 else { continue }
                let ftype = st.st_mode & S_IFMT
                if ftype == S_IFLNK { continue }
                let rel = relPrefix.isEmpty ? name : "\(relPrefix)/\(name)"
                if ftype == S_IFDIR {
                    walk(childURL, relPrefix: rel)
                } else if ftype == S_IFREG {
                    let resolved = childURL.standardizedFileURL.resolvingSymlinksInPath().path
                    guard resolved.hasPrefix(realRoot + "/") else { continue }
                    if let filter, !filter(rel) { continue }
                    results.append((rel, childURL))
                }
            }
        }
        walk(rootDir, relPrefix: "")
        return results
    }

    private static func writeFileSafeNoSymlink(data: Data, under rootDir: URL, relPath: String) throws {
        guard isSafeRelativePosixPath(relPath) else {
            throw WatchError("拒绝写入非法产物路径：\(relPath)")
        }
        let fm = FileManager.default
        try fm.createDirectory(at: rootDir, withIntermediateDirectories: true)
        let parts = relPath.split(separator: "/").map(String.init)
        var cur = rootDir
        for dirPart in parts.dropLast() {
            cur = cur.appendingPathComponent(dirPart, isDirectory: true)
            if fm.fileExists(atPath: cur.path) {
                guard !isSymlinkPath(cur.path) else {
                    throw WatchError("拒绝穿透符号链接目录写入产物：\(relPath)")
                }
            } else {
                try fm.createDirectory(at: cur, withIntermediateDirectories: false)
            }
        }
        let dest = cur.appendingPathComponent(parts.last!)
        if fm.fileExists(atPath: dest.path) {
            guard !isSymlinkPath(dest.path) else {
                throw WatchError("拒绝覆盖符号链接目标：\(relPath)")
            }
        }
        try data.write(to: dest, options: .atomic)
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func sha256Hex(file url: URL) throws -> String {
        sha256Hex(try Data(contentsOf: url))
    }

    static func sanitizeRepoKey(repoPath: String) -> String {
        let base = URL(fileURLWithPath: repoPath).lastPathComponent
            .replacingOccurrences(of: #"[^A-Za-z0-9._-]"#, with: "-", options: .regularExpression)
        let prefix = base.isEmpty ? "repo" : String(base.prefix(60))
        let digest = sha256Hex(Data(repoPath.utf8)).prefix(8)
        return "\(prefix)-\(digest)"
    }

    static func validRepoKey(_ key: String) -> Bool {
        key.wholeMatch(of: /[A-Za-z0-9._-]{1,120}/) != nil && key != "." && key != ".."
    }

    static func validJobId(_ id: String) -> Bool {
        id.wholeMatch(of: /[\p{L}\p{N}_-][\p{L}\p{N}_.-]*/) != nil && id.utf8.count <= 220
    }

    static func validSha(_ sha: String) -> Bool {
        sha.wholeMatch(of: /[0-9a-fA-F]{40}/) != nil
    }

    private static func runGit(_ cwd: String, _ args: [String], timeout: TimeInterval = 120) throws -> String {
        let res = OddjobCollector.runCommand(executable: AgentJob.gitExecutable, args: ["-C", cwd] + args, cwd: nil, timeout: timeout)
        guard res.exitCode == 0 else {
            throw WatchError("git \(args.first ?? "") failed (\(res.exitCode)): \(res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        return res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    // MARK: Proxy Guardrail & HTTP Client

    /// Bypass system proxy ONLY for loopback, `.local`, and private LAN/Tailscale/Thunderbolt IPs.
    /// Public HTTPS/relay URLs keep default system proxy configuration so Clash / corporate proxy routes normally.
    package static func shouldBypassSystemProxy(url: URL) -> Bool {
        guard let rawHost = url.host?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !rawHost.isEmpty else {
            return false
        }
        if rawHost == "localhost" || rawHost.hasSuffix(".local") {
            return true
        }
        return PrivateNetworkGuard.isAllowedIP(rawHost)
    }

    private static func httpRequest(
        baseURL: String,
        path: String,
        method: String,
        token: String? = nil,
        body: Data? = nil,
        contentType: String? = nil,
        extraHeaders: [String: String] = [:],
        timeoutSec: TimeInterval = 30
    ) throws -> (status: Int, headers: [String: String], body: Data) {
        guard let url = URL(string: baseURL + path) else {
            throw WatchError("无效的远端地址：\(baseURL)\(path)")
        }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeoutSec)
        req.httpMethod = method
        if let token, !token.isEmpty {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let contentType {
            req.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        for (k, v) in extraHeaders {
            req.setValue(v, forHTTPHeaderField: k)
        }
        req.httpBody = body

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeoutSec
        config.timeoutIntervalForResource = max(timeoutSec + 10, 60)
        if shouldBypassSystemProxy(url: url) {
            config.connectionProxyDictionary = [:]
        }
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable {
            var data: Data?
            var response: HTTPURLResponse?
            var error: Error?
        }
        let box = Box()
        let task = session.dataTask(with: req) { data, response, error in
            box.data = data
            box.response = response as? HTTPURLResponse
            box.error = error
            sem.signal()
        }
        task.resume()
        if sem.wait(timeout: .now() + timeoutSec + 5) == .timedOut {
            task.cancel()
            throw WatchError("远端请求超时：\(method) \(path)")
        }
        if let err = box.error {
            throw WatchError("远端通信失败：\(err.localizedDescription)")
        }
        guard let http = box.response else {
            throw WatchError("远端返回无效响应")
        }
        var hdrs: [String: String] = [:]
        for (k, v) in http.allHeaderFields {
            hdrs[String(describing: k).lowercased()] = String(describing: v)
        }
        return (http.statusCode, hdrs, box.data ?? Data())
    }

    private static func canConnectTCP(urlString: String, timeoutSec: TimeInterval = 2.0) -> Bool {
        guard let url = URL(string: urlString), let host = url.host, !host.isEmpty else { return false }
        let port = url.port ?? (url.scheme?.lowercased() == "https" ? 443 : 80)
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var resPtr: UnsafeMutablePointer<addrinfo>?
        guard host.withCString({ h in
            String(port).withCString { p in getaddrinfo(h, p, &hints, &resPtr) }
        }) == 0, let first = resPtr else {
            return false
        }
        defer { freeaddrinfo(first) }

        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let ai = cur {
            defer { cur = ai.pointee.ai_next }
            let fd = socket(ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol)
            if fd < 0 { continue }
            defer { close(fd) }
            let flags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            let rc = Darwin.connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen)
            if rc == 0 { return true }
            if errno == EINPROGRESS {
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let prc = Darwin.poll(&pfd, 1, Int32(max(100, Int(timeoutSec * 1000))))
                if prc > 0 && (pfd.revents & Int16(POLLOUT)) != 0 {
                    var soErr: Int32 = 0
                    var soLen = socklen_t(MemoryLayout<Int32>.size)
                    if getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) == 0 && soErr == 0 {
                        return true
                    }
                }
            }
        }
        return false
    }

    private static let pathSegmentAllowed: CharacterSet = {
        var cs = CharacterSet.urlPathAllowed
        cs.remove(charactersIn: "/?#%")
        return cs
    }()

    private static func percentEncodeSegment(_ raw: String) -> String {
        raw.addingPercentEncoding(withAllowedCharacters: pathSegmentAllowed) ?? raw
    }

    private static func decodePathSegment(_ raw: String) -> String? {
        let bytes = Array(raw.utf8)
        var i = 0
        while i < bytes.count {
            if bytes[i] == 0x25 { // '%'
                guard i + 2 < bytes.count else { return nil }
                func isHex(_ b: UInt8) -> Bool {
                    (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66)
                }
                guard isHex(bytes[i + 1]) && isHex(bytes[i + 2]) else { return nil }
                i += 3
            } else {
                i += 1
            }
        }
        return raw.removingPercentEncoding
    }

    private static func splitPathAndQuery(_ rawTarget: String) -> (path: String, query: [String: String]) {
        let parts = rawTarget.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let path = String(parts[0])
        var query: [String: String] = [:]
        if parts.count == 2 {
            for item in parts[1].split(separator: "&") {
                let kv = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                if kv.count == 2 {
                    let k = String(kv[0]).removingPercentEncoding ?? String(kv[0])
                    let v = String(kv[1]).removingPercentEncoding ?? String(kv[1])
                    query[k] = v
                }
            }
        }
        return (path, query)
    }

    private static func sshRequest(
        sshURL: String,
        op: String,
        payload: [String: Any],
        rawInput: Data? = nil,
        timeoutSec: TimeInterval = 60
    ) throws -> (status: Int, headers: [String: String], body: Data) {
        guard let parsed = URL(string: sshURL), let host = parsed.host, !host.isEmpty else {
            throw WatchError("无效的 SSH 目标：\(sshURL)")
        }
        var destination = host
        if let user = parsed.user, !user.isEmpty { destination = "\(user)@\(host)" }
        var args = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"]
        if let port = parsed.port { args += ["-p", "\(port)"] }
        let remoteCli = ProcessInfo.processInfo.environment["ODDJOB_REMOTE_CLI"] ?? "~/.local/bin/oddjob"
        args += [destination, "\(remoteCli) remote-rpc \(op)"]

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        proc.arguments = args
        let inPipe = Pipe(), outPipe = Pipe(), errPipe = Pipe()
        proc.standardInput = inPipe
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        var envelope = payload
        if let rawInput {
            envelope["raw_base64"] = rawInput.base64EncodedString()
        }
        let encoded = try JSONSerialization.data(withJSONObject: envelope, options: [.withoutEscapingSlashes])

        let group = DispatchGroup()
        group.enter()
        proc.terminationHandler = { _ in group.leave() }
        try proc.run()

        let outBox = OSAllocatedUnfairLock(initialState: Result<Data, Error>.success(Data()))
        let errBox = OSAllocatedUnfairLock(initialState: Result<Data, Error>.success(Data()))
        let inBox = OSAllocatedUnfairLock(initialState: Result<Void, Error>.success(()))

        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            let res = Result<Void, Error> {
                try inPipe.fileHandleForWriting.write(contentsOf: encoded)
                try inPipe.fileHandleForWriting.close()
            }
            inBox.withLock { $0 = res }
        }
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            let res = Result { try outPipe.fileHandleForReading.readToEnd() ?? Data() }
            outBox.withLock { $0 = res }
        }
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            let res = Result { try errPipe.fileHandleForReading.readToEnd() ?? Data() }
            errBox.withLock { $0 = res }
        }

        guard group.wait(timeout: .now() + timeoutSec) == .success else {
            if proc.isRunning { proc.terminate() }
            try? inPipe.fileHandleForWriting.close()
            throw WatchError("SSH 远端调用超时：\(op)")
        }
        let stdout = try outBox.withLock { try $0.get() }
        let stderrData = try errBox.withLock { try $0.get() }
        let stderr = String(decoding: stderrData, as: UTF8.self)
        if proc.terminationStatus != 0 {
            throw WatchError("SSH 远端执行失败（\(proc.terminationStatus)）：\(stderr.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        try inBox.withLock { try $0.get() }
        if let obj = (try? JSONSerialization.jsonObject(with: stdout)) as? [String: Any] {
            if let b64 = obj["raw_base64"] as? String,
               let raw = Data(base64Encoded: b64) {
                var hdrs: [String: String] = [:]
                if let sha = obj["sha256"] as? String { hdrs["x-content-sha256"] = sha }
                return ((obj["status"] as? Int) ?? 200, hdrs, raw)
            }
            if let explicitStatus = obj["status"] as? Int {
                return (explicitStatus, [:], stdout)
            }
        }
        return (200, [:], stdout)
    }

    private static func unpackInnerResponse(
        envelopeData: Data,
        localIdentity: DeviceIdentity,
        expectedWorkerDeviceId: String,
        expectedWorkerSignPubRaw: Data
    ) throws -> (status: Int, headers: [String: String], body: Data) {
        let opened = try OJE1.open(envelopeData, localIdentity: localIdentity) { senderId in
            senderId == expectedWorkerDeviceId ? expectedWorkerSignPubRaw : nil
        }
        guard (opened.header["kind"] as? String) == "res",
              let status = opened.header["status"] as? Int else {
            throw WatchError("远端 E2EE 响应帧缺少有效 status")
        }
        var hdrs: [String: String] = [:]
        if let rawHdrs = opened.header["headers"] as? [String: Any] {
            for (k, v) in rawHdrs {
                hdrs[k.lowercased()] = String(describing: v)
            }
        }
        return (status, hdrs, opened.body)
    }

    private static func e2eeRelayCall(
        relayURL: String,
        localIdentity: DeviceIdentity,
        targetDeviceId: String,
        targetSignPubRaw: Data,
        targetEncPubRaw: Data,
        innerHeader: [String: Any],
        body: Data,
        timeoutSec: TimeInterval
    ) throws -> (status: Int, headers: [String: String], body: Data) {
        let reqId = OddjobCrypto.hexEncode(OddjobCrypto.randomBytes(16))
        let envelope = try OJE1.seal(
            from: localIdentity,
            toDeviceId: targetDeviceId,
            toEncPubRaw: targetEncPubRaw,
            header: innerHeader,
            body: body
        )
        let deadline = Date().addingTimeInterval(max(timeoutSec, 1.0))
        let initialWait = max(1, min(25, Int(ceil(deadline.timeIntervalSinceNow))))
        let callRes = try httpRequest(
            baseURL: relayURL,
            path: "/v1/relay/call?to=\(targetDeviceId)&req=\(reqId)&wait=\(initialWait)",
            method: "POST",
            body: envelope,
            contentType: OJE1.contentType,
            timeoutSec: max(TimeInterval(initialWait + 60), 90)
        )
        if callRes.status == 200 {
            return try unpackInnerResponse(
                envelopeData: callRes.body,
                localIdentity: localIdentity,
                expectedWorkerDeviceId: targetDeviceId,
                expectedWorkerSignPubRaw: targetSignPubRaw
            )
        }
        guard callRes.status == 202 else {
            let msg = String(decoding: callRes.body, as: UTF8.self)
            throw WatchError("Blind Relay 调用失败（HTTP \(callRes.status)）：\(msg.prefix(200))")
        }

        while Date() < deadline {
            let rem = max(1, min(25, Int(deadline.timeIntervalSinceNow)))
            let pollRes = try httpRequest(
                baseURL: relayURL,
                path: "/v1/relay/result?req=\(reqId)&wait=\(rem)",
                method: "GET",
                timeoutSec: max(TimeInterval(rem + 60), 90)
            )
            if pollRes.status == 200 {
                return try unpackInnerResponse(
                    envelopeData: pollRes.body,
                    localIdentity: localIdentity,
                    expectedWorkerDeviceId: targetDeviceId,
                    expectedWorkerSignPubRaw: targetSignPubRaw
                )
            }
            if pollRes.status == 202 {
                continue
            }
            let msg = String(decoding: pollRes.body, as: UTF8.self)
            throw WatchError("Blind Relay 等待结果失败（HTTP \(pollRes.status)）：\(msg.prefix(200))")
        }
        throw WatchError("Blind Relay 等待远端节点响应超时")
    }

    private static func e2eeRequestWithFailover(
        target: ResolvedTarget,
        path: String,
        method: String,
        body: Data?,
        timeoutSec: TimeInterval
    ) throws -> (status: Int, headers: [String: String], body: Data, usedURL: String, transport: String) {
        guard let targetDeviceId = target.device_id,
              let spStr = target.sign_pub, let targetSignPubRaw = OddjobCrypto.base64URLDecode(spStr), targetSignPubRaw.count == 32,
              let epStr = target.enc_pub, let targetEncPubRaw = OddjobCrypto.base64URLDecode(epStr), targetEncPubRaw.count == 32 else {
            throw WatchError("目标 \(target.name) 缺少有效的 E2EE 公钥信息")
        }
        guard OddjobCrypto.deriveDeviceId(signPubRaw: targetSignPubRaw) == targetDeviceId else {
            throw WatchError("目标 \(target.name) device_id 与签名公钥不匹配")
        }
        let localIdentity = try DeviceIdentity.loadOrCreate()
        let (cleanPath, query) = splitPathAndQuery(path)
        let innerHeader: [String: Any] = [
            "v": 1,
            "kind": "req",
            "method": method,
            "path": cleanPath,
            "query": query,
        ]
        let payload = body ?? Data()
        let hasRelay = (target.relay_url?.isEmpty == false)

        func tryLAN() -> (res: (status: Int, headers: [String: String], body: Data, usedURL: String, transport: String)?, err: Error?) {
            var lastErr: Error?
            for lanBase in target.lan_urls {
                if hasRelay && timeoutSec > 2.5 {
                    if !canConnectTCP(urlString: lanBase, timeoutSec: 2.0) {
                        lastErr = WatchError("局域网地址不可达：\(lanBase)")
                        continue
                    }
                }
                let effTimeout = (hasRelay && timeoutSec <= 6.0 && cleanPath == "/v1/ping") ? min(timeoutSec, 2.5) : timeoutSec
                do {
                    let envelope = try OJE1.seal(
                        from: localIdentity,
                        toDeviceId: targetDeviceId,
                        toEncPubRaw: targetEncPubRaw,
                        header: innerHeader,
                        body: payload
                    )
                    let httpRes = try httpRequest(
                        baseURL: lanBase,
                        path: "/v1/e2ee",
                        method: "POST",
                        body: envelope,
                        contentType: OJE1.contentType,
                        timeoutSec: effTimeout
                    )
                    guard httpRes.status == 200 else {
                        let msg = String(decoding: httpRes.body, as: UTF8.self)
                        throw WatchError("远端 E2EE LAN 返回 HTTP \(httpRes.status)：\(msg.prefix(200))")
                    }
                    let inner = try unpackInnerResponse(
                        envelopeData: httpRes.body,
                        localIdentity: localIdentity,
                        expectedWorkerDeviceId: targetDeviceId,
                        expectedWorkerSignPubRaw: targetSignPubRaw
                    )
                    return ((inner.status, inner.headers, inner.body, lanBase, "lan"), nil)
                } catch {
                    lastErr = error
                }
            }
            return (nil, lastErr)
        }

        func tryRelay() -> (res: (status: Int, headers: [String: String], body: Data, usedURL: String, transport: String)?, err: Error?) {
            guard let relayURL = target.relay_url, !relayURL.isEmpty else {
                return (nil, nil)
            }
            do {
                let inner = try e2eeRelayCall(
                    relayURL: relayURL,
                    localIdentity: localIdentity,
                    targetDeviceId: targetDeviceId,
                    targetSignPubRaw: targetSignPubRaw,
                    targetEncPubRaw: targetEncPubRaw,
                    innerHeader: innerHeader,
                    body: payload,
                    timeoutSec: timeoutSec
                )
                return ((inner.status, inner.headers, inner.body, relayURL, "relay"), nil)
            } catch {
                return (nil, error)
            }
        }

        var lastError: Error?
        if target.prefer_relay && hasRelay {
            let r = tryRelay()
            if let ok = r.res { return ok }
            lastError = r.err
            let l = tryLAN()
            if let ok = l.res { return ok }
            if let rErr = r.err, let lErr = l.err {
                lastError = WatchError("\(rErr.localizedDescription)（LAN 回退亦失败：\(lErr.localizedDescription)）")
            } else if let e = l.err {
                lastError = e
            }
        } else {
            let l = tryLAN()
            if let ok = l.res { return ok }
            lastError = l.err
            let r = tryRelay()
            if let ok = r.res { return ok }
            if let lErr = l.err, let rErr = r.err {
                lastError = WatchError("\(rErr.localizedDescription)（LAN 亦失败：\(lErr.localizedDescription)）")
            } else if let e = r.err {
                lastError = e
            }
        }
        throw lastError ?? WatchError("无法通过局域网或中继连接远端节点 \(target.name)")
    }

    private static func requestWithFailover(
        target: ResolvedTarget,
        path: String,
        sshOp: String,
        sshPayload: [String: Any] = [:],
        method: String,
        body: Data? = nil,
        contentType: String? = nil,
        timeoutSec: TimeInterval = 30
    ) throws -> (status: Int, headers: [String: String], body: Data, usedURL: String, transport: String) {
        if target.isSSH {
            let res = try sshRequest(sshURL: target.url, op: sshOp, payload: sshPayload, rawInput: body, timeoutSec: timeoutSec)
            return (res.status, res.headers, res.body, target.url, "ssh")
        }
        if target.isE2EE {
            return try e2eeRequestWithFailover(target: target, path: path, method: method, body: body, timeoutSec: timeoutSec)
        }
        let token = try TargetsRegistry.loadToken(tokenFile: target.token_file)
        let urls = ([target.url] + (target.fallback_url.map { [$0] } ?? [])).filter { !$0.isEmpty }
        var lastError: Error?
        for base in urls {
            do {
                let res = try httpRequest(baseURL: base, path: path, method: method, token: token, body: body, contentType: contentType, timeoutSec: timeoutSec)
                return (res.status, res.headers, res.body, base, "lan")
            } catch {
                lastError = error
            }
        }
        throw lastError ?? WatchError("无法连接远端节点 \(target.name)")
    }

    package static func ping(target: ResolvedTarget, timeoutSec: TimeInterval = 5) throws -> [String: Any] {
        let res = try requestWithFailover(target: target, path: "/v1/ping", sshOp: "ping", method: "GET", timeoutSec: timeoutSec)
        guard res.status == 200,
              var obj = (try? JSONSerialization.jsonObject(with: res.body)) as? [String: Any],
              obj["ok"] as? Bool == true else {
            let msg = String(decoding: res.body, as: UTF8.self)
            throw WatchError("远端 ping 失败（HTTP \(res.status)）：\(msg.prefix(200))")
        }
        obj["_resolved_url"] = res.usedURL
        obj["_transport"] = res.transport
        return obj
    }

    // MARK: Client Supervisor Flow

    package static func superviseRemote(_ job: AgentJob, targetSpec: String, tokenFile: String?) throws {
        let started = Date()
        let meta = try job.read("meta.json")
        guard let jobId = meta["job_id"] as? String else { throw WatchError("缺少 job_id") }
        let runner = (meta["runner"] as? String) ?? "codex"
        let baseSha = (meta["base_sha"] as? String) ?? ""
        let branch = (meta["branch"] as? String) ?? ""
        let repoPath = (meta["repo"] as? String) ?? ""
        let worktree = (meta["worktree"] as? String) ?? ""
        let skipGit = (meta["skip_git_repo_check"] as? Bool) ?? false
        let prompt = try String(contentsOf: job.file("prompt.txt"), encoding: .utf8)
        let timeoutSec = meta["timeout_sec"] as? Int
        let globalDeadline = timeoutSec.map { started.addingTimeInterval(Double($0)) }

        var target = try TargetsRegistry.resolve(targetSpec, tokenFileOverride: tokenFile)
        // Prefer whichever transport/URL answered ping first
        if let pingInfo = try? ping(target: target, timeoutSec: 8),
           let used = pingInfo["_resolved_url"] as? String, !used.isEmpty {
            let transport = (pingInfo["_transport"] as? String) ?? "lan"
            if target.isE2EE {
                var orderedLans = target.lan_urls
                if transport == "lan" {
                    orderedLans.removeAll { $0 == used }
                    orderedLans.insert(used, at: 0)
                }
                target = ResolvedTarget(
                    name: target.name,
                    url: target.url,
                    fallback_url: target.fallback_url,
                    token_file: target.token_file,
                    slots: target.slots,
                    tags: target.tags,
                    lan_urls: orderedLans,
                    relay_url: target.relay_url,
                    device_id: target.device_id,
                    sign_pub: target.sign_pub,
                    enc_pub: target.enc_pub,
                    prefer_relay: transport == "relay"
                )
            } else {
                target = ResolvedTarget(
                    name: target.name, url: used, fallback_url: target.fallback_url == used ? target.url : target.fallback_url,
                    token_file: target.token_file, slots: target.slots, tags: target.tags
                )
            }
        }

        let repoKey = sanitizeRepoKey(repoPath: repoPath)
        if !skipGit && !baseSha.isEmpty {
            let hasBody = try JSONSerialization.data(withJSONObject: ["sha": baseSha])
            let hasRes = try requestWithFailover(
                target: target,
                path: "/v1/repos/\(repoKey)/has-commit",
                sshOp: "has-commit",
                sshPayload: ["repo_key": repoKey, "sha": baseSha],
                method: "POST",
                body: hasBody,
                contentType: "application/json",
                timeoutSec: 25
            )
            let hasCommit = ((try? JSONSerialization.jsonObject(with: hasRes.body)) as? [String: Any])?["has"] as? Bool ?? false
            if !hasCommit {
                let tmpBundle = FileManager.default.temporaryDirectory.appendingPathComponent("oddjob-in-\(UUID().uuidString).bundle")
                defer { try? FileManager.default.removeItem(at: tmpBundle) }
                _ = try runGit(worktree, ["bundle", "create", tmpBundle.path, "HEAD"], timeout: 120)
                let bundleData = try Data(contentsOf: tmpBundle)
                let upRes = try requestWithFailover(
                    target: target,
                    path: "/v1/repos/\(repoKey)/bundle",
                    sshOp: "upload-bundle",
                    sshPayload: ["repo_key": repoKey],
                    method: "POST",
                    body: bundleData,
                    contentType: "application/octet-stream",
                    timeoutSec: 180
                )
                guard upRes.status == 200 else {
                    throw WatchError("上传 Git bundle 失败（HTTP \(upRes.status)）：\(String(decoding: upRes.body, as: UTF8.self).prefix(300))")
                }
            }
        }

        var submitSpec: [String: Any] = [
            "job_id": jobId,
            "repo_key": repoKey,
            "branch": branch,
            "base_sha": baseSha,
            "runner": runner,
            "model": (meta["model"] as? String) ?? "",
            "effort": (meta["effort"] as? String) ?? "",
            "speed": (meta["speed"] as? String) ?? "",
            "prompt": prompt,
            "skip_git_repo_check": skipGit,
            "verify_retries": (meta["verify_retries"] as? Int) ?? 0,
            "verify_timeout_sec": (meta["verify_timeout_sec"] as? Int) ?? 600,
        ]
        if let timeoutSec { submitSpec["timeout_sec"] = timeoutSec }
        if let verifyCmd = meta["verify_command"] as? String { submitSpec["verify_command"] = verifyCmd }
        if let collectList = meta["collect"] as? [String], !collectList.isEmpty {
            submitSpec["collect"] = collectList
        }
        let inputPatchURL = job.file("input.patch")
        if FileManager.default.fileExists(atPath: inputPatchURL.path),
           let patchData = try? Data(contentsOf: inputPatchURL), !patchData.isEmpty {
            submitSpec["input_patch_b64"] = patchData.base64EncodedString()
        }

        let specDigest = sha256Hex(try JSONSerialization.data(withJSONObject: submitSpec, options: [.sortedKeys]))
        submitSpec["spec_digest"] = specDigest

        let subRes = try requestWithFailover(
            target: target,
            path: "/v1/jobs",
            sshOp: "submit",
            sshPayload: submitSpec,
            method: "POST",
            body: try JSONSerialization.data(withJSONObject: submitSpec),
            contentType: "application/json",
            timeoutSec: 45
        )
        guard subRes.status == 200 else {
            throw WatchError("远端提交任务失败（HTTP \(subRes.status)）：\(String(decoding: subRes.body, as: UTF8.self).prefix(300))")
        }

        var remoteState: [String: Any] = [
            "target": target.name,
            "url": subRes.usedURL,
            "fallback_url": target.fallback_url ?? "",
            "token_file": target.token_file ?? "",
            "transport": subRes.transport,
            "remote_job_id": jobId,
            "repo_key": repoKey,
            "spec_digest": specDigest,
            "base_sha": baseSha,
            "submitted_at": Date().timeIntervalSince1970,
        ]
        if !target.lan_urls.isEmpty { remoteState["lan_urls"] = target.lan_urls }
        if let relay = target.relay_url, !relay.isEmpty { remoteState["relay_url"] = relay }
        if let did = target.device_id, !did.isEmpty { remoteState["device_id"] = did }
        if let sp = target.sign_pub, !sp.isEmpty { remoteState["sign_pub"] = sp }
        if let ep = target.enc_pub, !ep.isEmpty { remoteState["enc_pub"] = ep }
        try AgentJob.writeJSON(remoteState, to: job.file("remote_state.json"))

        try pollAndFinalize(job: job, meta: meta, target: target, jobId: jobId, started: started, globalDeadline: globalDeadline)
    }

    private static func pollAndFinalize(
        job: AgentJob,
        meta: [String: Any],
        target: ResolvedTarget,
        jobId: String,
        started: Date,
        globalDeadline: Date?
    ) throws {
        let fm = FileManager.default
        var backoff: TimeInterval = 1.0
        var finalPayload: [String: Any]?
        let encodedJobId = percentEncodeSegment(jobId)
        var remoteCancelConfirmed = false
        var lastCancelAttempt: Date? = nil
        var timedOutRecorded = false

        func attemptRemoteCancel() {
            let now = Date()
            if let last = lastCancelAttempt, now.timeIntervalSince(last) < 5.0 { return }
            lastCancelAttempt = now
            if let res = try? requestWithFailover(
                target: target,
                path: "/v1/jobs/\(encodedJobId)/cancel",
                sshOp: "cancel",
                sshPayload: ["job_id": jobId],
                method: "POST",
                timeoutSec: 15
            ), res.status == 200 {
                remoteCancelConfirmed = true
            }
        }

        while true {
            if fm.fileExists(atPath: job.file("cancelled.json").path) {
                attemptRemoteCancel()
            }
            if let globalDeadline {
                let now = Date()
                if now >= globalDeadline {
                    if !timedOutRecorded {
                        timedOutRecorded = true
                        try? AgentJob.writeJSON(["timed_out_at": now.timeIntervalSince1970], to: job.file("timed_out.json"))
                    }
                    attemptRemoteCancel()
                    if now >= globalDeadline.addingTimeInterval(30) {
                        throw WatchError("远端任务超时且未在宽限期内收敛（cancel_confirmed=\(remoteCancelConfirmed)）")
                    }
                }
            }

            var pollWait = 20
            var reqTimeout: TimeInterval = 40
            if let globalDeadline {
                let graceRem = globalDeadline.addingTimeInterval(30).timeIntervalSinceNow
                if graceRem <= 0 {
                    throw WatchError("远端任务超时且未在宽限期内收敛（cancel_confirmed=\(remoteCancelConfirmed)）")
                }
                if Date() >= globalDeadline {
                    pollWait = max(1, min(20, Int(floor(graceRem))))
                    reqTimeout = max(3.0, min(40.0, graceRem + 2.0))
                }
            }

            do {
                let res = try requestWithFailover(
                    target: target,
                    path: "/v1/jobs/\(encodedJobId)?wait=\(pollWait)",
                    sshOp: "status",
                    sshPayload: ["job_id": jobId, "wait": pollWait],
                    method: "GET",
                    timeoutSec: reqTimeout
                )
                if res.status == 200,
                   let obj = (try? JSONSerialization.jsonObject(with: res.body)) as? [String: Any] {
                    backoff = 1.0
                    let state = (obj["state"] as? String) ?? "running"
                    if let phase = obj["phase"] as? String, !phase.isEmpty, state == "running" {
                        try? AgentJob.writeJSON(["phase": phase, "updated_at": Date().timeIntervalSince1970], to: job.file("phase.json"))
                    }
                    if state != "running" {
                        if let globalDeadline, Date() >= globalDeadline.addingTimeInterval(30) {
                            throw WatchError("远端任务超过超时宽限期后才返回结果，拒绝集成（cancel_confirmed=\(remoteCancelConfirmed)）")
                        }
                        finalPayload = obj
                        break
                    }
                } else if res.status == 404 {
                    try? fm.removeItem(at: job.file("phase.json"))
                    throw WatchError("远端任务记录不存在：\(jobId)")
                } else {
                    if let globalDeadline, Date() >= globalDeadline.addingTimeInterval(30) {
                        throw WatchError("远端任务超时且状态查询持续失败（HTTP \(res.status)，cancel_confirmed=\(remoteCancelConfirmed)）")
                    }
                    Thread.sleep(forTimeInterval: backoff)
                    backoff = min(backoff * 2, 10.0)
                }
            } catch {
                if error.localizedDescription.hasPrefix("远端任务记录不存在：") ||
                   error.localizedDescription.hasPrefix("远端任务超时且") {
                    throw error
                }
                if let globalDeadline, Date() >= globalDeadline.addingTimeInterval(30) {
                    throw WatchError("远端任务超时且连接失败（cancel_confirmed=\(remoteCancelConfirmed)）：\(error.localizedDescription)")
                }
                Thread.sleep(forTimeInterval: backoff)
                backoff = min(backoff * 2, 10.0)
            }
        }

        try? fm.removeItem(at: job.file("phase.json"))
        guard let payload = finalPayload else {
            throw WatchError("未取得远端任务结果")
        }

        // Download & SHA-256 verify all artifacts (including deliverables.json and deliverables.partNNNN)
        let artifacts = (payload["artifacts"] as? [[String: Any]]) ?? []
        for art in artifacts {
            guard let name = art["name"] as? String, isAllowedArtifactName(name) else { continue }
            let expectedSha = art["sha256"] as? String
            var downloadedBody: Data? = nil
            var lastDownloadErr: Error? = nil
            for attempt in 1...2 {
                do {
                    let dl = try requestWithFailover(
                        target: target,
                        path: "/v1/jobs/\(encodedJobId)/artifacts/\(percentEncodeSegment(name))",
                        sshOp: "fetch",
                        sshPayload: ["job_id": jobId, "name": name],
                        method: "GET",
                        timeoutSec: 180
                    )
                    guard dl.status == 200 else {
                        throw WatchError("下载远端产物 \(name) 失败（HTTP \(dl.status)）")
                    }
                    if let expectedSha, !expectedSha.isEmpty {
                        let actualSha = sha256Hex(dl.body)
                        guard actualSha == expectedSha else {
                            throw WatchError("远端产物 \(name) SHA-256 校验失败")
                        }
                    }
                    downloadedBody = dl.body
                    break
                } catch {
                    lastDownloadErr = error
                    if attempt == 1 {
                        Thread.sleep(forTimeInterval: 1.0)
                    }
                }
            }
            guard let bodyToWrite = downloadedBody else {
                throw lastDownloadErr ?? WatchError("下载远端产物 \(name) 失败")
            }
            try bodyToWrite.write(to: job.file(name), options: .atomic)
        }

        let worktree = (meta["primary_git_worktree"] as? String) ?? (meta["worktree"] as? String) ?? ""
        let baseSha = (meta["base_sha"] as? String) ?? ""
        let expectedBranch = (meta["branch"] as? String) ?? ""
        let inputTreeSha = (meta["input_tree_sha"] as? String) ?? ""
        let skipGit = (meta["skip_git_repo_check"] as? Bool) ?? false
        var locallyCancelled = fm.fileExists(atPath: job.file("cancelled.json").path)
        let remoteResult = (payload["result"] as? [String: Any]) ?? [:]
        let remoteHead = (remoteResult["head_sha"] as? String) ?? ""
        let bundleURL = job.file("changes.bundle")
        let uncommittedURL = job.file("uncommitted.patch")
        let hasUncommittedPatch = fm.fileExists(atPath: uncommittedURL.path) &&
            ((try? fm.attributesOfItem(atPath: uncommittedURL.path)[.size] as? NSNumber)?.intValue ?? 0) > 0

        var integrationError: String? = nil
        var uncommittedApplied: Bool? = nil
        var uncommittedApplyError: String? = nil

        let needsWorktreeIntegration = !skipGit && !locallyCancelled && !worktree.isEmpty && !baseSha.isEmpty &&
            ((!remoteHead.isEmpty && remoteHead != baseSha) || hasUncommittedPatch)

        if needsWorktreeIntegration {
            let localHead = try runGit(worktree, ["rev-parse", "HEAD"], timeout: 15)
            let localBranch = try runGit(worktree, ["rev-parse", "--abbrev-ref", "HEAD"], timeout: 15)
            let localDirty = try runGit(worktree, ["status", "--porcelain", "--untracked-files=all"], timeout: 15)
            var baselineResetAllowed = false
            if !localDirty.isEmpty && !inputTreeSha.isEmpty {
                if let current = try? AgentDispatch.captureDirtyDraft(in: worktree, scratchDir: job.dir),
                   current.treeSha == inputTreeSha {
                    baselineResetAllowed = true
                }
            }

            if !remoteHead.isEmpty && remoteHead != baseSha {
                guard fm.fileExists(atPath: bundleURL.path) else {
                    throw WatchError("远端任务产生新提交 \(remoteHead.prefix(8))，但缺少 changes.bundle，已保留远端工作树")
                }
                let remoteRef = "refs/oddjob-remote/\(jobId)"
                _ = try runGit(worktree, ["fetch", "-f", bundleURL.path, "HEAD:\(remoteRef)"], timeout: 60)
                let fetchedSha = try runGit(worktree, ["rev-parse", remoteRef], timeout: 15)
                guard fetchedSha == remoteHead else {
                    throw WatchError("远端 bundle 校验失败：期望提交 \(remoteHead.prefix(8))，实际 \(fetchedSha.prefix(8))")
                }
                locallyCancelled = fm.fileExists(atPath: job.file("cancelled.json").path)
                if locallyCancelled {
                    // Skip merge if cancellation arrived during fetch/checks.
                } else if !expectedBranch.isEmpty && localBranch != expectedBranch {
                    integrationError = "本地工作树分支已切换（期望 \(expectedBranch)，当前 \(localBranch)），已保留 bundle 与 \(remoteRef) 未覆写本地改动"
                } else if localHead != baseSha {
                    integrationError = "本地工作树 HEAD 已偏离基线（期望 \(baseSha.prefix(8))，当前 \(localHead.prefix(8))），已保留 bundle 与 \(remoteRef) 未覆写本地改动"
                } else if !localDirty.isEmpty && !baselineResetAllowed {
                    integrationError = "本地工作树存在未提交改动，已保留 bundle 与 \(remoteRef) 避免覆写本地文件"
                } else {
                    if baselineResetAllowed {
                        _ = try runGit(worktree, ["reset", "--hard", baseSha], timeout: 30)
                        _ = try runGit(worktree, ["clean", "-fd"], timeout: 30)
                    }
                    do {
                        _ = try runGit(worktree, ["merge", "--ff-only", "--no-overwrite-ignore", remoteHead], timeout: 30)
                    } catch {
                        integrationError = "无法快进合并远端提交 \(remoteHead.prefix(8))：\(error.localizedDescription)（已保留 bundle 与 \(remoteRef)）"
                    }
                }
            } else if hasUncommittedPatch {
                if !expectedBranch.isEmpty && localBranch != expectedBranch {
                    integrationError = "本地工作树分支已切换（期望 \(expectedBranch)，当前 \(localBranch)），已保留 uncommitted.patch"
                } else if localHead != baseSha {
                    integrationError = "本地工作树 HEAD 已偏离基线（期望 \(baseSha.prefix(8))，当前 \(localHead.prefix(8))），已保留 uncommitted.patch"
                } else if !localDirty.isEmpty && !baselineResetAllowed {
                    integrationError = "本地工作树存在未提交改动，已保留 uncommitted.patch 避免覆写本地文件"
                } else if baselineResetAllowed {
                    _ = try runGit(worktree, ["reset", "--hard", baseSha], timeout: 30)
                    _ = try runGit(worktree, ["clean", "-fd"], timeout: 30)
                }
            }

            if integrationError == nil && !locallyCancelled && hasUncommittedPatch {
                let applyRes = OddjobCollector.runCommand(
                    executable: AgentJob.gitExecutable,
                    args: ["-C", worktree, "apply", "--binary", "--whitespace=nowarn", uncommittedURL.path],
                    cwd: nil,
                    timeout: 30
                )
                if applyRes.exitCode == 0 {
                    uncommittedApplied = true
                } else {
                    uncommittedApplied = false
                    uncommittedApplyError = applyRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            }
        }
        locallyCancelled = locallyCancelled || fm.fileExists(atPath: job.file("cancelled.json").path)

        // Unpack verified chunked binary deliverables (if deliverables.json was downloaded)
        var collectedFiles: [[String: Any]] = []
        var collectedBytes = 0
        var collectedFallbackDir: String? = nil
        var hasOutFiles = false
        let delivManifestURL = job.file("deliverables.json")
        if fm.fileExists(atPath: delivManifestURL.path),
           let manifestData = try? Data(contentsOf: delivManifestURL),
           let manifest = (try? JSONSerialization.jsonObject(with: manifestData)) as? [String: Any],
           let chunks = manifest["chunks"] as? [[String: Any]],
           let files = manifest["files"] as? [[String: Any]] {
            var combined = Data()
            var partNames: [String] = []
            for ch in chunks {
                guard let cname = ch["name"] as? String, isAllowedArtifactName(cname) else {
                    throw WatchError("deliverables.json 包含非法分块名")
                }
                partNames.append(cname)
                let partData = try Data(contentsOf: job.file(cname))
                if let expected = ch["sha256"] as? String, !expected.isEmpty {
                    guard sha256Hex(partData) == expected else {
                        throw WatchError("远端产物分块 \(cname) SHA-256 校验失败")
                    }
                }
                combined.append(partData)
            }
            let outRoot = job.file("out")
            let safeWorktreeDest: URL
            if integrationError == nil && !locallyCancelled && !worktree.isEmpty {
                safeWorktreeDest = URL(fileURLWithPath: worktree, isDirectory: true)
            } else {
                safeWorktreeDest = job.file("collected_worktree")
                collectedFallbackDir = safeWorktreeDest.path
            }
            for f in files {
                guard let scope = f["scope"] as? String,
                      let relPath = f["path"] as? String,
                      let size = f["size"] as? Int,
                      let offset = f["offset"] as? Int,
                      let expectedSha = f["sha256"] as? String,
                      (scope == "out" || scope == "worktree"),
                      isSafeRelativePosixPath(relPath),
                      offset >= 0, size >= 0, offset + size <= combined.count else {
                    throw WatchError("deliverables.json 条目无效或越界")
                }
                let slice = Data(combined[offset..<(offset + size)])
                guard sha256Hex(slice) == expectedSha else {
                    throw WatchError("远端产物 \(relPath) SHA-256 校验失败")
                }
                let destRoot = (scope == "out") ? outRoot : safeWorktreeDest
                if scope == "out" { hasOutFiles = true }
                try writeFileSafeNoSymlink(data: slice, under: destRoot, relPath: relPath)
                collectedBytes += size
                collectedFiles.append([
                    "scope": scope,
                    "path": relPath,
                    "size": size,
                    "sha256": expectedSha,
                    "local_path": destRoot.appendingPathComponent(relPath).path,
                ])
            }
            for cname in partNames {
                try? fm.removeItem(at: job.file(cname))
            }
        }

        var localResult = remoteResult
        localResult["job_id"] = jobId
        localResult["base_sha"] = baseSha
        localResult["branch"] = expectedBranch
        localResult["worktree"] = (meta["worktree"] as? String) ?? ""
        localResult["target"] = target.name
        if let hn = payload["hostname"] as? String, !hn.isEmpty {
            localResult["remote_hostname"] = hn
        }
        if localResult["exit_code"] == nil {
            let state = (payload["state"] as? String) ?? "failed"
            localResult["exit_code"] = (state == "cancelled") ? 130 : (state == "done" ? 0 : 1)
        }
        localResult["elapsed_sec"] = (Date().timeIntervalSince(started) * 10).rounded() / 10
        localResult["finished_at"] = Date().timeIntervalSince1970
        if fm.fileExists(atPath: uncommittedURL.path) {
            localResult["uncommitted_patch"] = uncommittedURL.path
        }
        if let uncommittedApplied {
            localResult["uncommitted_applied"] = uncommittedApplied
        }
        if let uncommittedApplyError, !uncommittedApplyError.isEmpty {
            localResult["uncommitted_apply_error"] = uncommittedApplyError
        }
        if !collectedFiles.isEmpty {
            localResult["collected_files"] = collectedFiles
            localResult["collected_bytes"] = collectedBytes
        }
        if hasOutFiles {
            localResult["out_dir"] = job.file("out").path
        }
        if let collectedFallbackDir {
            localResult["collected_fallback_dir"] = collectedFallbackDir
        }
        if let integrationError {
            localResult["integration_conflict"] = true
            localResult["error"] = integrationError
            localResult["exit_code"] = 1
        }
        if locallyCancelled {
            localResult["cancelled"] = true
            localResult["exit_code"] = 130
        }

        // Persist durable local result BEFORE requesting remote cleanup.
        try AgentJob.writeJSON(localResult, to: job.file("result.json"))

        // Clean remote worktree after local result & verified artifacts are safely persisted on disk,
        // unless the worker requested retention (e.g. crashed supervisor without frozen artifacts).
        let retainRemote = (payload["retain_remote"] as? Bool) == true
        if !retainRemote {
            _ = try? requestWithFailover(
                target: target,
                path: "/v1/jobs/\(encodedJobId)",
                sshOp: "delete",
                sshPayload: ["job_id": jobId],
                method: "DELETE",
                timeoutSec: 20
            )
        }

        let route = try ReturnRoute.from(meta)
        let session = (meta["session_id"] as? String) ?? ""
        let cancelled = localResult["cancelled"] as? Bool == true
        if route != .wait && !cancelled {
            do {
                try job.deliver(manual: false, expectedSession: session, expectedRoute: route)
            } catch {
                FileHandle.standardError.write(Data("远端任务回调未确认（执行结果已保留）：\(error.localizedDescription)\n".utf8))
            }
        }
    }

    private static func resolvedTargetFromRemoteState(_ rs: [String: Any]) -> ResolvedTarget? {
        let url = (rs["url"] as? String) ?? ""
        let fb = (rs["fallback_url"] as? String)
        let tf = (rs["token_file"] as? String)
        let lans = (rs["lan_urls"] as? [String]) ?? []
        let relay = (rs["relay_url"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let did = (rs["device_id"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let sp = (rs["sign_pub"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let ep = (rs["enc_pub"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let isE2EE = (did != nil && sp != nil && ep != nil)
        guard isE2EE || !url.isEmpty else { return nil }
        return ResolvedTarget(
            name: (rs["target"] as? String) ?? (url.isEmpty ? (did ?? "remote") : url),
            url: url,
            fallback_url: (fb?.isEmpty == false) ? fb : nil,
            token_file: (tf?.isEmpty == false) ? tf : nil,
            slots: 2,
            tags: [],
            lan_urls: lans,
            relay_url: relay,
            device_id: did,
            sign_pub: sp,
            enc_pub: ep,
            prefer_relay: (rs["transport"] as? String) == "relay"
        )
    }

    package static func reconcileIfNeeded(_ job: AgentJob) throws {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: job.file("result.json").path),
              fm.fileExists(atPath: job.file("remote_state.json").path) else {
            return
        }
        // Only reconcile if local supervisor lock is NOT held and portable supervisor is NOT alive
        let fd = open(job.file("supervisor.log").path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd >= 0 {
            let unlocked = flock(fd, LOCK_SH | LOCK_NB) == 0
            close(fd)
            if !unlocked { return }
        }
        if job.isPortableSupervisorAlive { return }
        let rs = try job.read("remote_state.json")
        let meta = try job.read("meta.json")
        guard let target = resolvedTargetFromRemoteState(rs),
              let jobId = (rs["remote_job_id"] as? String) ?? (meta["job_id"] as? String) else {
            return
        }
        let startedAt = (meta["started_at"] as? Double) ?? Date().timeIntervalSince1970
        try pollAndFinalize(
            job: job, meta: meta, target: target, jobId: jobId,
            started: Date(timeIntervalSince1970: startedAt), globalDeadline: nil
        )
    }

    package static func cancelRemoteIfPresent(_ job: AgentJob) {
        guard let rs = try? job.read("remote_state.json"),
              let target = resolvedTargetFromRemoteState(rs),
              let jobId = rs["remote_job_id"] as? String else { return }
        _ = try? requestWithFailover(
            target: target,
            path: "/v1/jobs/\(percentEncodeSegment(jobId))/cancel",
            sshOp: "cancel",
            sshPayload: ["job_id": jobId],
            method: "POST",
            timeoutSec: 15
        )
    }

    // MARK: Worker Engine (Shared by HTTP worker-serve, E2EE LAN, Blind Relay & SSH RPC)

    struct InnerResponse: Sendable {
        let status: Int
        let headers: [String: String]
        let body: Data
    }

    final class WorkerEngine: @unchecked Sendable {
        let root: URL
        let slots: Int
        let deviceId: String
        private let lock = NSLock()

        init(root: URL, slots: Int, deviceId: String = "") throws {
            self.root = root
            self.slots = max(1, slots)
            self.deviceId = deviceId
            let fm = FileManager.default
            for sub in ["repos", "worktrees", "runs", "specs"] {
                try fm.createDirectory(at: root.appendingPathComponent(sub, isDirectory: true),
                                       withIntermediateDirectories: true,
                                       attributes: [.posixPermissions: 0o700])
            }
        }

        var reposDir: URL { root.appendingPathComponent("repos", isDirectory: true) }
        var worktreesDir: URL { root.appendingPathComponent("worktrees", isDirectory: true) }
        var runsDir: URL { root.appendingPathComponent("runs", isDirectory: true) }
        var specsDir: URL { root.appendingPathComponent("specs", isDirectory: true) }

        func localHostname() -> String {
            OddjobCrypto.localHostname()
        }

        func detectedRunners() -> [String] {
            let candidates: [Worker] = [.codex, .claude, .kimi, .dsh, .agy, .opencode, .zcode, .mcode]
            return candidates.compactMap { w in
                (try? w.command()) != nil ? w.rawValue : nil
            }
        }

        func activeJobCount() -> Int {
            let fm = FileManager.default
            guard let dirs = try? fm.contentsOfDirectory(at: runsDir, includingPropertiesForKeys: nil) else { return 0 }
            var count = 0
            for d in dirs {
                let sup = d.appendingPathComponent("supervisor.log")
                let res = d.appendingPathComponent("result.json")
                if fm.fileExists(atPath: res.path) { continue }
                let fd = open(sup.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                if fd >= 0 {
                    if flock(fd, LOCK_SH | LOCK_NB) != 0 && errno == EWOULDBLOCK {
                        count += 1
                    }
                    close(fd)
                }
            }
            return count
        }

        func handlePing() -> [String: Any] {
            var res: [String: Any] = [
                "ok": true,
                "protocol": 1,
                "hostname": localHostname(),
                "platform": "darwin",
                "arch": OddjobCrypto.localArch(),
                "slots": slots,
                "active_jobs": activeJobCount(),
                "runners": detectedRunners(),
            ]
            if !deviceId.isEmpty {
                res["device_id"] = deviceId
            }
            return res
        }

        func handleHasCommit(repoKey: String, sha: String) throws -> [String: Any] {
            guard validRepoKey(repoKey), validSha(sha) else {
                throw WatchError("无效的 repo_key 或 sha")
            }
            let bare = reposDir.appendingPathComponent("\(repoKey).git", isDirectory: true)
            guard FileManager.default.fileExists(atPath: bare.path) else {
                return ["ok": true, "has": false]
            }
            let res = OddjobCollector.runCommand(
                executable: AgentJob.gitExecutable,
                args: ["-C", bare.path, "cat-file", "-e", "\(sha)^{commit}"],
                cwd: nil,
                timeout: 10
            )
            return ["ok": true, "has": res.exitCode == 0]
        }

        func handleUploadBundle(repoKey: String, bundleData: Data) throws -> [String: Any] {
            guard validRepoKey(repoKey) else { throw WatchError("无效的 repo_key") }
            guard !bundleData.isEmpty else { throw WatchError("空 bundle") }
            let bare = reposDir.appendingPathComponent("\(repoKey).git", isDirectory: true)
            let tmp = root.appendingPathComponent("in-\(UUID().uuidString).bundle")
            try bundleData.write(to: tmp, options: .atomic)
            defer { try? FileManager.default.removeItem(at: tmp) }

            lock.lock()
            defer { lock.unlock() }
            if !FileManager.default.fileExists(atPath: bare.path) {
                let initRes = OddjobCollector.runCommand(
                    executable: AgentJob.gitExecutable, args: ["init", "--bare", "-q", bare.path], cwd: nil, timeout: 30
                )
                guard initRes.exitCode == 0 else {
                    throw WatchError("git init --bare 失败：\(initRes.stderr)")
                }
            }
            let unbundleRes = OddjobCollector.runCommand(
                executable: AgentJob.gitExecutable,
                args: ["-C", bare.path, "bundle", "unbundle", tmp.path],
                cwd: nil,
                timeout: 120
            )
            guard unbundleRes.exitCode == 0 else {
                throw WatchError("git bundle 导入失败：\(unbundleRes.stderr)")
            }
            for line in unbundleRes.stdout.split(whereSeparator: \.isNewline) {
                let cols = line.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
                if let sha = cols.first.map(String.init), validSha(sha) {
                    _ = OddjobCollector.runCommand(
                        executable: AgentJob.gitExecutable,
                        args: ["-C", bare.path, "update-ref", "refs/bundles/\(sha)", sha],
                        cwd: nil,
                        timeout: 15
                    )
                }
            }
            return ["ok": true]
        }

        func handleSubmit(spec: [String: Any]) throws -> (status: Int, body: [String: Any]) {
            guard let jobId = spec["job_id"] as? String, validJobId(jobId) else {
                return (400, ["ok": false, "error": "invalid job_id"])
            }
            guard let repoKey = spec["repo_key"] as? String, validRepoKey(repoKey) else {
                return (400, ["ok": false, "error": "invalid repo_key"])
            }
            guard let prompt = spec["prompt"] as? String, !prompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                return (400, ["ok": false, "error": "empty prompt"])
            }
            let runnerName = (spec["runner"] as? String) ?? "codex"
            guard let workerEnum = Worker(rawValue: runnerName) else {
                return (400, ["ok": false, "error": "unsupported runner: \(runnerName)"])
            }
            do {
                _ = try workerEnum.command()
            } catch {
                return (400, ["ok": false, "error": error.localizedDescription])
            }

            let specDigest = (spec["spec_digest"] as? String) ?? ""
            let specFile = specsDir.appendingPathComponent("\(jobId).json")
            let baseSha = (spec["base_sha"] as? String) ?? ""
            let skipGit = (spec["skip_git_repo_check"] as? Bool) ?? false
            let bare = reposDir.appendingPathComponent("\(repoKey).git", isDirectory: true)
            let wt = worktreesDir.appendingPathComponent(jobId, isDirectory: true)

            var createdGitWorktree = false
            var createdWorktreeDir = false

            func rollbackWorktree() {
                if createdGitWorktree && FileManager.default.fileExists(atPath: bare.path) {
                    _ = OddjobCollector.runCommand(
                        executable: AgentJob.gitExecutable,
                        args: ["-C", bare.path, "worktree", "remove", "--force", wt.path],
                        cwd: nil,
                        timeout: 30
                    )
                    _ = OddjobCollector.runCommand(
                        executable: AgentJob.gitExecutable,
                        args: ["-C", bare.path, "branch", "-D", "exp/\(jobId)"],
                        cwd: nil,
                        timeout: 15
                    )
                }
                if createdWorktreeDir || createdGitWorktree {
                    try? FileManager.default.removeItem(at: wt)
                }
                try? FileManager.default.removeItem(at: specFile)
            }

            var options: [String: String] = [:]
            let promptURL = root.appendingPathComponent("prompt-\(jobId).txt")
            do {
                var earlyResponse: (status: Int, body: [String: Any])? = nil
                try {
                    lock.lock()
                    defer { lock.unlock() }
                    if FileManager.default.fileExists(atPath: specFile.path),
                       let data = try? Data(contentsOf: specFile),
                       let existing = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
                        let existingDigest = (existing["spec_digest"] as? String) ?? ""
                        if !specDigest.isEmpty && existingDigest == specDigest {
                            earlyResponse = (200, ["ok": true, "job_id": jobId, "state": "running", "idempotent": true])
                            return
                        }
                        earlyResponse = (409, ["ok": false, "error": "job_id already exists with different specification"])
                        return
                    }

                    if !skipGit && !baseSha.isEmpty {
                        guard FileManager.default.fileExists(atPath: bare.path) else {
                            earlyResponse = (400, ["ok": false, "error": "missing repository bundle for \(repoKey)"])
                            return
                        }
                        let addRes = OddjobCollector.runCommand(
                            executable: AgentJob.gitExecutable,
                            args: ["-C", bare.path, "worktree", "add", "-f", wt.path, "-B", "exp/\(jobId)", baseSha],
                            cwd: nil,
                            timeout: 60
                        )
                        guard addRes.exitCode == 0 else {
                            earlyResponse = (500, ["ok": false, "error": "worktree add failed: \(addRes.stderr)"])
                            return
                        }
                        createdGitWorktree = true
                        if let patchB64 = spec["input_patch_b64"] as? String, !patchB64.isEmpty {
                            guard let patchData = Data(base64Encoded: patchB64), patchData.count <= 16 * 1024 * 1024 else {
                                earlyResponse = (400, ["ok": false, "error": "invalid or oversized input_patch_b64"])
                                return
                            }
                            let tmpPatch = root.appendingPathComponent("input-\(jobId).patch")
                            try patchData.write(to: tmpPatch, options: .atomic)
                            defer { try? FileManager.default.removeItem(at: tmpPatch) }
                            let applyRes = OddjobCollector.runCommand(
                                executable: AgentJob.gitExecutable,
                                args: ["-C", wt.path, "apply", "--binary", "--whitespace=nowarn", tmpPatch.path],
                                cwd: nil,
                                timeout: 30
                            )
                            guard applyRes.exitCode == 0 else {
                                earlyResponse = (400, ["ok": false, "error": "input_patch apply failed: \(applyRes.stderr)"])
                                return
                            }
                        }
                    } else {
                        let existed = FileManager.default.fileExists(atPath: wt.path)
                        try FileManager.default.createDirectory(at: wt, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                        createdWorktreeDir = !existed
                    }

                    let rawCollect = (spec["collect"] as? [String]) ?? []
                    let validatedCollect = try Worker.validateCollectPatterns(rawCollect)
                    try Data(prompt.utf8).write(to: promptURL, options: .atomic)

                    options = [
                        "--job-id": jobId,
                        "--repo": (!skipGit && !baseSha.isEmpty) ? bare.path : wt.path,
                        "--worktree": wt.path,
                        "--prompt-file": promptURL.path,
                        "--runner": runnerName,
                        "--return-to": "wait",
                        "--jobs-dir": runsDir.path,
                    ]
                    if let model = spec["model"] as? String, !model.isEmpty { options["--model"] = model }
                    if let effort = spec["effort"] as? String, !effort.isEmpty { options["--effort"] = effort }
                    if let speed = spec["speed"] as? String, !speed.isEmpty { options["--speed"] = speed }
                    if let t = spec["timeout_sec"] as? Int { options["--timeout"] = "\(t)" }
                    if let vc = spec["verify_command"] as? String, !vc.isEmpty { options["--verify"] = vc }
                    if let vr = spec["verify_retries"] as? Int { options["--verify-retries"] = "\(vr)" }
                    if let vt = spec["verify_timeout_sec"] as? Int { options["--verify-timeout"] = "\(vt)" }

                    try AgentJob.writeJSON([
                        "job_id": jobId,
                        "spec_digest": specDigest,
                        "repo_key": repoKey,
                        "base_sha": baseSha,
                        "worktree": wt.path,
                        "skip_git_repo_check": skipGit,
                        "collect": validatedCollect,
                    ], to: specFile)
                }()
                if let earlyResponse { return earlyResponse }
                defer { try? FileManager.default.removeItem(at: promptURL) }

                let rawCollect = (spec["collect"] as? [String]) ?? []
                _ = try AgentDispatch.launch(options, extra: [], collect: rawCollect, skipGit: skipGit)
                return (200, ["ok": true, "job_id": jobId, "state": "running"])
            } catch {
                try? FileManager.default.removeItem(at: promptURL)
                rollbackWorktree()
                return (500, ["ok": false, "error": error.localizedDescription])
            }
        }

        private func freezeDeliverablesIfNeeded(jobId: String, runDir: URL) throws -> [[String: Any]] {
            let artifactsMetaURL = runDir.appendingPathComponent("artifacts.json")
            if FileManager.default.fileExists(atPath: artifactsMetaURL.path),
               let data = try? Data(contentsOf: artifactsMetaURL),
               let existing = (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]] {
                return existing
            }
            lock.lock()
            defer { lock.unlock() }
            if FileManager.default.fileExists(atPath: artifactsMetaURL.path),
               let data = try? Data(contentsOf: artifactsMetaURL),
               let existing = (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]] {
                return existing
            }

            let specFile = specsDir.appendingPathComponent("\(jobId).json")
            let spec = ((try? Data(contentsOf: specFile)).flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]) ?? [:]
            let baseSha = (spec["base_sha"] as? String) ?? ""
            let wt = (spec["worktree"] as? String) ?? ""
            let skipGit = (spec["skip_git_repo_check"] as? Bool) ?? false

            if !skipGit && !baseSha.isEmpty && !wt.isEmpty && FileManager.default.fileExists(atPath: wt) {
                let headRes = OddjobCollector.runCommand(
                    executable: AgentJob.gitExecutable, args: ["-C", wt, "rev-parse", "HEAD"], cwd: nil, timeout: 15
                )
                guard headRes.exitCode == 0 else {
                    throw WatchError("git rev-parse HEAD failed: \(headRes.stderr)")
                }
                let headSha = headRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                if !headSha.isEmpty && headSha != baseSha {
                    let bundleURL = runDir.appendingPathComponent("changes.bundle")
                    let bundleRes = OddjobCollector.runCommand(
                        executable: AgentJob.gitExecutable,
                        args: ["-C", wt, "bundle", "create", bundleURL.path, "\(baseSha)..HEAD"],
                        cwd: nil, timeout: 60
                    )
                    guard bundleRes.exitCode == 0,
                          let bundleSize = (try? FileManager.default.attributesOfItem(atPath: bundleURL.path)[.size] as? NSNumber)?.intValue,
                          bundleSize > 0 else {
                        try? FileManager.default.removeItem(at: bundleURL)
                        throw WatchError("git bundle create failed: \(bundleRes.stderr)")
                    }
                    let verifyRes = OddjobCollector.runCommand(
                        executable: AgentJob.gitExecutable,
                        args: ["-C", wt, "bundle", "verify", bundleURL.path],
                        cwd: nil, timeout: 30
                    )
                    guard verifyRes.exitCode == 0 else {
                        try? FileManager.default.removeItem(at: bundleURL)
                        throw WatchError("git bundle verify failed: \(verifyRes.stderr)")
                    }
                    let diffRes = OddjobCollector.runCommandData(
                        executable: AgentJob.gitExecutable,
                        args: ["-C", wt, "diff", "--binary", "\(baseSha)..HEAD"],
                        cwd: nil, timeout: 60
                    )
                    if diffRes.exitCode == 0 && !diffRes.stdout.isEmpty {
                        try diffRes.stdout.write(to: runDir.appendingPathComponent("changes.diff"), options: .atomic)
                    }
                }
                let stRes = OddjobCollector.runCommand(
                    executable: AgentJob.gitExecutable, args: ["-C", wt, "status", "--porcelain", "--untracked-files=all"], cwd: nil, timeout: 15
                )
                guard stRes.exitCode == 0 else {
                    throw WatchError("git status failed: \(stRes.stderr)")
                }
                if !stRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    let tmpIndex = runDir.appendingPathComponent(".tmp-index-\(UUID().uuidString)")
                    defer { try? FileManager.default.removeItem(at: tmpIndex) }
                    var gitEnv = ProcessInfo.processInfo.environment
                    gitEnv["GIT_INDEX_FILE"] = tmpIndex.path
                    let readTreeRes = OddjobCollector.runCommand(
                        executable: AgentJob.gitExecutable,
                        args: ["-C", wt, "read-tree", "HEAD"],
                        cwd: nil, timeout: 30, environment: gitEnv
                    )
                    guard readTreeRes.exitCode == 0 else {
                        throw WatchError("git read-tree HEAD failed: \(readTreeRes.stderr)")
                    }
                    let addRes = OddjobCollector.runCommand(
                        executable: AgentJob.gitExecutable,
                        args: ["-C", wt, "add", "-A"],
                        cwd: nil, timeout: 30, environment: gitEnv
                    )
                    guard addRes.exitCode == 0 else {
                        throw WatchError("git add -A failed: \(addRes.stderr)")
                    }
                    let dirtyDiff = OddjobCollector.runCommandData(
                        executable: AgentJob.gitExecutable,
                        args: ["-C", wt, "diff", "--cached", "--binary", "HEAD"],
                        cwd: nil, timeout: 30, environment: gitEnv
                    )
                    guard dirtyDiff.exitCode == 0 else {
                        throw WatchError("导出未提交改动失败（含未跟踪文件）：\(dirtyDiff.stderr)")
                    }
                    if !dirtyDiff.stdout.isEmpty {
                        try dirtyDiff.stdout.write(to: runDir.appendingPathComponent("uncommitted.patch"), options: .atomic)
                    }
                }
            }

            // Pack --collect matches and ODDJOB_OUT_DIR files into 4 MiB chunked deliverables
            let collectPatterns = (spec["collect"] as? [String]) ?? []
            var entries: [(scope: String, relPath: String, fileURL: URL)] = []
            let outFiles = RemoteDispatch.collectRegularFilesNoSymlink(rootDir: runDir.appendingPathComponent("out", isDirectory: true))
            for item in outFiles {
                entries.append(("out", item.relPath, item.fileURL))
            }
            if !collectPatterns.isEmpty && !wt.isEmpty && FileManager.default.fileExists(atPath: wt) {
                let wtFiles = RemoteDispatch.collectRegularFilesNoSymlink(
                    rootDir: URL(fileURLWithPath: wt, isDirectory: true),
                    filter: { rel in collectPatterns.contains { RemoteDispatch.matchesCollectPattern(rel, pattern: $0) } }
                )
                for item in wtFiles {
                    entries.append(("worktree", item.relPath, item.fileURL))
                }
            }
            entries.sort { ($0.scope, $0.relPath) < ($1.scope, $1.relPath) }

            var extraArtifactNames: [String] = []
            if !entries.isEmpty {
                var blob = Data()
                var fileMetas: [[String: Any]] = []
                for e in entries {
                    let fdata = try Data(contentsOf: e.fileURL)
                    guard blob.count + fdata.count <= RemoteDispatch.maxDeliverablesTotalBytes else {
                        throw WatchError("归集产物总大小超过 512 MiB 上限")
                    }
                    let offset = blob.count
                    blob.append(fdata)
                    fileMetas.append([
                        "scope": e.scope,
                        "path": e.relPath,
                        "size": fdata.count,
                        "sha256": sha256Hex(fdata),
                        "offset": offset,
                    ])
                }
                let chunkSize = RemoteDispatch.deliverableChunkBytes
                var chunkMetas: [[String: Any]] = []
                var idx = 0
                var pos = 0
                while pos < blob.count || (blob.isEmpty && idx == 0) {
                    let end = min(pos + chunkSize, blob.count)
                    let chunkData = Data(blob[pos..<end])
                    let cname = String(format: "deliverables.part%04d", idx)
                    try chunkData.write(to: runDir.appendingPathComponent(cname), options: .atomic)
                    extraArtifactNames.append(cname)
                    chunkMetas.append([
                        "name": cname,
                        "index": idx,
                        "size": chunkData.count,
                        "sha256": sha256Hex(chunkData),
                    ])
                    pos = end
                    idx += 1
                    if blob.isEmpty { break }
                }
                let delivManifest: [String: Any] = [
                    "version": 1,
                    "total_bytes": blob.count,
                    "chunk_size": chunkSize,
                    "chunk_count": chunkMetas.count,
                    "chunks": chunkMetas,
                    "files": fileMetas,
                ]
                try AgentJob.writeJSON(delivManifest, to: runDir.appendingPathComponent("deliverables.json"))
            }

            var list: [[String: Any]] = []
            let allNames = Array(allowedArtifacts).sorted() + extraArtifactNames
            for name in allNames {
                let url = runDir.appendingPathComponent(name)
                guard FileManager.default.fileExists(atPath: url.path),
                      let data = try? Data(contentsOf: url) else { continue }
                list.append([
                    "name": name,
                    "sha256": sha256Hex(data),
                    "size": data.count,
                ])
            }
            try? AgentJob.writeJSON(list, to: artifactsMetaURL)
            return list
        }

        func handleStatus(jobId: String, waitSec: Int) throws -> (status: Int, body: [String: Any]) {
            guard validJobId(jobId) else { return (400, ["ok": false, "error": "invalid job_id"]) }
            let runDir = runsDir.appendingPathComponent(jobId, isDirectory: true)
            guard FileManager.default.fileExists(atPath: runDir.appendingPathComponent("meta.json").path) else {
                return (404, ["ok": false, "error": "job not found"])
            }
            let resultURL = runDir.appendingPathComponent("result.json")
            let supLogURL = runDir.appendingPathComponent("supervisor.log")
            let clampedWait = max(0, min(waitSec, 25))
            let deadline = Date().addingTimeInterval(Double(clampedWait))

            while !FileManager.default.fileExists(atPath: resultURL.path) {
                let fd = open(supLogURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                var alive = false
                if fd >= 0 {
                    alive = (flock(fd, LOCK_SH | LOCK_NB) != 0 && errno == EWOULDBLOCK)
                    close(fd)
                }
                if !alive || Date() >= deadline { break }
                Thread.sleep(forTimeInterval: 0.1)
            }

            if FileManager.default.fileExists(atPath: resultURL.path),
               let data = try? Data(contentsOf: resultURL),
               var resDict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
                if let metaData = try? Data(contentsOf: runDir.appendingPathComponent("meta.json")),
                   let metaDict = (try? JSONSerialization.jsonObject(with: metaData)) as? [String: Any] {
                    if let m = metaDict["model"] as? String, !m.isEmpty { resDict["model"] = m }
                    if let e = metaDict["effort"] as? String, !e.isEmpty { resDict["effort"] = e }
                }
                let artifacts = try freezeDeliverablesIfNeeded(jobId: jobId, runDir: runDir)
                let cancelled = (resDict["cancelled"] as? Bool == true)
                let code = (resDict["exit_code"] as? Int) ?? 1
                let state = cancelled ? "cancelled" : (code == 0 ? "done" : "failed")
                return (200, [
                    "ok": true,
                    "job_id": jobId,
                    "hostname": localHostname(),
                    "state": state,
                    "result": resDict,
                    "artifacts": artifacts,
                ])
            }

            let fd = open(supLogURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            var alive = false
            if fd >= 0 {
                alive = (flock(fd, LOCK_SH | LOCK_NB) != 0 && errno == EWOULDBLOCK)
                close(fd)
            }
            if alive {
                let phaseFile = runDir.appendingPathComponent("phase.json")
                let phase = ((try? Data(contentsOf: phaseFile))
                    .flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any])?["phase"] as? String ?? "running"
                return (200, [
                    "ok": true,
                    "job_id": jobId,
                    "hostname": localHostname(),
                    "state": "running",
                    "phase": phase,
                ])
            }
            return (200, [
                "ok": true,
                "job_id": jobId,
                "hostname": localHostname(),
                "state": "failed",
                "retain_remote": true,
                "result": ["job_id": jobId, "exit_code": 1, "error": "worker supervisor exited without result.json"],
                "artifacts": [],
            ])
        }

        func handleCancel(jobId: String) -> (status: Int, body: [String: Any]) {
            guard validJobId(jobId) else { return (400, ["ok": false, "error": "invalid job_id"]) }
            let runDir = runsDir.appendingPathComponent(jobId, isDirectory: true)
            guard FileManager.default.fileExists(atPath: runDir.path) else {
                return (404, ["ok": false, "error": "job not found"])
            }
            if FileManager.default.fileExists(atPath: runDir.appendingPathComponent("result.json").path) {
                return (200, ["ok": true, "job_id": jobId, "cancelled": false, "already_finished": true])
            }
            do {
                _ = try AgentDispatch.cancel(runDir.path)
                return (200, ["ok": true, "job_id": jobId, "cancelled": true])
            } catch {
                if error.localizedDescription == "任务已结束" {
                    return (200, ["ok": true, "job_id": jobId, "cancelled": false, "already_finished": true])
                }
                return (500, ["ok": false, "error": error.localizedDescription])
            }
        }

        func handleArtifact(jobId: String, name: String) -> (status: Int, data: Data?, sha256: String?) {
            guard validJobId(jobId), RemoteDispatch.isAllowedArtifactName(name) else { return (400, nil, nil) }
            let url = runsDir.appendingPathComponent(jobId, isDirectory: true).appendingPathComponent(name)
            guard let data = try? Data(contentsOf: url) else { return (404, nil, nil) }
            return (200, data, sha256Hex(data))
        }

        func handleDelete(jobId: String) -> (status: Int, body: [String: Any]) {
            guard validJobId(jobId) else { return (400, ["ok": false, "error": "invalid job_id"]) }
            let runDir = runsDir.appendingPathComponent(jobId, isDirectory: true)
            let specFile = specsDir.appendingPathComponent("\(jobId).json")
            let wt = worktreesDir.appendingPathComponent(jobId, isDirectory: true)
            _ = try? AgentDispatch.cancel(runDir.path)

            if let data = try? Data(contentsOf: specFile),
               let spec = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let repoKey = spec["repo_key"] as? String, validRepoKey(repoKey) {
                let bare = reposDir.appendingPathComponent("\(repoKey).git", isDirectory: true)
                if FileManager.default.fileExists(atPath: bare.path) {
                    _ = OddjobCollector.runCommand(
                        executable: AgentJob.gitExecutable, args: ["-C", bare.path, "worktree", "remove", "--force", wt.path], cwd: nil, timeout: 30
                    )
                    _ = OddjobCollector.runCommand(
                        executable: AgentJob.gitExecutable, args: ["-C", bare.path, "branch", "-D", "exp/\(jobId)"], cwd: nil, timeout: 15
                    )
                }
            }
            try? FileManager.default.removeItem(at: wt)
            try? FileManager.default.removeItem(at: specFile)
            try? FileManager.default.removeItem(at: runDir)
            return (200, ["ok": true, "job_id": jobId, "deleted": true])
        }

        private func jsonResponse(_ status: Int, _ object: [String: Any]) -> InnerResponse {
            let data = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]))
                ?? Data("{\"ok\":false,\"error\":\"serialization_failed\"}".utf8)
            return InnerResponse(status: status, headers: ["content-type": "application/json"], body: data)
        }

        func dispatch(method: String, path: String, query: [String: String], body: Data, viaRelay: Bool = false) -> InnerResponse {
            do {
                if method == "GET" && path == "/v1/ping" {
                    return jsonResponse(200, handlePing())
                }
                let rawSegs = path.split(separator: "/").map(String.init)
                var segs: [String] = []
                segs.reserveCapacity(rawSegs.count)
                for rawSeg in rawSegs {
                    guard let decoded = decodePathSegment(rawSeg) else {
                        return jsonResponse(400, ["ok": false, "error": "invalid percent encoding in path"])
                    }
                    segs.append(decoded)
                }
                if segs.count == 4 && segs[0] == "v1" && segs[1] == "repos" {
                    let repoKey = segs[2]
                    if method == "POST" && segs[3] == "has-commit" {
                        let obj = (try JSONSerialization.jsonObject(with: body) as? [String: Any]) ?? [:]
                        let sha = (obj["sha"] as? String) ?? ""
                        return jsonResponse(200, try handleHasCommit(repoKey: repoKey, sha: sha))
                    }
                    if method == "POST" && segs[3] == "bundle" {
                        return jsonResponse(200, try handleUploadBundle(repoKey: repoKey, bundleData: body))
                    }
                }
                if segs == ["v1", "jobs"] && method == "POST" {
                    guard let spec = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
                        return jsonResponse(400, ["ok": false, "error": "expected JSON object"])
                    }
                    let res = try handleSubmit(spec: spec)
                    return jsonResponse(res.status, res.body)
                }
                if segs.count == 3 && segs[0] == "v1" && segs[1] == "jobs" {
                    let jobId = segs[2]
                    if method == "GET" {
                        var waitSec = Int(query["wait"] ?? "0") ?? 0
                        if viaRelay { waitSec = min(waitSec, 15) }
                        let res = try handleStatus(jobId: jobId, waitSec: waitSec)
                        return jsonResponse(res.status, res.body)
                    }
                    if method == "DELETE" {
                        let res = handleDelete(jobId: jobId)
                        return jsonResponse(res.status, res.body)
                    }
                }
                if segs.count == 4 && segs[0] == "v1" && segs[1] == "jobs" && segs[3] == "cancel" && method == "POST" {
                    let res = handleCancel(jobId: segs[2])
                    return jsonResponse(res.status, res.body)
                }
                if segs.count == 5 && segs[0] == "v1" && segs[1] == "jobs" && segs[3] == "artifacts" && method == "GET" {
                    let res = handleArtifact(jobId: segs[2], name: segs[4])
                    if res.status == 200, let data = res.data {
                        var hdrs: [String: String] = ["content-type": "application/octet-stream"]
                        if let sha = res.sha256 { hdrs["x-content-sha256"] = sha }
                        return InnerResponse(status: 200, headers: hdrs, body: data)
                    }
                    return jsonResponse(res.status, ["ok": false, "error": "artifact not found"])
                }
                return jsonResponse(404, ["ok": false, "error": "not found"])
            } catch {
                return jsonResponse(500, ["ok": false, "error": error.localizedDescription])
            }
        }
    }

    // MARK: Shared Raw HTTP/1.1 Socket Helpers

    private struct RawHTTPRequest {
        let method: String
        let path: String
        let query: [String: String]
        let headers: [String: String]
        let body: Data
    }

    private static func bindIPv4Listener(host: String?, port: UInt16) throws -> (fd: Int32, actualPort: UInt16) {
        signal(SIGPIPE, SIG_IGN)
        let serverFd = socket(AF_INET, SOCK_STREAM, 0)
        guard serverFd >= 0 else {
            throw WatchError("创建监听套接字失败：\(String(cString: strerror(errno)))")
        }
        var one: Int32 = 1
        setsockopt(serverFd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        if let explicitHost = host {
            guard explicitHost.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else {
                close(serverFd)
                throw WatchError("当前监听仅支持 IPv4 地址：\(explicitHost)")
            }
        } else {
            addr.sin_addr.s_addr = INADDR_ANY.bigEndian
        }

        let bindRC = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(serverFd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0 else {
            let msg = String(cString: strerror(errno))
            close(serverFd)
            throw WatchError("绑定 \(host ?? "0.0.0.0"):\(port) 失败：\(msg)")
        }
        guard Darwin.listen(serverFd, 128) == 0 else {
            let msg = String(cString: strerror(errno))
            close(serverFd)
            throw WatchError("监听 \(host ?? "0.0.0.0"):\(port) 失败：\(msg)")
        }

        var bound = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let actualPort: UInt16
        if withUnsafeMutablePointer(to: &bound, {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(serverFd, $0, &boundLen)
            }
        }) == 0 {
            actualPort = UInt16(bigEndian: bound.sin_port)
        } else {
            actualPort = port
        }
        return (serverFd, actualPort)
    }

    private static func extractIP(from storage: sockaddr_storage) -> String {
        var copy = storage
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if copy.ss_family == sa_family_t(AF_INET) {
            return withUnsafePointer(to: &copy) {
                $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    var a = $0.pointee.sin_addr
                    return inet_ntop(AF_INET, &a, &buf, socklen_t(buf.count)).map { String(cString: $0) } ?? ""
                }
            }
        }
        if copy.ss_family == sa_family_t(AF_INET6) {
            return withUnsafePointer(to: &copy) {
                $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    var a = $0.pointee.sin6_addr
                    return inet_ntop(AF_INET6, &a, &buf, socklen_t(buf.count)).map { String(cString: $0) } ?? ""
                }
            }
        }
        return ""
    }

    @discardableResult
    private static func writeAll(fd: Int32, data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return true }
            var sent = 0
            while sent < data.count {
                let n = Darwin.write(fd, base.advanced(by: sent), data.count - sent)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    return false
                }
                sent += n
            }
            return true
        }
    }

    @discardableResult
    private static func sendHTTP(fd: Int32, status: Int, contentType: String?, body: Data, extraHeaders: [String: String] = [:]) -> Bool {
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 202: reason = "Accepted"
        case 204: reason = "No Content"
        case 400: reason = "Bad Request"
        case 401: reason = "Unauthorized"
        case 404: reason = "Not Found"
        case 409: reason = "Conflict"
        case 413: reason = "Payload Too Large"
        case 429: reason = "Too Many Requests"
        default: reason = "Internal Server Error"
        }
        var header = "HTTP/1.1 \(status) \(reason)\r\n"
        if let contentType, status != 204 {
            header += "Content-Type: \(contentType)\r\n"
        }
        header += "Content-Length: \(status == 204 ? 0 : body.count)\r\nConnection: close\r\n"
        for (k, v) in extraHeaders {
            header += "\(k): \(v)\r\n"
        }
        header += "\r\n"
        guard writeAll(fd: fd, data: Data(header.utf8)) else { return false }
        if status != 204 && !body.isEmpty {
            return writeAll(fd: fd, data: body)
        }
        return true
    }

    private static func sendJSON(fd: Int32, status: Int, object: [String: Any]) {
        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]))
            ?? Data("{\"ok\":false,\"error\":\"serialization_failed\"}".utf8)
        sendHTTP(fd: fd, status: status, contentType: "application/json", body: data)
    }

    private static func readHTTPHead(fd: Int32) -> (method: String, path: String, query: [String: String], headers: [String: String], initialBody: Data)? {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 16384)
        let sep = Data([13, 10, 13, 10])
        var headerEnd: Data.Index?

        while headerEnd == nil && buffer.count < 65536 {
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return nil
            }
            buffer.append(contentsOf: chunk[0..<n])
            headerEnd = buffer.range(of: sep)?.lowerBound
        }
        guard let hEnd = headerEnd else { return nil }

        let headerText = String(decoding: buffer[..<hEnd], as: UTF8.self)
        let lines = headerText.components(separatedBy: "\r\n")
        guard let reqLine = lines.first else { return nil }
        let parts = reqLine.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let (path, query) = splitPathAndQuery(String(parts[1]))

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if k == "content-length", let prev = headers[k], prev != v {
                    return nil
                }
                headers[k] = v
            }
        }
        let initialBody = Data(buffer[buffer.index(hEnd, offsetBy: 4)...])
        return (method, path, query, headers, initialBody)
    }

    private static func readHTTPBody(fd: Int32, headers: [String: String], initialBody: Data, maxBytes: Int) -> Data? {
        var chunk = [UInt8](repeating: 0, count: 16384)
        if let te = headers["transfer-encoding"]?.lowercased(), te.contains("chunked") {
            var raw = initialBody
            var decoded = Data()
            let crlf = Data([13, 10])
            while true {
                while raw.range(of: crlf) == nil {
                    let n = Darwin.read(fd, &chunk, chunk.count)
                    if n <= 0 {
                        if n < 0 && errno == EINTR { continue }
                        return nil
                    }
                    raw.append(contentsOf: chunk[0..<n])
                    if raw.count > maxBytes + 65536 { return nil }
                }
                guard let lineEnd = raw.range(of: crlf)?.lowerBound else { return nil }
                let sizeHex = String(decoding: raw[..<lineEnd], as: UTF8.self)
                    .split(separator: ";", maxSplits: 1).first
                    .map { String($0).trimmingCharacters(in: .whitespaces) } ?? ""
                guard let size = Int(sizeHex, radix: 16), size >= 0 else { return nil }
                raw = Data(raw[raw.index(lineEnd, offsetBy: 2)...])
                if size == 0 { break }
                if decoded.count + size > maxBytes { return nil }
                while raw.count < size + 2 {
                    let n = Darwin.read(fd, &chunk, chunk.count)
                    if n <= 0 {
                        if n < 0 && errno == EINTR { continue }
                        return nil
                    }
                    raw.append(contentsOf: chunk[0..<n])
                }
                decoded.append(raw.prefix(size))
                raw = Data(raw.dropFirst(size + 2))
            }
            return decoded
        }

        let contentLength: Int
        if let rawLen = headers["content-length"] {
            let trimmed = rawLen.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty,
                  trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let parsed = Int(trimmed), parsed >= 0, parsed <= maxBytes else {
                return nil
            }
            contentLength = parsed
        } else {
            contentLength = 0
        }
        var body = initialBody
        while body.count < contentLength {
            let n = Darwin.read(fd, &chunk, min(chunk.count, contentLength - body.count))
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return nil
            }
            body.append(contentsOf: chunk[0..<n])
        }
        guard body.count >= contentLength else { return nil }
        if body.count > contentLength { body = Data(body.prefix(contentLength)) }
        return body
    }

    // MARK: Local Pairing Slot Disk Bridge (for offline LAN pairing)

    private static var pairSlotsDir: URL {
        AgentJob.root.appendingPathComponent("pair_slots", isDirectory: true)
    }

    private static func handleLocalPairSlotHTTP(fd: Int32, method: String, segs: [String], body: Data) {
        // Expected: ["v1", "pair", "slots", "<slot_id>", "offer"|"accept"]
        guard segs.count == 5, OddjobCrypto.isValidSlotId(segs[3]) else {
            sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "invalid_slot_id"])
            return
        }
        let slotId = segs[3]
        let action = segs[4]
        let offerURL = pairSlotsDir.appendingPathComponent("\(slotId).offer.json")
        let acceptURL = pairSlotsDir.appendingPathComponent("\(slotId).accept.json")
        let now = Date().timeIntervalSince1970

        if method == "GET" && action == "offer" {
            guard let data = try? Data(contentsOf: offerURL),
                  let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let sealed = obj["sealed_offer"] as? String,
                  let rawExpiresAt = obj["expires_at"] as? Double,
                  (rawExpiresAt > 1e11 ? rawExpiresAt / 1000.0 : rawExpiresAt) > now else {
                sendJSON(fd: fd, status: 404, object: ["ok": false, "error": "slot_not_found"])
                return
            }
            sendJSON(fd: fd, status: 200, object: ["ok": true, "slot_id": slotId, "sealed_offer": sealed])
            return
        }
        if method == "POST" && action == "accept" {
            guard let offerData = try? Data(contentsOf: offerURL),
                  let offerObj = (try? JSONSerialization.jsonObject(with: offerData)) as? [String: Any],
                  let rawExpiresAt = offerObj["expires_at"] as? Double,
                  (rawExpiresAt > 1e11 ? rawExpiresAt / 1000.0 : rawExpiresAt) > now else {
                sendJSON(fd: fd, status: 404, object: ["ok": false, "error": "slot_not_found"])
                return
            }
            if FileManager.default.fileExists(atPath: acceptURL.path) {
                sendJSON(fd: fd, status: 409, object: ["ok": false, "error": "already_accepted"])
                return
            }
            guard let reqObj = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
                  let sealedAccept = reqObj["sealed_accept"] as? String,
                  !sealedAccept.isEmpty, sealedAccept.count <= 16384 else {
                sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "invalid_accept"])
                return
            }
            let record: [String: Any] = ["slot_id": slotId, "sealed_accept": sealedAccept, "received_at": now]
            if let encoded = try? JSONSerialization.data(withJSONObject: record, options: [.sortedKeys]),
               (try? OddjobCrypto.writeFileAtomic0600(encoded, to: acceptURL)) != nil {
                sendJSON(fd: fd, status: 200, object: ["ok": true, "slot_id": slotId])
            } else {
                sendJSON(fd: fd, status: 500, object: ["ok": false, "error": "write_failed"])
            }
            return
        }
        sendJSON(fd: fd, status: 404, object: ["ok": false, "error": "not_found"])
    }

    // MARK: E2EE Envelope Execution on Worker (shared by LAN `/v1/e2ee` and Relay Poll)

    private static func processE2EEEnvelope(
        _ envelope: Data,
        localIdentity: DeviceIdentity,
        engine: WorkerEngine,
        viaRelay: Bool
    ) throws -> Data {
        var matchedPeer: AuthorizedPeer?
        let opened = try OJE1.open(envelope, localIdentity: localIdentity) { senderId in
            guard let peer = AuthorizedPeersStore.find(deviceId: senderId),
                  let spRaw = OddjobCrypto.base64URLDecode(peer.sign_pub), spRaw.count == 32 else {
                return nil
            }
            matchedPeer = peer
            return spRaw
        }
        guard let peer = matchedPeer,
              let peerEncPubRaw = OddjobCrypto.base64URLDecode(peer.enc_pub), peerEncPubRaw.count == 32 else {
            throw WatchError("已授权对端缺少有效的加密公钥")
        }
        guard (opened.header["kind"] as? String) == "req",
              let method = (opened.header["method"] as? String)?.uppercased(),
              let rawPath = opened.header["path"] as? String else {
            throw WatchError("OJE1 内层请求头无效")
        }
        var query: [String: String] = [:]
        if let rawQuery = opened.header["query"] as? [String: Any] {
            for (k, v) in rawQuery {
                query[k] = String(describing: v)
            }
        }
        let innerRes = engine.dispatch(method: method, path: rawPath, query: query, body: opened.body, viaRelay: viaRelay)
        let resHeader: [String: Any] = [
            "v": 1,
            "kind": "res",
            "status": innerRes.status,
            "headers": innerRes.headers,
        ]
        return try OJE1.seal(
            from: localIdentity,
            toDeviceId: peer.device_id,
            toEncPubRaw: peerEncPubRaw,
            header: resHeader,
            body: innerRes.body
        )
    }

    // MARK: HTTP/1.1 + E2EE + Relay Worker Server (`oddjob worker-serve`)

    package static func serve(
        bindSpec: String?,
        tokenFile: String?,
        relayURL: String?,
        rootPath: String?,
        slots: Int?
    ) throws {
        let savedCfg = WorkerConfig.load()
        let effectiveBind = bindSpec ?? savedCfg?.bind ?? "private:47621"
        let effectiveSlots = max(1, slots ?? savedCfg?.slots ?? 2)
        let effectiveRelay: String?
        if let r = relayURL {
            let norm = TargetsRegistry.normalizeURL(r)
            effectiveRelay = (norm.isEmpty || norm.lowercased() == "none") ? nil : norm
        } else {
            effectiveRelay = savedCfg?.relay_url.map(TargetsRegistry.normalizeURL).flatMap { $0.isEmpty ? nil : $0 }
        }
        let bindDisabled = effectiveBind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "none"
        if bindDisabled && effectiveRelay == nil {
            throw WatchError("worker-serve 不能同时禁用 --bind none 且未配置 --relay")
        }

        let expectedToken: Data? = try tokenFile.map { Data(try TargetsRegistry.loadToken(tokenFile: $0).utf8) }
        let identity = try DeviceIdentity.loadOrCreate()
        let rootURL = rootPath.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath, isDirectory: true) }
            ?? AgentJob.root.appendingPathComponent("worker", isDirectory: true)
        let engine = try WorkerEngine(root: rootURL, slots: effectiveSlots, deviceId: identity.device_id)

        var serverFd: Int32 = -1
        var actualPort: UInt16 = 0
        if !bindDisabled {
            let parsed = try PrivateNetworkGuard.parseBind(effectiveBind)
            let bound = try bindIPv4Listener(host: parsed.host, port: parsed.port)
            serverFd = bound.fd
            actualPort = bound.actualPort
        }

        let workerQueue = DispatchQueue(label: "dev.openadam.oddjob.worker", attributes: .concurrent)

        // Launch 2 concurrent background relay pollers when relay is configured
        if let relay = effectiveRelay {
            for idx in 0..<2 {
                let q = DispatchQueue(label: "dev.openadam.oddjob.relay-poll.\(idx)")
                q.async {
                    relayPollLoop(relayURL: relay, identity: identity, engine: engine, workQueue: workerQueue)
                }
            }
        }

        let readyInfo: [String: Any] = [
            "status": "listening",
            "bind": effectiveBind,
            "port": Int(actualPort),
            "relay": effectiveRelay ?? "",
            "device_id": identity.device_id,
            "root": rootURL.path,
            "slots": engine.slots,
            "hostname": engine.localHostname(),
            "runners": engine.detectedRunners(),
        ]
        if let readyJSON = try? JSONSerialization.data(withJSONObject: readyInfo, options: [.sortedKeys, .withoutEscapingSlashes]) {
            FileHandle.standardOutput.write(readyJSON + Data("\n".utf8))
        }

        if bindDisabled {
            dispatchMain()
        }

        while true {
            var peer = sockaddr_storage()
            var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let clientFd = withUnsafeMutablePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(serverFd, $0, &peerLen)
                }
            }
            if clientFd < 0 {
                if errno == EINTR { continue }
                break
            }
            let peerIP = extractIP(from: peer)
            guard PrivateNetworkGuard.isAllowedIP(peerIP) else {
                close(clientFd)
                continue
            }
            workerQueue.async {
                handleWorkerHTTPClient(fd: clientFd, expectedToken: expectedToken, localIdentity: identity, engine: engine)
            }
        }
    }

    private static func relayPollLoop(
        relayURL: String,
        identity: DeviceIdentity,
        engine: WorkerEngine,
        workQueue: DispatchQueue
    ) {
        var backoff: TimeInterval = 1.0
        while true {
            do {
                let authHeader = try OJE1.makePollAuthHeader(identity: identity)
                let res = try httpRequest(
                    baseURL: relayURL,
                    path: "/v1/relay/poll?device=\(identity.device_id)&wait=25",
                    method: "GET",
                    extraHeaders: ["X-Oddjob-Poll-Auth": authHeader],
                    timeoutSec: 40
                )
                if res.status == 204 {
                    backoff = 1.0
                    continue
                }
                if res.status == 200, let reqId = res.headers["x-oddjob-req-id"], !reqId.isEmpty {
                    backoff = 1.0
                    let envelope = res.body
                    workQueue.async {
                        do {
                            let replyEnvelope = try processE2EEEnvelope(
                                envelope,
                                localIdentity: identity,
                                engine: engine,
                                viaRelay: true
                            )
                            let replyAuth = try OJE1.makePollAuthHeader(identity: identity)
                            _ = try httpRequest(
                                baseURL: relayURL,
                                path: "/v1/relay/reply?req=\(reqId)",
                                method: "POST",
                                body: replyEnvelope,
                                contentType: OJE1.contentType,
                                extraHeaders: ["X-Oddjob-Poll-Auth": replyAuth],
                                timeoutSec: 180
                            )
                        } catch {
                            FileHandle.standardError.write(Data("oddjob worker relay error: \(error.localizedDescription)\n".utf8))
                        }
                    }
                    continue
                }
                Thread.sleep(forTimeInterval: backoff)
                backoff = min(backoff * 2, 10.0)
            } catch {
                Thread.sleep(forTimeInterval: backoff)
                backoff = min(backoff * 2, 10.0)
            }
        }
    }

    private static func handleWorkerHTTPClient(
        fd: Int32,
        expectedToken: Data?,
        localIdentity: DeviceIdentity,
        engine: WorkerEngine
    ) {
        defer { close(fd) }
        var tv = timeval(tv_sec: 60, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        guard let head = readHTTPHead(fd: fd) else {
            sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "malformed_headers"])
            return
        }

        let segs = head.path.split(separator: "/").map(String.init)

        // 1. Offline LAN Pairing endpoints (private network already enforced in accept loop)
        if segs.count == 5 && segs[0] == "v1" && segs[1] == "pair" && segs[2] == "slots" {
            guard let body = readHTTPBody(fd: fd, headers: head.headers, initialBody: head.initialBody, maxBytes: 65536) else {
                sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "invalid_body"])
                return
            }
            handleLocalPairSlotHTTP(fd: fd, method: head.method, segs: segs, body: body)
            return
        }

        // 2. E2EE OJE1 transport endpoint
        if head.method == "POST" && head.path == "/v1/e2ee" {
            guard let body = readHTTPBody(fd: fd, headers: head.headers, initialBody: head.initialBody, maxBytes: 268_435_456) else {
                sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "invalid_content_length"])
                return
            }
            do {
                let replyEnvelope = try processE2EEEnvelope(body, localIdentity: localIdentity, engine: engine, viaRelay: false)
                sendHTTP(fd: fd, status: 200, contentType: OJE1.contentType, body: replyEnvelope)
            } catch {
                sendJSON(fd: fd, status: 401, object: ["ok": false, "error": error.localizedDescription])
            }
            return
        }

        // 3. Legacy Bearer-token endpoints (active only when --token-file is supplied)
        let auth = head.headers["authorization"] ?? ""
        guard let token = expectedToken,
              auth.hasPrefix("Bearer "),
              PrivateNetworkGuard.constantTimeEqual(Data(auth.dropFirst("Bearer ".count).utf8), token) else {
            sendJSON(fd: fd, status: 401, object: ["ok": false, "error": "unauthorized"])
            return
        }

        guard let body = readHTTPBody(fd: fd, headers: head.headers, initialBody: head.initialBody, maxBytes: 268_435_456) else {
            sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "invalid_content_length"])
            return
        }

        let res = engine.dispatch(method: head.method, path: head.path, query: head.query, body: body, viaRelay: false)
        var extra: [String: String] = [:]
        if let sha = res.headers["x-content-sha256"] { extra["X-Content-SHA256"] = sha }
        sendHTTP(fd: fd, status: res.status, contentType: res.headers["content-type"] ?? "application/json", body: res.body, extraHeaders: extra)
    }

    // MARK: Built-in Blind Relay Server (`oddjob relay-serve`)

    private static var relayStateFileURL: URL {
        AgentJob.root.appendingPathComponent("relay-state.json")
    }

    private static func writeRelayState(pid: Int32, bindSpec: String, port: Int, tunnel: String?, publicURL: String?) {
        let obj: [String: Any] = [
            "pid": Int(pid),
            "bind": bindSpec,
            "port": port,
            "tunnel": tunnel ?? "",
            "public_url": publicURL ?? "",
            "updated_at": Int(Date().timeIntervalSince1970),
        ]
        if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes]) {
            try? OddjobCrypto.writeFileAtomic0600(data, to: relayStateFileURL)
        }
    }

    private static func readRelayState() -> [String: Any]? {
        guard let data = try? Data(contentsOf: relayStateFileURL),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        return obj
    }

    private static func resolveCloudflaredPath() -> String? {
        let fm = FileManager.default
        if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
            for dir in pathEnv.split(separator: ":") {
                let candidate = URL(fileURLWithPath: String(dir)).appendingPathComponent("cloudflared").path
                if fm.isExecutableFile(atPath: candidate) {
                    return candidate
                }
            }
        }
        for fixed in ["/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared", "/usr/bin/cloudflared"] {
            if fm.isExecutableFile(atPath: fixed) {
                return fixed
            }
        }
        return nil
    }

    private final class RelayTunnelSupervisor: @unchecked Sendable {
        private let lock = NSLock()
        private let binaryPath: String
        private let localPort: Int
        private let bindSpec: String
        private var stopped = false
        private var currentProcess: Process?

        init(binaryPath: String, localPort: Int, bindSpec: String) {
            self.binaryPath = binaryPath
            self.localPort = localPort
            self.bindSpec = bindSpec
        }

        func start() {
            DispatchQueue.global(qos: .utility).async { [self] in
                let urlRegex = try? NSRegularExpression(pattern: #"https://[a-zA-Z0-9-]+\.trycloudflare\.com"#)
                while true {
                    lock.lock()
                    let isStopped = stopped
                    lock.unlock()
                    if isStopped { return }

                    let proc = Process()
                    proc.executableURL = URL(fileURLWithPath: binaryPath)
                    proc.arguments = [
                        "tunnel",
                        "--no-autoupdate",
                        "--protocol", "http2",
                        "--url", "http://127.0.0.1:\(localPort)",
                    ]
                    let pipe = Pipe()
                    proc.standardOutput = pipe
                    proc.standardError = pipe

                    lock.lock()
                    if stopped {
                        lock.unlock()
                        return
                    }
                    currentProcess = proc
                    lock.unlock()

                    do {
                        try proc.run()
                    } catch {
                        Thread.sleep(forTimeInterval: 2.0)
                        continue
                    }

                    let handle = pipe.fileHandleForReading
                    var buffer = ""
                    var announcedURL = ""
                    while true {
                        let chunk = handle.availableData
                        if chunk.isEmpty { break }
                        if let text = String(data: chunk, encoding: .utf8) {
                            buffer += text
                            if buffer.count > 16384 {
                                buffer = String(buffer.suffix(8192))
                            }
                            if let urlRegex,
                               let m = urlRegex.firstMatch(in: buffer, range: NSRange(buffer.startIndex..., in: buffer)),
                               let r = Range(m.range, in: buffer) {
                                let found = String(buffer[r])
                                if found != announcedURL {
                                    announcedURL = found
                                    writeRelayState(
                                        pid: getpid(),
                                        bindSpec: bindSpec,
                                        port: localPort,
                                        tunnel: "cloudflared",
                                        publicURL: found
                                    )
                                    let ev: [String: Any] = ["status": "tunnel_ready", "public_url": found]
                                    if let d = try? JSONSerialization.data(withJSONObject: ev, options: [.sortedKeys, .withoutEscapingSlashes]) {
                                        FileHandle.standardOutput.write(d + Data("\n".utf8))
                                    }
                                }
                            }
                        }
                    }
                    proc.waitUntilExit()

                    lock.lock()
                    if currentProcess === proc { currentProcess = nil }
                    let done = stopped
                    lock.unlock()
                    if done { return }
                    Thread.sleep(forTimeInterval: 2.0)
                }
            }
        }

        func stop() {
            lock.lock()
            stopped = true
            let proc = currentProcess
            currentProcess = nil
            lock.unlock()
            if let proc, proc.isRunning {
                proc.terminate()
                let deadline = Date().addingTimeInterval(2.0)
                while proc.isRunning && Date() < deadline {
                    Thread.sleep(forTimeInterval: 0.05)
                }
                if proc.isRunning {
                    kill(proc.processIdentifier, SIGKILL)
                }
            }
        }
    }

    package static func serveRelay(bindSpec: String, tunnel: String? = nil) throws {
        let normalizedTunnel = tunnel?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveTunnel: String? = (normalizedTunnel?.isEmpty == false && normalizedTunnel != "none") ? normalizedTunnel : nil
        var cloudflaredPath: String? = nil
        if let effectiveTunnel {
            guard effectiveTunnel == "cloudflared" else {
                throw WatchError("不支持的 --tunnel 类型：\(effectiveTunnel)（当前仅支持 cloudflared）")
            }
            guard let found = resolveCloudflaredPath() else {
                throw WatchError("未找到 cloudflared，请先执行 brew install cloudflared 后重试")
            }
            cloudflaredPath = found
        }

        let parsed = try PrivateNetworkGuard.parsePublicBind(bindSpec)
        let (serverFd, actualPort) = try bindIPv4Listener(host: parsed.host, port: parsed.port)
        let state = BlindRelayState()

        writeRelayState(pid: getpid(), bindSpec: bindSpec, port: Int(actualPort), tunnel: effectiveTunnel, publicURL: nil)

        let supervisor: RelayTunnelSupervisor?
        if let cloudflaredPath {
            let sup = RelayTunnelSupervisor(binaryPath: cloudflaredPath, localPort: Int(actualPort), bindSpec: bindSpec)
            sup.start()
            supervisor = sup
        } else {
            supervisor = nil
        }

        let cleanupAndExit: @Sendable () -> Void = {
            supervisor?.stop()
            try? FileManager.default.removeItem(at: relayStateFileURL)
            Darwin.close(serverFd)
            Darwin._exit(0)
        }

        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        let sigQueue = DispatchQueue(label: "dev.openadam.oddjob.relay.signals")
        let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: sigQueue)
        termSrc.setEventHandler(handler: cleanupAndExit)
        termSrc.resume()
        let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: sigQueue)
        intSrc.setEventHandler(handler: cleanupAndExit)
        intSrc.resume()

        var readyInfo: [String: Any] = [
            "status": "listening",
            "bind": bindSpec,
            "port": Int(actualPort),
            "service": "oddjob-blind-relay",
            "protocol": 1,
        ]
        if let effectiveTunnel { readyInfo["tunnel"] = effectiveTunnel }
        if let readyJSON = try? JSONSerialization.data(withJSONObject: readyInfo, options: [.sortedKeys, .withoutEscapingSlashes]) {
            FileHandle.standardOutput.write(readyJSON + Data("\n".utf8))
        }

        let queue = DispatchQueue(label: "dev.openadam.oddjob.relay", attributes: .concurrent)
        while true {
            var peer = sockaddr_storage()
            var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let clientFd = withUnsafeMutablePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(serverFd, $0, &peerLen)
                }
            }
            if clientFd < 0 {
                if errno == EINTR { continue }
                break
            }
            queue.async {
                handleRelayHTTPClient(fd: clientFd, state: state)
            }
        }
        withExtendedLifetime((termSrc, intSrc)) {
            cleanupAndExit()
        }
    }

    private static func handleRelayHTTPClient(fd: Int32, state: BlindRelayState) {
        defer { close(fd) }
        var tv = timeval(tv_sec: 60, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        guard let head = readHTTPHead(fd: fd) else {
            sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "malformed_headers"])
            return
        }

        if head.method == "GET" && (head.path == "/v1/relay/health" || head.path == "/v1/health" || head.path == "/health") {
            sendJSON(fd: fd, status: 200, object: ["ok": true, "service": "oddjob-blind-relay", "protocol": 1])
            return
        }

        let segs = head.path.split(separator: "/").map(String.init)

        // Pairing slots: /v1/pair/slots/<slot_id>/(offer|accept)
        if segs.count == 5 && segs[0] == "v1" && segs[1] == "pair" && segs[2] == "slots" {
            let slotId = segs[3]
            let action = segs[4]
            if head.method == "POST" && action == "offer" {
                guard let body = readHTTPBody(fd: fd, headers: head.headers, initialBody: head.initialBody, maxBytes: 65536),
                      let obj = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
                      let sealed = obj["sealed_offer"] as? String else {
                    sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "invalid_offer_body"])
                    return
                }
                let ttl = (obj["ttl_sec"] as? Int) ?? 300
                let res = state.postOffer(slotId: slotId, sealedOffer: sealed, ttlSec: ttl)
                sendJSON(fd: fd, status: res.status, object: res.body)
                return
            }
            if head.method == "GET" && action == "offer" {
                let res = state.getOffer(slotId: slotId)
                sendJSON(fd: fd, status: res.status, object: res.body)
                return
            }
            if head.method == "POST" && action == "accept" {
                guard let body = readHTTPBody(fd: fd, headers: head.headers, initialBody: head.initialBody, maxBytes: 65536),
                      let obj = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
                      let sealed = obj["sealed_accept"] as? String else {
                    sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "invalid_accept_body"])
                    return
                }
                let res = state.postAccept(slotId: slotId, sealedAccept: sealed)
                sendJSON(fd: fd, status: res.status, object: res.body)
                return
            }
            if head.method == "GET" && action == "accept" {
                let waitSec = Int(head.query["wait"] ?? "0") ?? 0
                let res = state.getAccept(slotId: slotId, waitSec: waitSec)
                if res.status == 204 {
                    sendHTTP(fd: fd, status: 204, contentType: nil, body: Data())
                } else {
                    sendJSON(fd: fd, status: res.status, object: res.body ?? ["ok": false])
                }
                return
            }
        }

        // Relay RPC: /v1/relay/(call|result|poll|reply)
        if segs.count == 3 && segs[0] == "v1" && segs[1] == "relay" {
            switch (head.method, segs[2]) {
            case ("POST", "call"):
                guard let body = readHTTPBody(fd: fd, headers: head.headers, initialBody: head.initialBody, maxBytes: 268_435_456) else {
                    sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "invalid_content_length"])
                    return
                }
                let to = head.query["to"] ?? ""
                let reqId = head.query["req"] ?? ""
                let waitSec = Int(head.query["wait"] ?? "25") ?? 25
                let res = state.postCall(toDevice: to, reqId: reqId, envelope: body, waitSec: waitSec)
                sendHTTP(fd: fd, status: res.status, contentType: res.contentType, body: res.body)
                return
            case ("GET", "result"):
                let reqId = head.query["req"] ?? ""
                let waitSec = Int(head.query["wait"] ?? "25") ?? 25
                let res = state.waitForResult(reqId: reqId, waitSec: waitSec)
                sendHTTP(fd: fd, status: res.status, contentType: res.contentType, body: res.body)
                return
            case ("GET", "poll"):
                let device = head.query["device"] ?? ""
                let auth = head.headers["x-oddjob-poll-auth"] ?? ""
                guard OddjobCrypto.isValidDeviceId(device),
                      OJE1.verifyPollAuthHeader(auth, expectedDeviceId: device) else {
                    sendJSON(fd: fd, status: 401, object: ["ok": false, "error": "unauthorized"])
                    return
                }
                let waitSec = Int(head.query["wait"] ?? "25") ?? 25
                let res = state.poll(deviceId: device, waitSec: waitSec, clientFd: fd)
                if res.status == 200, let reqId = res.reqId, let env = res.envelope {
                    let sent = sendHTTP(fd: fd, status: 200, contentType: OJE1.contentType, body: env, extraHeaders: ["X-Oddjob-Req-Id": reqId])
                    if !sent {
                        state.requeue(deviceId: device, reqId: reqId)
                    }
                } else if res.status == 204 {
                    sendHTTP(fd: fd, status: 204, contentType: nil, body: Data())
                } else {
                    sendJSON(fd: fd, status: res.status, object: ["ok": false, "error": "poll_failed"])
                }
                return
            case ("POST", "reply"):
                guard let body = readHTTPBody(fd: fd, headers: head.headers, initialBody: head.initialBody, maxBytes: 268_435_456) else {
                    sendJSON(fd: fd, status: 400, object: ["ok": false, "error": "invalid_content_length"])
                    return
                }
                let reqId = head.query["req"] ?? ""
                let res = state.postReply(reqId: reqId, envelope: body, pollAuthHeader: head.headers["x-oddjob-poll-auth"])
                sendJSON(fd: fd, status: res.status, object: res.body)
                return
            default:
                break
            }
        }

        sendJSON(fd: fd, status: 404, object: ["ok": false, "error": "not_found"])
    }

    // MARK: Pairing Commands (`worker pair` & `target pair`)

    package static func workerPair(
        relayURL: String?,
        bindSpec: String?,
        lanURLOverrides: [String]?,
        slots: Int?,
        tags: [String]?,
        ttlSec: Int
    ) throws -> [String: Any] {
        let identity = try DeviceIdentity.loadOrCreate()
        let savedCfg = WorkerConfig.load()
        let effectiveBind = bindSpec ?? savedCfg?.bind ?? "private:47621"
        let effectiveSlots = max(1, slots ?? savedCfg?.slots ?? 2)
        let effectiveTags = tags ?? savedCfg?.tags ?? ["macos", OddjobCrypto.localArch()]
        let ttl = max(10, min(ttlSec, 600))

        let effectiveRelay: String?
        if let r = relayURL {
            let norm = TargetsRegistry.normalizeURL(r)
            effectiveRelay = (norm.isEmpty || norm.lowercased() == "none") ? nil : norm
        } else {
            effectiveRelay = savedCfg?.relay_url.map(TargetsRegistry.normalizeURL).flatMap { $0.isEmpty ? nil : $0 }
        }

        let bindDisabled = effectiveBind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "none"

        // Start a temporary local pair listener if no existing worker-serve holds the bind port
        var tempServerFd: Int32 = -1
        var boundPort: UInt16 = 47621
        var explicitHost: String? = nil

        let shouldOmitLAN = (lanURLOverrides?.count == 1 && lanURLOverrides?[0].lowercased() == "none")
        if !bindDisabled {
            let parsed = try PrivateNetworkGuard.parseBind(effectiveBind)
            explicitHost = parsed.host
            boundPort = parsed.port
            if !shouldOmitLAN {
                if let temp = try? bindIPv4Listener(host: parsed.host, port: parsed.port) {
                    tempServerFd = temp.fd
                    boundPort = temp.actualPort
                }
            }
        }
        defer {
            if tempServerFd >= 0 {
                Darwin.shutdown(tempServerFd, SHUT_RDWR)
                close(tempServerFd)
            }
        }

        var lanURLs: [String] = []
        if let overrides = lanURLOverrides {
            if !shouldOmitLAN {
                lanURLs = overrides.map(TargetsRegistry.normalizeURL).filter { !$0.isEmpty }
            }
        } else if !bindDisabled && boundPort > 0 {
            if let host = explicitHost {
                lanURLs.append("http://\(host):\(boundPort)")
            } else {
                for ip in OddjobCrypto.detectPrivateLANIPv4s() {
                    lanURLs.append("http://\(ip):\(boundPort)")
                }
                if let bonjour = OddjobCrypto.localBonjourHost() {
                    lanURLs.append("http://\(bonjour):\(boundPort)")
                }
            }
        }

        guard effectiveRelay != nil || !lanURLs.isEmpty else {
            throw WatchError("配对缺少可用连接端点：不能同时禁用局域网地址（--bind none / --lan-url none）且未配置 --relay")
        }

        let kPair = OddjobCrypto.randomBytes(16)
        let session = try PairProtocol.deriveSession(kPair: kPair)
        let offer = PairOffer(
            v: 1,
            device_id: identity.device_id,
            hostname: OddjobCrypto.localHostname(),
            platform: "darwin",
            arch: OddjobCrypto.localArch(),
            sign_pub: identity.sign_pub,
            enc_pub: identity.enc_pub,
            lan_urls: lanURLs,
            relay_url: effectiveRelay ?? "",
            slots: effectiveSlots,
            tags: effectiveTags
        )
        let sealedOffer = try PairProtocol.sealOffer(offer, slotId: session.slotId, kOffer: session.kOffer)

        let fm = FileManager.default
        try fm.createDirectory(at: pairSlotsDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let offerFile = pairSlotsDir.appendingPathComponent("\(session.slotId).offer.json")
        let acceptFile = pairSlotsDir.appendingPathComponent("\(session.slotId).accept.json")
        defer {
            try? fm.removeItem(at: offerFile)
            try? fm.removeItem(at: acceptFile)
        }

        let deadline = Date().addingTimeInterval(Double(ttl))
        let localOfferData = try JSONSerialization.data(
            withJSONObject: ["slot_id": session.slotId, "sealed_offer": sealedOffer, "expires_at": deadline.timeIntervalSince1970],
            options: [.sortedKeys]
        )
        try OddjobCrypto.writeFileAtomic0600(localOfferData, to: offerFile)

        if tempServerFd >= 0 {
            let listenFd = tempServerFd
            DispatchQueue.global(qos: .userInitiated).async {
                while true {
                    var peer = sockaddr_storage()
                    var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                    let clientFd = withUnsafeMutablePointer(to: &peer) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            Darwin.accept(listenFd, $0, &peerLen)
                        }
                    }
                    if clientFd < 0 { break }
                    let peerIP = extractIP(from: peer)
                    guard PrivateNetworkGuard.isAllowedIP(peerIP) else {
                        close(clientFd)
                        continue
                    }
                    DispatchQueue.global(qos: .userInitiated).async {
                        defer { close(clientFd) }
                        var tv = timeval(tv_sec: 15, tv_usec: 0)
                        setsockopt(clientFd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                        setsockopt(clientFd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                        guard let head = readHTTPHead(fd: clientFd) else {
                            sendJSON(fd: clientFd, status: 400, object: ["ok": false, "error": "malformed_headers"])
                            return
                        }
                        let segs = head.path.split(separator: "/").map(String.init)
                        guard segs.count == 5 && segs[0] == "v1" && segs[1] == "pair" && segs[2] == "slots" else {
                            sendJSON(fd: clientFd, status: 404, object: ["ok": false, "error": "not_found"])
                            return
                        }
                        guard let body = readHTTPBody(fd: clientFd, headers: head.headers, initialBody: head.initialBody, maxBytes: 65536) else {
                            sendJSON(fd: clientFd, status: 400, object: ["ok": false, "error": "invalid_body"])
                            return
                        }
                        handleLocalPairSlotHTTP(fd: clientFd, method: head.method, segs: segs, body: body)
                    }
                }
            }
        }

        if let relay = effectiveRelay {
            let postBody = try JSONSerialization.data(
                withJSONObject: ["sealed_offer": sealedOffer, "ttl_sec": ttl],
                options: [.sortedKeys]
            )
            let postRes = try httpRequest(
                baseURL: relay,
                path: "/v1/pair/slots/\(session.slotId)/offer",
                method: "POST",
                body: postBody,
                contentType: "application/json",
                timeoutSec: 15
            )
            guard postRes.status == 200 else {
                let msg = String(decoding: postRes.body, as: UTF8.self)
                throw WatchError("向中继发布配对槽失败（HTTP \(postRes.status)）：\(msg.prefix(200))")
            }
        }

        let pairCode = try PairProtocol.encodeToken(kPair: kPair, relayURL: effectiveRelay, lanURLs: lanURLs)
        let waitingLine: [String: Any] = [
            "status": "waiting",
            "pair_code": pairCode,
            "slot_id": session.slotId,
            "expires_in": ttl,
        ]
        let waitingData = try JSONSerialization.data(withJSONObject: waitingLine, options: [.sortedKeys, .withoutEscapingSlashes])
        FileHandle.standardOutput.write(waitingData + Data("\n".utf8))

        // Poll both local accept file and (if configured) relay accept endpoint concurrently
        final class AcceptBox: @unchecked Sendable {
            private let lock = NSLock()
            private var value: String?
            private var done = false

            func set(_ v: String) {
                lock.lock()
                if value == nil { value = v }
                lock.unlock()
            }
            func get() -> String? {
                lock.lock()
                defer { lock.unlock() }
                return value
            }
            func stop() {
                lock.lock()
                done = true
                lock.unlock()
            }
            func isStopped() -> Bool {
                lock.lock()
                defer { lock.unlock() }
                return done || value != nil
            }
        }
        let acceptBox = AcceptBox()
        defer { acceptBox.stop() }

        if let relay = effectiveRelay {
            let slotId = session.slotId
            DispatchQueue.global(qos: .userInitiated).async {
                while !acceptBox.isStopped() && Date() < deadline {
                    let rem = max(1, min(10, Int(deadline.timeIntervalSinceNow)))
                    if let res = try? httpRequest(
                        baseURL: relay,
                        path: "/v1/pair/slots/\(slotId)/accept?wait=\(rem)",
                        method: "GET",
                        timeoutSec: TimeInterval(rem + 10)
                    ), res.status == 200,
                       let obj = (try? JSONSerialization.jsonObject(with: res.body)) as? [String: Any],
                       let sealed = obj["sealed_accept"] as? String, !sealed.isEmpty {
                        acceptBox.set(sealed)
                        break
                    } else if !acceptBox.isStopped() {
                        Thread.sleep(forTimeInterval: 0.25)
                    }
                }
            }
        }

        var sealedAccept: String?
        while Date() < deadline {
            if let fromRelay = acceptBox.get() {
                sealedAccept = fromRelay
                break
            }
            if fm.fileExists(atPath: acceptFile.path),
               let data = try? Data(contentsOf: acceptFile),
               let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let sa = obj["sealed_accept"] as? String, !sa.isEmpty {
                sealedAccept = sa
                break
            }
            Thread.sleep(forTimeInterval: 0.1)
        }

        guard let finalSealedAccept = sealedAccept else {
            throw WatchError("配对超时（\(ttl)s），请重新生成配对码")
        }

        let accept = try PairProtocol.openAccept(
            finalSealedAccept,
            slotId: session.slotId,
            expectedWorkerDeviceId: identity.device_id,
            kAccept: session.kAccept
        )
        let peer = AuthorizedPeer(
            device_id: accept.device_id,
            name: accept.hostname,
            platform: accept.platform,
            arch: accept.arch,
            sign_pub: accept.sign_pub,
            enc_pub: accept.enc_pub,
            paired_at: Int64(Date().timeIntervalSince1970)
        )
        try AuthorizedPeersStore.upsert(peer)

        return [
            "status": "paired",
            "peer_device_id": peer.device_id,
            "peer_name": peer.name,
            "platform": peer.platform,
            "arch": peer.arch,
        ]
    }

    package static func targetPair(
        pairCode: String,
        alias: String,
        slotsOverride: Int?,
        tagsOverride: [String]?
    ) throws -> [String: Any] {
        let trimmedAlias = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedAlias.isEmpty,
              trimmedAlias.wholeMatch(of: /[A-Za-z0-9._-]{1,80}/) != nil,
              !trimmedAlias.lowercased().hasPrefix("tag:") else {
            throw WatchError("无效的节点别名 --name：\(alias)")
        }

        let identity = try DeviceIdentity.loadOrCreate()
        let token = try PairProtocol.decodeToken(pairCode)
        let session = try PairProtocol.deriveSession(kPair: token.kPair)

        var candidates: [(url: String, timeout: TimeInterval)] = token.lanURLs.map { ($0, 2.0) }
        if let relay = token.relayURL, !relay.isEmpty {
            candidates.append((relay, 15.0))
        }
        guard !candidates.isEmpty else {
            throw WatchError("配对码中既无局域网地址也无中继地址")
        }

        var matchedOffer: PairOffer?
        var answeringEndpoint: String?
        var lastError: Error?

        for candidate in candidates {
            do {
                let res = try httpRequest(
                    baseURL: candidate.url,
                    path: "/v1/pair/slots/\(session.slotId)/offer",
                    method: "GET",
                    timeoutSec: candidate.timeout
                )
                guard res.status == 200,
                      let obj = (try? JSONSerialization.jsonObject(with: res.body)) as? [String: Any],
                      let sealedOffer = obj["sealed_offer"] as? String else {
                    lastError = WatchError("端点 \(candidate.url) 返回 HTTP \(res.status)")
                    continue
                }
                let offer = try PairProtocol.openOffer(sealedOffer, slotId: session.slotId, kOffer: session.kOffer)
                matchedOffer = offer
                answeringEndpoint = candidate.url
                break
            } catch {
                lastError = error
            }
        }

        guard let offer = matchedOffer, let endpoint = answeringEndpoint else {
            throw lastError ?? WatchError("无法拉取配对 offer（配对码可能已过期或网络不可达）")
        }

        let sig = try PairProtocol.signAccept(identity: identity, slotId: session.slotId, workerDeviceId: offer.device_id)
        let accept = PairAccept(
            v: 1,
            device_id: identity.device_id,
            hostname: OddjobCrypto.localHostname(),
            platform: "darwin",
            arch: OddjobCrypto.localArch(),
            sign_pub: identity.sign_pub,
            enc_pub: identity.enc_pub,
            sig: sig
        )
        let sealedAccept = try PairProtocol.sealAccept(accept, slotId: session.slotId, kAccept: session.kAccept)
        let postBody = try JSONSerialization.data(withJSONObject: ["sealed_accept": sealedAccept], options: [.sortedKeys])
        let acceptRes = try httpRequest(
            baseURL: endpoint,
            path: "/v1/pair/slots/\(session.slotId)/accept",
            method: "POST",
            body: postBody,
            contentType: "application/json",
            timeoutSec: 15
        )
        guard acceptRes.status == 200 else {
            let msg = String(decoding: acceptRes.body, as: UTF8.self)
            throw WatchError("提交配对 accept 失败（HTTP \(acceptRes.status)）：\(msg.prefix(200))")
        }

        let finalLanURLs = offer.lan_urls.isEmpty ? token.lanURLs : offer.lan_urls.map(TargetsRegistry.normalizeURL).filter { !$0.isEmpty }
        let finalRelay = (!offer.relay_url.isEmpty ? TargetsRegistry.normalizeURL(offer.relay_url) : token.relayURL)
        let finalSlots = max(1, slotsOverride ?? offer.slots)
        let finalTags = tagsOverride ?? (offer.tags.isEmpty ? [offer.platform, offer.arch].filter { !$0.isEmpty } : offer.tags)

        let entry = TargetEntry(
            url: nil,
            fallback_url: nil,
            token_file: nil,
            slots: finalSlots,
            tags: finalTags,
            lan_urls: finalLanURLs,
            relay_url: finalRelay,
            device_id: offer.device_id,
            sign_pub: offer.sign_pub,
            enc_pub: offer.enc_pub
        )
        try TargetsRegistry.upsert(name: trimmedAlias, entry: entry)

        var receipt: [String: Any] = [
            "status": "paired",
            "name": trimmedAlias,
            "device_id": offer.device_id,
            "hostname": offer.hostname,
            "platform": offer.platform,
            "arch": offer.arch,
            "lan_urls": finalLanURLs,
            "slots": finalSlots,
            "tags": finalTags,
            "via": endpoint,
        ]
        if let finalRelay { receipt["relay_url"] = finalRelay }
        return receipt
    }

    // MARK: macOS LaunchAgent Management (`worker install|status|uninstall`)

    private static let workerLaunchAgentLabel = "dev.openadam.oddjob.worker"

    private static var workerPlistURL: URL {
        AgentJob.home
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
            .appendingPathComponent("\(workerLaunchAgentLabel).plist")
    }

    package static func workerInstall(
        bindSpec: String?,
        relayURL: String?,
        slots: Int?,
        tags: [String]?,
        rootPath: String?
    ) throws -> [String: Any] {
        guard let cliPath = Bundle.main.executableURL?.resolvingSymlinksInPath().path else {
            throw WatchError("无法定位 oddjob 可执行文件")
        }
        let identity = try DeviceIdentity.loadOrCreate()
        let effectiveBind = bindSpec ?? "private:47621"
        if effectiveBind.lowercased() != "none" {
            _ = try PrivateNetworkGuard.parseBind(effectiveBind)
        }
        let effectiveRelay = relayURL.map(TargetsRegistry.normalizeURL).flatMap { ($0.isEmpty || $0.lowercased() == "none") ? nil : $0 }
        let effectiveSlots = max(1, slots ?? 2)
        let effectiveTags = tags ?? ["macos", OddjobCrypto.localArch()]

        let cfg = WorkerConfig(bind: effectiveBind, relay_url: effectiveRelay, slots: effectiveSlots, tags: effectiveTags)
        try cfg.save()

        var programArgs = ["/usr/bin/caffeinate", "-i", cliPath, "worker-serve", "--bind", effectiveBind, "--slots", "\(effectiveSlots)"]
        if let relay = effectiveRelay {
            programArgs += ["--relay", relay]
        }
        if let rootPath, !rootPath.isEmpty {
            programArgs += ["--root", (rootPath as NSString).expandingTildeInPath]
        }

        let fm = FileManager.default
        try fm.createDirectory(at: AgentJob.root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let plistURL = workerPlistURL
        try fm.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)

        let homePath = AgentJob.home.path
        var envVars: [String: String] = [
            "HOME": homePath,
            "PATH": "/opt/homebrew/bin:\(homePath)/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        ]
        if let customHome = ProcessInfo.processInfo.environment["ODDJOB_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !customHome.isEmpty {
            envVars["ODDJOB_HOME"] = AgentJob.root.path
        }
        let plistDict: [String: Any] = [
            "Label": workerLaunchAgentLabel,
            "ProgramArguments": programArgs,
            "RunAtLoad": true,
            "KeepAlive": true,
            "StandardOutPath": AgentJob.root.appendingPathComponent("worker-daemon.stdout.log").path,
            "StandardErrorPath": AgentJob.root.appendingPathComponent("worker-daemon.stderr.log").path,
            "EnvironmentVariables": envVars,
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
        try plistData.write(to: plistURL, options: .atomic)

        let uid = getuid()
        _ = OddjobCollector.runCommand(executable: "/bin/launchctl", args: ["bootout", "gui/\(uid)", plistURL.path], cwd: nil, timeout: 10)
        let bootRes = OddjobCollector.runCommand(executable: "/bin/launchctl", args: ["bootstrap", "gui/\(uid)", plistURL.path], cwd: nil, timeout: 10)
        let loaded = (bootRes.exitCode == 0)

        return [
            "status": "installed",
            "label": workerLaunchAgentLabel,
            "plist": plistURL.path,
            "loaded": loaded,
            "bind": effectiveBind,
            "relay_url": effectiveRelay ?? "",
            "slots": effectiveSlots,
            "tags": effectiveTags,
            "device_id": identity.device_id,
        ]
    }

    package static func workerStatus() throws -> [String: Any] {
        let plistURL = workerPlistURL
        let installed = FileManager.default.fileExists(atPath: plistURL.path)
        let uid = getuid()
        let printRes = OddjobCollector.runCommand(
            executable: "/bin/launchctl",
            args: ["print", "gui/\(uid)/\(workerLaunchAgentLabel)"],
            cwd: nil,
            timeout: 5
        )
        let running = printRes.exitCode == 0 && printRes.stdout.contains("state = running")
        var pid: Int? = nil
        if let regex = try? NSRegularExpression(pattern: #"\bpid\s*=\s*(\d+)"#),
           let m = regex.firstMatch(in: printRes.stdout, range: NSRange(printRes.stdout.startIndex..., in: printRes.stdout)),
           let r = Range(m.range(at: 1), in: printRes.stdout) {
            pid = Int(printRes.stdout[r])
        }
        let cfg = WorkerConfig.load()
        let identity = try? DeviceIdentity.loadOrCreate()
        let peers = (try? AuthorizedPeersStore.loadAll()) ?? [:]

        var out: [String: Any] = [
            "label": workerLaunchAgentLabel,
            "plist": plistURL.path,
            "installed": installed,
            "running": running,
            "authorized_peers": peers.count,
        ]
        if let pid { out["pid"] = pid }
        if let did = identity?.device_id { out["device_id"] = did }
        if let bind = cfg?.bind { out["bind"] = bind }
        if let relay = cfg?.relay_url { out["relay_url"] = relay }
        if let slots = cfg?.slots { out["slots"] = slots }
        return out
    }

    package static func workerUninstall() throws -> [String: Any] {
        let plistURL = workerPlistURL
        let uid = getuid()
        _ = OddjobCollector.runCommand(executable: "/bin/launchctl", args: ["bootout", "gui/\(uid)", plistURL.path], cwd: nil, timeout: 10)
        if FileManager.default.fileExists(atPath: plistURL.path) {
            try FileManager.default.removeItem(at: plistURL)
        }
        return [
            "status": "uninstalled",
            "label": workerLaunchAgentLabel,
            "plist": plistURL.path,
        ]
    }

    // MARK: macOS Blind Relay LaunchAgent & Cloudflare Export (`relay install|status|uninstall|export-cloudflare`)

    private static let relayLaunchAgentLabel = "dev.openadam.oddjob.relay"

    private static var relayPlistURL: URL {
        AgentJob.home
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
            .appendingPathComponent("\(relayLaunchAgentLabel).plist")
    }

    package static func relayInstall(bindSpec: String?, tunnel: String?) throws -> [String: Any] {
        guard let cliPath = Bundle.main.executableURL?.resolvingSymlinksInPath().path else {
            throw WatchError("无法定位 oddjob 可执行文件")
        }
        let effectiveBind = bindSpec ?? "127.0.0.1:47622"
        _ = try PrivateNetworkGuard.parsePublicBind(effectiveBind)
        let normalizedTunnel = tunnel?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveTunnel: String? = (normalizedTunnel?.isEmpty == false && normalizedTunnel != "none") ? normalizedTunnel : nil
        if let effectiveTunnel {
            guard effectiveTunnel == "cloudflared" else {
                throw WatchError("不支持的 --tunnel 类型：\(effectiveTunnel)（当前仅支持 cloudflared）")
            }
            guard resolveCloudflaredPath() != nil else {
                throw WatchError("未找到 cloudflared，请先执行 brew install cloudflared 后重试")
            }
        }

        var programArgs = ["/usr/bin/caffeinate", "-i", cliPath, "relay-serve", "--bind", effectiveBind]
        if let effectiveTunnel {
            programArgs += ["--tunnel", effectiveTunnel]
        }

        let fm = FileManager.default
        try fm.createDirectory(at: AgentJob.root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? fm.removeItem(at: relayStateFileURL)
        let plistURL = relayPlistURL
        try fm.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)

        let homePath = AgentJob.home.path
        var envVars: [String: String] = [
            "HOME": homePath,
            "PATH": "/opt/homebrew/bin:\(homePath)/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        ]
        if let customHome = ProcessInfo.processInfo.environment["ODDJOB_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !customHome.isEmpty {
            envVars["ODDJOB_HOME"] = AgentJob.root.path
        }
        let plistDict: [String: Any] = [
            "Label": relayLaunchAgentLabel,
            "ProgramArguments": programArgs,
            "RunAtLoad": true,
            "KeepAlive": true,
            "StandardOutPath": AgentJob.root.appendingPathComponent("relay-daemon.stdout.log").path,
            "StandardErrorPath": AgentJob.root.appendingPathComponent("relay-daemon.stderr.log").path,
            "EnvironmentVariables": envVars,
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
        try plistData.write(to: plistURL, options: .atomic)

        let uid = getuid()
        _ = OddjobCollector.runCommand(executable: "/bin/launchctl", args: ["bootout", "gui/\(uid)", plistURL.path], cwd: nil, timeout: 10)
        let bootRes = OddjobCollector.runCommand(executable: "/bin/launchctl", args: ["bootstrap", "gui/\(uid)", plistURL.path], cwd: nil, timeout: 10)
        let loaded = (bootRes.exitCode == 0)

        var publicURL = ""
        var healthOK = false
        if loaded, let effectiveTunnel, effectiveTunnel == "cloudflared" {
            let deadline = Date().addingTimeInterval(30.0)
            while Date() < deadline {
                if let st = readRelayState(),
                   let candidate = st["public_url"] as? String,
                   candidate.hasPrefix("https://") {
                    publicURL = candidate
                    if let resp = try? httpRequest(baseURL: candidate, path: "/v1/relay/health", method: "GET", timeoutSec: 4.0),
                       resp.status == 200 {
                        healthOK = true
                        break
                    }
                }
                Thread.sleep(forTimeInterval: 1.0)
            }
        }

        var out: [String: Any] = [
            "status": "installed",
            "label": relayLaunchAgentLabel,
            "plist": plistURL.path,
            "loaded": loaded,
            "running": loaded,
            "bind": effectiveBind,
            "tunnel": effectiveTunnel ?? "",
            "public_url": publicURL,
        ]
        if effectiveTunnel != nil {
            out["health_ok"] = healthOK
        }
        return out
    }

    package static func relayStatus() throws -> [String: Any] {
        let plistURL = relayPlistURL
        let installed = FileManager.default.fileExists(atPath: plistURL.path)
        let uid = getuid()
        let printRes = OddjobCollector.runCommand(
            executable: "/bin/launchctl",
            args: ["print", "gui/\(uid)/\(relayLaunchAgentLabel)"],
            cwd: nil,
            timeout: 5
        )
        let running = printRes.exitCode == 0 && printRes.stdout.contains("state = running")
        var pid: Int? = nil
        if let regex = try? NSRegularExpression(pattern: #"\bpid\s*=\s*(\d+)"#),
           let m = regex.firstMatch(in: printRes.stdout, range: NSRange(printRes.stdout.startIndex..., in: printRes.stdout)),
           let r = Range(m.range(at: 1), in: printRes.stdout) {
            pid = Int(printRes.stdout[r])
        }
        let state = running ? readRelayState() : nil
        var out: [String: Any] = [
            "label": relayLaunchAgentLabel,
            "plist": plistURL.path,
            "installed": installed,
            "running": running,
            "bind": (state?["bind"] as? String) ?? "",
            "tunnel": (state?["tunnel"] as? String) ?? "",
            "public_url": (state?["public_url"] as? String) ?? "",
        ]
        if let pid { out["pid"] = pid }
        return out
    }

    package static func relayUninstall() throws -> [String: Any] {
        let plistURL = relayPlistURL
        let uid = getuid()
        _ = OddjobCollector.runCommand(executable: "/bin/launchctl", args: ["bootout", "gui/\(uid)", plistURL.path], cwd: nil, timeout: 10)
        if FileManager.default.fileExists(atPath: plistURL.path) {
            try FileManager.default.removeItem(at: plistURL)
        }
        try? FileManager.default.removeItem(at: relayStateFileURL)
        return [
            "status": "uninstalled",
            "label": relayLaunchAgentLabel,
            "plist": plistURL.path,
        ]
    }

    package static func relayExportCloudflare(dirPath: String, workerName: String?) throws -> [String: Any] {
        let rawName = (workerName ?? "oddjob-relay").trimmingCharacters(in: .whitespacesAndNewlines)
        let safeName = rawName.isEmpty ? "oddjob-relay" : rawName
        let dirURL = URL(fileURLWithPath: (dirPath as NSString).expandingTildeInPath, isDirectory: true)
        let srcURL = dirURL.appendingPathComponent("src", isDirectory: true)
        try FileManager.default.createDirectory(at: srcURL, withIntermediateDirectories: true)

        let pkgJSON = """
        {
          "name": "\(safeName)",
          "version": "1.0.0",
          "private": true,
          "type": "module",
          "scripts": {
            "deploy": "wrangler deploy"
          }
        }
        """

        let wranglerTOML = """
        name = "\(safeName)"
        main = "src/index.mjs"
        compatibility_date = "2026-01-01"

        [[durable_objects.bindings]]
        name = "RELAY"
        class_name = "OddjobRelayDO"

        [[migrations]]
        tag = "v1"
        new_sqlite_classes = ["OddjobRelayDO"]
        """

        let workerJS = cloudflareRelayWorkerSource()

        try (pkgJSON + "\n").write(to: dirURL.appendingPathComponent("package.json"), atomically: true, encoding: .utf8)
        try (wranglerTOML + "\n").write(to: dirURL.appendingPathComponent("wrangler.toml"), atomically: true, encoding: .utf8)
        try workerJS.write(to: srcURL.appendingPathComponent("index.mjs"), atomically: true, encoding: .utf8)

        return [
            "status": "exported",
            "dir": dirURL.path,
            "worker_name": safeName,
            "files": ["package.json", "wrangler.toml", "src/index.mjs"],
            "deploy_hint": "cd \"\(dirURL.path)\" && npx --yes wrangler deploy",
        ]
    }

    private static func cloudflareRelayWorkerSource() -> String {
        return #"""
        // Oddjob Blind E2EE Relay (Cloudflare Workers Free Tier + SQLite Durable Object)
        // Sees only OJE1 authenticated ciphertext and Ed25519 self-certifying poll headers.
        const MAX_BODY_BYTES = 32 * 1024 * 1024;
        const MAX_PAIR_BYTES = 16 * 1024;
        const MAX_PAIR_SLOTS = 1024;
        const OJE1_MIN_LEN = 4 + 16 + 16 + 32 + 12 + 16;

        function jsonResp(status, obj) {
          return new Response(JSON.stringify(obj), {
            status,
            headers: { 'content-type': 'application/json; charset=utf-8' },
          });
        }

        function validHex(s, len) {
          return typeof s === 'string' && s.length === len && /^[0-9a-f]+$/.test(s);
        }

        function toHex(bytes) {
          let out = '';
          for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
          return out;
        }

        function fromB64Url(str) {
          const pad = (4 - (str.length % 4)) % 4;
          const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
          const bin = atob(b64);
          const out = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
          return out;
        }

        async function verifyPollAuth(device, headerVal) {
          if (!validHex(device, 32) || typeof headerVal !== 'string') return false;
          const parts = headerVal.trim().split('.');
          if (parts.length !== 3) return false;
          const [signPubStr, tsStr, sigStr] = parts;
          if (!/^\d+$/.test(tsStr)) return false;
          const ts = Number(tsStr);
          const nowSec = Math.floor(Date.now() / 1000);
          if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > 300) return false;
          let pubBytes, sigBytes;
          try {
            pubBytes = fromB64Url(signPubStr);
            sigBytes = fromB64Url(sigStr);
          } catch {
            return false;
          }
          if (pubBytes.length !== 32 || sigBytes.length !== 64) return false;
          const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', pubBytes));
          if (toHex(hash.subarray(0, 16)) !== device) return false;
          try {
            const key = await crypto.subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, false, ['verify']);
            const msg = new TextEncoder().encode(`oddjob-relay-poll-v1:${device}:${tsStr}`);
            return await crypto.subtle.verify({ name: 'Ed25519' }, key, sigBytes, msg);
          } catch {
            return false;
          }
        }

        export class OddjobRelayDO {
          constructor(state, env) {
            this.state = state;
            this.env = env;
            this.pairSlots = new Map();
            this.deviceQueues = new Map();
            this.pollWaiters = new Map();
            this.results = new Map();
          }

          sweep() {
            const now = Date.now();
            for (const [id, slot] of this.pairSlots) {
              if (slot.expiresAt <= now) {
                for (const w of slot.waiters) w(null);
                slot.waiters.clear();
                this.pairSlots.delete(id);
              }
            }
            for (const [dev, q] of this.deviceQueues) {
              const fresh = q.filter((x) => x.expiresAt > now);
              if (fresh.length === 0) this.deviceQueues.delete(dev);
              else this.deviceQueues.set(dev, fresh);
            }
            for (const [reqId, entry] of this.results) {
              if (entry.expiresAt <= now) {
                for (const w of entry.waiters) w(null);
                entry.waiters.clear();
                this.results.delete(reqId);
              }
            }
          }

          async fetch(request) {
            const url = new URL(request.url);
            const method = request.method.toUpperCase();
            const pathname = url.pathname;
            this.sweep();

            if (method === 'GET' && (pathname === '/v1/relay/health' || pathname === '/health')) {
              return jsonResp(200, { ok: true, protocol: 1, service: 'oddjob-blind-relay' });
            }

            const pairMatch = pathname.match(/^\/v1\/pair\/slots\/([0-9a-f]{24})\/(offer|accept)$/);
            if (pairMatch) {
              const slotId = pairMatch[1];
              const kind = pairMatch[2];
              const now = Date.now();
              if (kind === 'offer' && method === 'POST') {
                const buf = new Uint8Array(await request.arrayBuffer());
                if (buf.byteLength > MAX_PAIR_BYTES) return jsonResp(413, { ok: false, error: 'payload too large' });
                let payload;
                try { payload = JSON.parse(new TextDecoder().decode(buf)); } catch { return jsonResp(400, { ok: false, error: 'invalid JSON' }); }
                if (!payload || typeof payload.sealed_offer !== 'string' || !payload.sealed_offer) {
                  return jsonResp(400, { ok: false, error: 'missing sealed_offer' });
                }
                if (!this.pairSlots.has(slotId) && this.pairSlots.size >= MAX_PAIR_SLOTS) {
                  return jsonResp(429, { ok: false, error: 'pairing slot capacity reached' });
                }
                const ttlSec = Math.max(10, Math.min(900, Number(payload.ttl_sec) || 300));
                this.pairSlots.set(slotId, { sealed_offer: payload.sealed_offer, sealed_accept: null, expiresAt: now + ttlSec * 1000, waiters: new Set() });
                return jsonResp(200, { ok: true, slot_id: slotId, expires_in: ttlSec });
              }
              if (kind === 'offer' && method === 'GET') {
                const slot = this.pairSlots.get(slotId);
                if (!slot || slot.expiresAt <= now) return jsonResp(404, { ok: false, error: 'slot not found' });
                return jsonResp(200, { ok: true, slot_id: slotId, sealed_offer: slot.sealed_offer });
              }
              if (kind === 'accept' && method === 'POST') {
                const buf = new Uint8Array(await request.arrayBuffer());
                if (buf.byteLength > MAX_PAIR_BYTES) return jsonResp(413, { ok: false, error: 'payload too large' });
                let payload;
                try { payload = JSON.parse(new TextDecoder().decode(buf)); } catch { return jsonResp(400, { ok: false, error: 'invalid JSON' }); }
                if (!payload || typeof payload.sealed_accept !== 'string' || !payload.sealed_accept) {
                  return jsonResp(400, { ok: false, error: 'missing sealed_accept' });
                }
                const slot = this.pairSlots.get(slotId);
                if (!slot || slot.expiresAt <= now) return jsonResp(404, { ok: false, error: 'slot not found' });
                if (slot.sealed_accept) return jsonResp(409, { ok: false, error: 'slot already accepted' });
                slot.sealed_accept = payload.sealed_accept;
                for (const w of slot.waiters) w(slot.sealed_accept);
                slot.waiters.clear();
                return jsonResp(200, { ok: true, slot_id: slotId });
              }
              if (kind === 'accept' && method === 'GET') {
                const slot = this.pairSlots.get(slotId);
                if (!slot || slot.expiresAt <= now) return jsonResp(404, { ok: false, error: 'slot not found' });
                if (slot.sealed_accept) return jsonResp(200, { ok: true, slot_id: slotId, sealed_accept: slot.sealed_accept });
                const waitSec = Math.max(0, Math.min(25, Number(url.searchParams.get('wait')) || 0));
                if (waitSec <= 0) return jsonResp(202, { ok: true, pending: true });
                const accepted = await new Promise((resolve) => {
                  const finish = (val) => { clearTimeout(t); slot.waiters.delete(finish); resolve(val); };
                  const t = setTimeout(() => finish(null), waitSec * 1000);
                  slot.waiters.add(finish);
                });
                if (accepted) return jsonResp(200, { ok: true, slot_id: slotId, sealed_accept: accepted });
                return jsonResp(202, { ok: true, pending: true });
              }
            }

            if (method === 'POST' && pathname === '/v1/relay/call') {
              const to = url.searchParams.get('to') || '';
              const reqId = url.searchParams.get('req') || '';
              const waitSec = Math.max(0, Math.min(25, Number(url.searchParams.get('wait')) || 0));
              if (!validHex(to, 32) || !validHex(reqId, 32)) return jsonResp(400, { ok: false, error: 'invalid to or req' });
              const body = new Uint8Array(await request.arrayBuffer());
              if (body.byteLength > MAX_BODY_BYTES) return jsonResp(413, { ok: false, error: 'payload too large' });
              if (
                body.byteLength < OJE1_MIN_LEN ||
                body[0] !== 0x4f || body[1] !== 0x4a || body[2] !== 0x45 || body[3] !== 0x31 ||
                toHex(body.subarray(20, 36)) !== to
              ) {
                return jsonResp(400, { ok: false, error: 'invalid OJE1 envelope' });
              }
              const now = Date.now();
              const entry = { reply: null, expiresAt: now + 240_000, waiters: new Set() };
              this.results.set(reqId, entry);
              const pollers = this.pollWaiters.get(to);
              let delivered = false;
              if (pollers && pollers.length > 0) {
                while (pollers.length > 0) {
                  const p = pollers.shift();
                  if (p.deliver({ reqId, payload: body })) { delivered = true; break; }
                }
                if (pollers.length === 0) this.pollWaiters.delete(to);
              }
              if (!delivered) {
                const q = this.deviceQueues.get(to) || [];
                q.push({ reqId, payload: body, expiresAt: now + 240_000 });
                this.deviceQueues.set(to, q);
              }
              if (entry.reply) {
                const r = entry.reply;
                this.results.delete(reqId);
                return new Response(r, { status: 200, headers: { 'content-type': 'application/x-oddjob-e2ee' } });
              }
              if (waitSec <= 0) return jsonResp(202, { ok: true, pending: true, req: reqId });
              const replyBuf = await new Promise((resolve) => {
                const finish = (val) => { clearTimeout(t); entry.waiters.delete(finish); resolve(val); };
                const t = setTimeout(() => finish(null), waitSec * 1000);
                entry.waiters.add(finish);
              });
              if (replyBuf) {
                this.results.delete(reqId);
                return new Response(replyBuf, { status: 200, headers: { 'content-type': 'application/x-oddjob-e2ee' } });
              }
              return jsonResp(202, { ok: true, pending: true, req: reqId });
            }

            if (method === 'GET' && pathname === '/v1/relay/result') {
              const reqId = url.searchParams.get('req') || '';
              const waitSec = Math.max(0, Math.min(25, Number(url.searchParams.get('wait')) || 0));
              if (!validHex(reqId, 32)) return jsonResp(400, { ok: false, error: 'invalid req' });
              const entry = this.results.get(reqId);
              if (!entry || entry.expiresAt <= Date.now()) {
                this.results.delete(reqId);
                return jsonResp(404, { ok: false, error: 'request not found' });
              }
              if (entry.reply) {
                const r = entry.reply;
                this.results.delete(reqId);
                return new Response(r, { status: 200, headers: { 'content-type': 'application/x-oddjob-e2ee' } });
              }
              if (waitSec <= 0) return jsonResp(202, { ok: true, pending: true });
              const replyBuf = await new Promise((resolve) => {
                const finish = (val) => { clearTimeout(t); entry.waiters.delete(finish); resolve(val); };
                const t = setTimeout(() => finish(null), waitSec * 1000);
                entry.waiters.add(finish);
              });
              if (replyBuf) {
                this.results.delete(reqId);
                return new Response(replyBuf, { status: 200, headers: { 'content-type': 'application/x-oddjob-e2ee' } });
              }
              return jsonResp(202, { ok: true, pending: true });
            }

            if (method === 'GET' && pathname === '/v1/relay/poll') {
              const device = url.searchParams.get('device') || '';
              const waitSec = Math.max(0, Math.min(25, Number(url.searchParams.get('wait')) || 0));
              const ok = await verifyPollAuth(device, request.headers.get('x-oddjob-poll-auth') || '');
              if (!ok) return jsonResp(401, { ok: false, error: 'invalid poll auth' });
              const q = this.deviceQueues.get(device);
              const now = Date.now();
              if (q && q.length > 0) {
                while (q.length > 0) {
                  const item = q.shift();
                  if (item.expiresAt > now) {
                    if (q.length === 0) this.deviceQueues.delete(device);
                    return new Response(item.payload, {
                      status: 200,
                      headers: { 'content-type': 'application/x-oddjob-e2ee', 'x-oddjob-req-id': item.reqId },
                    });
                  }
                }
                this.deviceQueues.delete(device);
              }
              if (waitSec <= 0) return new Response(null, { status: 204 });
              const item = await new Promise((resolve) => {
                let done = false;
                const waiter = {
                  deliver(val) {
                    if (done) return false;
                    done = true;
                    clearTimeout(t);
                    remove();
                    resolve(val);
                    return true;
                  },
                };
                const remove = () => {
                  const list = this.pollWaiters.get(device);
                  if (!list) return;
                  const idx = list.indexOf(waiter);
                  if (idx !== -1) list.splice(idx, 1);
                  if (list.length === 0) this.pollWaiters.delete(device);
                };
                const t = setTimeout(() => {
                  if (done) return;
                  done = true;
                  remove();
                  resolve(null);
                }, waitSec * 1000);
                const list = this.pollWaiters.get(device) || [];
                list.push(waiter);
                this.pollWaiters.set(device, list);
              });
              if (item) {
                return new Response(item.payload, {
                  status: 200,
                  headers: { 'content-type': 'application/x-oddjob-e2ee', 'x-oddjob-req-id': item.reqId },
                });
              }
              return new Response(null, { status: 204 });
            }

            if (method === 'POST' && pathname === '/v1/relay/reply') {
              const reqId = url.searchParams.get('req') || '';
              if (!validHex(reqId, 32)) return jsonResp(400, { ok: false, error: 'invalid req' });
              const body = new Uint8Array(await request.arrayBuffer());
              if (body.byteLength > MAX_BODY_BYTES) return jsonResp(413, { ok: false, error: 'payload too large' });
              if (body.byteLength < OJE1_MIN_LEN || body[0] !== 0x4f || body[1] !== 0x4a || body[2] !== 0x45 || body[3] !== 0x31) {
                return jsonResp(400, { ok: false, error: 'invalid OJE1 reply' });
              }
              const now = Date.now();
              let entry = this.results.get(reqId);
              if (!entry) {
                entry = { reply: body, expiresAt: now + 240_000, waiters: new Set() };
                this.results.set(reqId, entry);
              } else {
                entry.reply = body;
                entry.expiresAt = now + 240_000;
                if (entry.waiters.size > 0) {
                  const first = entry.waiters.values().next().value;
                  first(body);
                }
              }
              return jsonResp(200, { ok: true, req: reqId });
            }

            return jsonResp(404, { ok: false, error: 'not found' });
          }
        }

        export default {
          async fetch(request, env) {
            const id = env.RELAY.idFromName('global');
            return env.RELAY.get(id).fetch(request);
          },
        };
        """# + "\n"
    }

    // MARK: SSH Stdio RPC (`oddjob remote-rpc <op>`)

    package static func handleStdioRPC(op: String, rootPath: String? = nil) throws -> [String: Any] {
        let rootURL = rootPath.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath, isDirectory: true) }
            ?? AgentJob.root.appendingPathComponent("worker", isDirectory: true)
        let identity = try? DeviceIdentity.loadOrCreate()
        let engine = try WorkerEngine(root: rootURL, slots: 2, deviceId: identity?.device_id ?? "")
        let raw = FileHandle.standardInput.readDataToEndOfFile()
        let req = raw.isEmpty ? [:] : ((try JSONSerialization.jsonObject(with: raw) as? [String: Any]) ?? [:])

        switch op {
        case "ping":
            return engine.handlePing()
        case "has-commit":
            return try engine.handleHasCommit(repoKey: (req["repo_key"] as? String) ?? "", sha: (req["sha"] as? String) ?? "")
        case "upload-bundle":
            guard let b64 = req["raw_base64"] as? String, let data = Data(base64Encoded: b64) else {
                throw WatchError("缺少 bundle 数据")
            }
            return try engine.handleUploadBundle(repoKey: (req["repo_key"] as? String) ?? "", bundleData: data)
        case "submit":
            let res = try engine.handleSubmit(spec: req)
            guard res.status == 200 else {
                throw WatchError((res.body["error"] as? String) ?? "submit failed (\(res.status))")
            }
            return res.body
        case "status":
            let res = try engine.handleStatus(jobId: (req["job_id"] as? String) ?? "", waitSec: (req["wait"] as? Int) ?? 0)
            if res.status == 404 {
                var out = res.body
                out["status"] = 404
                return out
            }
            guard res.status == 200 else {
                throw WatchError((res.body["error"] as? String) ?? "status failed (\(res.status))")
            }
            return res.body
        case "cancel":
            return engine.handleCancel(jobId: (req["job_id"] as? String) ?? "").body
        case "fetch":
            let res = engine.handleArtifact(jobId: (req["job_id"] as? String) ?? "", name: (req["name"] as? String) ?? "")
            guard res.status == 200, let data = res.data else {
                throw WatchError("产物不存在")
            }
            return ["ok": true, "status": 200, "sha256": res.sha256 ?? "", "raw_base64": data.base64EncodedString()]
        case "delete":
            return engine.handleDelete(jobId: (req["job_id"] as? String) ?? "").body
        default:
            throw WatchError("未知 remote-rpc 操作：\(op)")
        }
    }
}
