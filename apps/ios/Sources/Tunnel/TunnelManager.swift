import Foundation
import os

/// A gateway paired through the iroh tunnel.
struct TunnelServer: Codable, Equatable {
    let id: String
    let name: String
    let scheme: String
    let caDer: String?

    enum CodingKeys: String, CodingKey {
        case id, name, scheme
        case caDer = "ca_der"
    }
}

enum TunnelError: LocalizedError {
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .failed(let message): return message
        }
    }
}

/// Swift side of the peer-to-peer tunnel (crates/iroh-tunnel-ffi).
///
/// The tunnel exposes a paired gateway on a loopback port, so the rest of the
/// app keeps using plain `https://127.0.0.1:<port>` URLs.
actor TunnelManager {
    static let shared = TunnelManager()

    private let logger = Logger(subsystem: "org.moltis.ios", category: "tunnel")
    private var started = false

    private static var dataDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("tunnel", isDirectory: true)
    }

    /// Pairs with the gateway whose QR code was scanned. Returns the API key
    /// the gateway issued to this device, when it issues one.
    func pair(code: String, deviceName: String) throws -> (server: TunnelServer, accessKey: String?) {
        try start()
        let reply = try Self.call { moltis_tunnel_pair(code, deviceName) }
        guard let server = reply["server"],
              let data = try? JSONSerialization.data(withJSONObject: server),
              let decoded = try? JSONDecoder().decode(TunnelServer.self, from: data) else {
            throw TunnelError.failed("The gateway sent an unreadable pairing answer.")
        }
        TunnelTrust.shared.register(server: decoded)
        return (decoded, reply["access_key"] as? String)
    }

    /// Starts (or reuses) the loopback port of a paired gateway.
    func forward(serverID: String, preferredPort: Int?) throws -> Int {
        try start()
        let port = UInt16(clamping: preferredPort ?? 0)
        let reply = try Self.call { moltis_tunnel_forward(serverID, port) }
        guard let bound = reply["port"] as? Int else {
            throw TunnelError.failed("The tunnel did not return a port.")
        }
        TunnelTrust.shared.map(port: bound, toServer: serverID)
        logger.info("Tunnel \(serverID, privacy: .public) on port \(bound)")
        return bound
    }

    /// Forgets a paired gateway on this device.
    func forget(serverID: String) throws {
        try start()
        _ = try Self.call { moltis_tunnel_forget(serverID) }
    }

    private func start() throws {
        guard !started else { return }
        let directory = Self.dataDirectory
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        _ = try Self.call { moltis_tunnel_start(directory.path) }
        started = true
        let reply = try Self.call { moltis_tunnel_servers() }
        if let servers = reply["servers"],
           let data = try? JSONSerialization.data(withJSONObject: servers),
           let decoded = try? JSONDecoder().decode([TunnelServer].self, from: data) {
            decoded.forEach { TunnelTrust.shared.register(server: $0) }
        }
    }

    /// Runs one FFI call and decodes its `{"ok":...}` JSON answer.
    private static func call(_ body: () -> UnsafeMutablePointer<CChar>?) throws -> [String: Any] {
        guard let pointer = body() else {
            throw TunnelError.failed("The tunnel library returned nothing.")
        }
        defer { moltis_tunnel_free(pointer) }
        let text = String(cString: pointer)
        guard let data = text.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw TunnelError.failed("The tunnel library returned invalid JSON.")
        }
        guard object["ok"] as? Bool == true else {
            throw TunnelError.failed(object["error"] as? String ?? "Unknown tunnel error.")
        }
        return object
    }
}
