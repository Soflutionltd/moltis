import Foundation
import Security

/// Trusts the gateway certificate on tunnel ports only, pinned to the CA that
/// came with the pairing QR code. Every other host keeps the system rules.
final class TunnelTrust: NSObject, URLSessionDelegate, @unchecked Sendable {
    static let shared = TunnelTrust()

    private let lock = NSLock()
    private var certificates: [String: SecCertificate] = [:]
    private var serverByPort: [Int: String] = [:]

    func register(server: TunnelServer) {
        guard let encoded = server.caDer,
              let der = Data(base64Encoded: encoded),
              let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            return
        }
        lock.withLock { certificates[server.id] = certificate }
    }

    func map(port: Int, toServer serverID: String) {
        lock.withLock { serverByPort[port] = serverID }
    }

    private func anchor(host: String, port: Int) -> SecCertificate? {
        guard host == "127.0.0.1" || host == "localhost" else { return nil }
        return lock.withLock {
            serverByPort[port].flatMap { certificates[$0] }
        }
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = space.serverTrust,
              let anchor = anchor(host: space.host, port: space.port) else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        SecTrustSetAnchorCertificates(trust, [anchor] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        if SecTrustEvaluateWithError(trust, nil) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

/// URL sessions that accept the pinned gateway certificate on tunnel ports.
enum MoltisURLSession {
    static let shared = make()

    static func make(configuration: URLSessionConfiguration = .default) -> URLSession {
        URLSession(configuration: configuration, delegate: TunnelTrust.shared, delegateQueue: nil)
    }
}
