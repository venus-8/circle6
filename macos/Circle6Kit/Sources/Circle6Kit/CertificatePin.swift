import CryptoKit
import Foundation
import Security

/// SHA-256 pin over the DER of the leaf certificate, compared as lowercase hex.
public enum CertificatePin {
    /// Lowercase hex without separators, or nil when the input is not 64 hex digits.
    /// Colons, spaces and any case are accepted.
    public static func normalize(_ input: String) -> String? {
        let cleaned = input.filter { $0 != ":" && !$0.isWhitespace }.lowercased()
        guard cleaned.count == 64, cleaned.allSatisfy({ $0.isHexDigit }) else { return nil }
        return cleaned
    }

    public static func fingerprint(ofDER der: Data) -> String {
        SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }

    /// Both sides are normalised; an invalid pin never matches.
    public static func matches(seen: String, pinned: String) -> Bool {
        guard let a = normalize(seen), let b = normalize(pinned) else { return false }
        return a == b
    }

    public static func leafFingerprint(of trust: SecTrust) -> String? {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first else {
            return nil
        }
        return fingerprint(ofDER: SecCertificateCopyData(leaf) as Data)
    }
}
