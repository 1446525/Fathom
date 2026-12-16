//
//  AppLock.swift
//  Fathom
//

import Foundation
import CryptoKit

/// App-start password lock. The password itself is never stored: a random salt
/// plus a stretched SHA-256 verifier are kept in UserDefaults, and the password
/// is checked by recomputing the same stretched hash.
final class AppLock: ObservableObject {
    @Published private(set) var isLocked: Bool
    @Published private(set) var hasPassword: Bool

    private static let saltKey = "lock.saltHex"
    private static let hashKey = "lock.hashHex"
    private static let iterationsKey = "lock.iterations"
    private static let iterations = 120_000

    init() {
        let defaults = UserDefaults.standard
        let stored = defaults.string(forKey: Self.hashKey) != nil
        hasPassword = stored
        isLocked = stored
    }

    /// Sets (or replaces) the app password and unlocks the app.
    func setPassword(_ password: String) {
        let salt = Self.randomSalt()
        let iterations = Self.iterations
        let hash = Self.stretchedHash(password: password, salt: salt, iterations: iterations)
        let defaults = UserDefaults.standard
        defaults.set(salt.hexString, forKey: Self.saltKey)
        defaults.set(hash.hexString, forKey: Self.hashKey)
        defaults.set(iterations, forKey: Self.iterationsKey)
        hasPassword = true
        isLocked = false
    }

    /// Returns true when the password matches, and unlocks the app.
    @discardableResult
    func unlock(password: String) -> Bool {
        guard let saltHex = UserDefaults.standard.string(forKey: Self.saltKey),
              let storedHex = UserDefaults.standard.string(forKey: Self.hashKey) else {
            return false
        }
        let iterations = UserDefaults.standard.integer(forKey: Self.iterationsKey)
        guard iterations > 0 else { return false }
        let candidate = Self.stretchedHash(
            password: password,
            salt: Data(hexString: saltHex),
            iterations: iterations
        )
        guard constantTimeEquals(candidate.hexString, storedHex) else { return false }
        isLocked = false
        return true
    }

    /// Re-locks the app (called when it leaves the foreground).
    func lock() {
        guard hasPassword else { return }
        isLocked = true
    }

    // MARK: - Hashing

    private static func stretchedHash(password: String, salt: Data, iterations: Int) -> Data {
        var state = Data()
        state.append(salt)
        state.append(Data(password.utf8))
        for _ in 0..<iterations {
            state = Data(SHA256.hash(data: state))
        }
        return state
    }

    private static func randomSalt() -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        if status != errSecSuccess {
            // Fall back to the system RNG rather than failing to lock.
            for index in bytes.indices {
                bytes[index] = UInt8.random(in: .min ... .max)
            }
        }
        return Data(bytes)
    }

    private func constantTimeEquals(_ a: String, _ b: String) -> Bool {
        let left = Array(a.utf8)
        let right = Array(b.utf8)
        guard left.count == right.count else { return false }
        var difference: UInt8 = 0
        for index in left.indices {
            difference |= left[index] ^ right[index]
        }
        return difference == 0
    }
}

private extension Data {
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }

    init(hexString: String) {
        var bytes = [UInt8]()
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2, limitedBy: hexString.endIndex) ?? hexString.endIndex
            if let byte = UInt8(hexString[index..<next], radix: 16) {
                bytes.append(byte)
            }
            index = next
        }
        self.init(bytes)
    }
}
