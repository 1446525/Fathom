//
//  FathomCipher.swift
//  Fathom
//
//  FATHOM-256: 256-bit block, 24 rounds, CTR mode with a CBC-MAC tag.
//  Original design; not vetted. Do not use for anything that matters.
//

import Foundation
import CryptoKit

enum FathomError: LocalizedError {
    case message(String)

    var errorDescription: String? {
        switch self {
        case .message(let text):
            return text
        }
    }
}

struct FathomKeyMaterial {
    /// 24 round keys of 32 bytes each.
    let roundKeys: [[UInt8]]
    /// A key-derived permutation of 0...255.
    let sbox: [UInt8]
}

enum FathomCipher {
    static let rounds = 24
    static let blockSize = 32
    static let nonceSize = 16
    static let tagSize = 16
    static let wirePrefix = "fathom1"

    // MARK: - Partitions of the 4x8 byte grid

    /// Four ways to cut the 4x8 grid into eight groups of four bytes:
    /// row halves, whole columns, aligned 2x2, and row-shifted 2x2.
    static let partitions: [[[Int]]] = {
        var p0: [[Int]] = []
        for r in 0..<4 {
            p0.append([r * 8, r * 8 + 1, r * 8 + 2, r * 8 + 3])
            p0.append([r * 8 + 4, r * 8 + 5, r * 8 + 6, r * 8 + 7])
        }

        var p1: [[Int]] = []
        for c in 0..<8 {
            p1.append([c, 8 + c, 16 + c, 24 + c])
        }

        var p2: [[Int]] = []
        for r in stride(from: 0, to: 4, by: 2) {
            for c in stride(from: 0, to: 8, by: 2) {
                p2.append([r * 8 + c, r * 8 + c + 1, (r + 1) * 8 + c, (r + 1) * 8 + c + 1])
            }
        }

        var p3: [[Int]] = []
        for k in 0..<2 {
            let top = (k * 2 + 1) % 4
            let bottom = (top + 1) % 4
            for c in stride(from: 0, to: 8, by: 2) {
                p3.append([top * 8 + c, top * 8 + c + 1, bottom * 8 + c, bottom * 8 + c + 1])
            }
        }

        return [p0, p1, p2, p3]
    }()

    // MARK: - Key material

    /// Round keys come from SHA-256(key || 0x01 || round).
    /// The S-box comes from a separate SHA-256(key || 0x02 || counter) stream,
    /// used to Fisher–Yates shuffle 0...255.
    static func keyMaterial(from key: [UInt8]) -> FathomKeyMaterial {
        var roundKeys: [[UInt8]] = []
        var base = key
        base.append(0x01)
        base.append(contentsOf: [0, 0, 0, 0])
        for r in 0..<rounds {
            base[base.count - 4] = UInt8((r >> 24) & 0xff)
            base[base.count - 3] = UInt8((r >> 16) & 0xff)
            base[base.count - 2] = UInt8((r >> 8) & 0xff)
            base[base.count - 1] = UInt8(r & 0xff)
            roundKeys.append(Array(SHA256.hash(data: Data(base))))
        }

        var streamBase = key
        streamBase.append(0x02)
        streamBase.append(contentsOf: [0, 0, 0, 0])
        var stream: [UInt8] = []
        for c in 0..<8 {
            streamBase[streamBase.count - 4] = UInt8((c >> 24) & 0xff)
            streamBase[streamBase.count - 3] = UInt8((c >> 16) & 0xff)
            streamBase[streamBase.count - 2] = UInt8((c >> 8) & 0xff)
            streamBase[streamBase.count - 1] = UInt8(c & 0xff)
            stream.append(contentsOf: SHA256.hash(data: Data(streamBase)))
        }

        var sbox = (0...255).map { UInt8($0) }
        var i = 255
        while i > 0 {
            let j = Int(stream[i]) % (i + 1)
            sbox.swapAt(i, j)
            i -= 1
        }
        return FathomKeyMaterial(roundKeys: roundKeys, sbox: sbox)
    }

    // MARK: - Round internals

    private static func f16(_ x: UInt32, _ k1: UInt8, _ k2: UInt8, _ s: [UInt8]) -> UInt32 {
        let hi = UInt32(s[Int(((x >> 8) ^ UInt32(k1)) & 0xff)])
        let lo = UInt32(s[Int((x ^ UInt32(k2)) & 0xff)])
        let y = (hi << 8) | lo
        let rot = UInt32((k1 & 7) + 1)
        return ((y << rot) | (y >> (16 - rot))) & 0xffff
    }

    private static func fwd32(_ v: UInt32, _ key: [UInt8], _ g: Int, _ s: [UInt8]) -> UInt32 {
        var l = (v >> 16) & 0xffff
        var r = v & 0xffff
        for step in 0..<4 {
            let i = (g * 4 + step * 3) % 30
            let t = (l ^ f16(r, key[i], key[i + 1], s)) & 0xffff
            l = r
            r = t
        }
        return (l << 16) | r
    }

    private static func inv32(_ v: UInt32, _ key: [UInt8], _ g: Int, _ s: [UInt8]) -> UInt32 {
        var l = (v >> 16) & 0xffff
        var r = v & 0xffff
        for step in stride(from: 3, through: 0, by: -1) {
            let i = (g * 4 + step * 3) % 30
            let t = (r ^ f16(l, key[i], key[i + 1], s)) & 0xffff
            r = l
            l = t
        }
        return (l << 16) | r
    }

    private static func read32(_ x: [UInt8], _ q: [Int]) -> UInt32 {
        (UInt32(x[q[0]]) << 24) | (UInt32(x[q[1]]) << 16) | (UInt32(x[q[2]]) << 8) | UInt32(x[q[3]])
    }

    private static func write32(_ x: inout [UInt8], _ q: [Int], _ w: UInt32) {
        x[q[0]] = UInt8((w >> 24) & 0xff)
        x[q[1]] = UInt8((w >> 16) & 0xff)
        x[q[2]] = UInt8((w >> 8) & 0xff)
        x[q[3]] = UInt8(w & 0xff)
    }

    // MARK: - Block cipher

    static func encBlock(_ input: [UInt8], _ km: FathomKeyMaterial) -> [UInt8] {
        var x = input
        let s = km.sbox
        for r in 0..<rounds {
            let key = km.roundKeys[r]
            let parts = partitions[r & 3]
            for g in 0..<8 {
                let q = parts[g]
                write32(&x, q, fwd32(read32(x, q), key, g, s))
            }
            for i in 1..<32 {
                x[i] ^= s[Int(x[i - 1])]
            }
            for i in stride(from: 30, through: 0, by: -1) {
                x[i] ^= s[Int(x[i + 1])]
            }
            for i in 0..<32 {
                x[i] ^= key[i]
            }
        }
        return x
    }

    static func decBlock(_ input: [UInt8], _ km: FathomKeyMaterial) -> [UInt8] {
        var x = input
        let s = km.sbox
        for r in stride(from: rounds - 1, through: 0, by: -1) {
            let key = km.roundKeys[r]
            let parts = partitions[r & 3]
            for i in 0..<32 {
                x[i] ^= key[i]
            }
            for i in 0...30 {
                x[i] ^= s[Int(x[i + 1])]
            }
            for i in stride(from: 31, through: 1, by: -1) {
                x[i] ^= s[Int(x[i - 1])]
            }
            for g in 0..<8 {
                let q = parts[g]
                write32(&x, q, inv32(read32(x, q), key, g, s))
            }
        }
        return x
    }

    // MARK: - Mode: CTR plus CBC-MAC

    private static func bigEndian8(_ value: UInt64) -> [UInt8] {
        var out: [UInt8] = []
        for shift in stride(from: 56, through: 0, by: -8) {
            out.append(UInt8((value >> UInt64(shift)) & 0xff))
        }
        return out
    }

    private static func ctrBlock(nonce: [UInt8], counter: UInt64) -> [UInt8] {
        nonce + [UInt8](repeating: 0, count: 8) + bigEndian8(counter)
    }

    private static func macInitBlock(nonce: [UInt8], length: UInt64) -> [UInt8] {
        nonce + bigEndian8(length) + [UInt8](repeating: 0, count: 8)
    }

    private static func computeTag(_ km: FathomKeyMaterial, nonce: [UInt8], ciphertext: [UInt8]) -> [UInt8] {
        var m = encBlock(macInitBlock(nonce: nonce, length: UInt64(ciphertext.count)), km)
        let blocks = (ciphertext.count + blockSize - 1) / blockSize
        for i in 0..<blocks {
            for j in 0..<32 {
                let p = i * 32 + j
                if p < ciphertext.count {
                    m[j] ^= ciphertext[p]
                }
            }
            m = encBlock(m, km)
        }
        return Array(m.prefix(tagSize))
    }

    static func encrypt(key: [UInt8], nonce: [UInt8], plaintext: [UInt8]) -> (ciphertext: [UInt8], tag: [UInt8]) {
        let km = keyMaterial(from: key)
        let blocks = (plaintext.count + blockSize - 1) / blockSize
        var out = [UInt8](repeating: 0, count: plaintext.count)
        for i in 0..<blocks {
            let z = encBlock(ctrBlock(nonce: nonce, counter: UInt64(i + 1)), km)
            for j in 0..<32 {
                let p = i * 32 + j
                if p < out.count {
                    out[p] = plaintext[p] ^ z[j]
                }
            }
        }
        return (out, computeTag(km, nonce: nonce, ciphertext: out))
    }

    static func decrypt(key: [UInt8], nonce: [UInt8], tag: [UInt8], ciphertext: [UInt8]) throws -> [UInt8] {
        let km = keyMaterial(from: key)
        let expected = computeTag(km, nonce: nonce, ciphertext: ciphertext)
        guard equalConstantTime(expected, tag) else {
            throw FathomError.message("Tag mismatch: wrong passphrase, or the message was altered.")
        }
        let blocks = (ciphertext.count + blockSize - 1) / blockSize
        var out = [UInt8](repeating: 0, count: ciphertext.count)
        for i in 0..<blocks {
            let z = encBlock(ctrBlock(nonce: nonce, counter: UInt64(i + 1)), km)
            for j in 0..<32 {
                let p = i * 32 + j
                if p < out.count {
                    out[p] = ciphertext[p] ^ z[j]
                }
            }
        }
        return out
    }

    // MARK: - Wire string

    /// One pasteable line: fathom1:nonce:tag:ciphertext, all hex.
    static func wire(nonce: [UInt8], tag: [UInt8], ciphertext: [UInt8]) -> String {
        "\(wirePrefix):\(hex(nonce)):\(hex(tag)):\(hex(ciphertext))"
    }

    static func parseWire(_ text: String) throws -> (nonce: [UInt8], tag: [UInt8], ciphertext: [UInt8]) {
        let parts = text
            .filter { !$0.isWhitespace }
            .split(separator: ":", omittingEmptySubsequences: false)
            .map(String.init)
        guard parts.count == 4, parts[0].lowercased() == wirePrefix else {
            throw FathomError.message("Not a FATHOM-256 wire string. Expected fathom1:nonce:tag:ciphertext.")
        }
        let nonce = try unhex(parts[1])
        let tag = try unhex(parts[2])
        let ciphertext = try unhex(parts[3])
        guard nonce.count == nonceSize else {
            throw FathomError.message("Nonce must be 16 bytes (32 hex characters).")
        }
        guard tag.count == tagSize else {
            throw FathomError.message("Tag must be 16 bytes (32 hex characters).")
        }
        return (nonce, tag, ciphertext)
    }

    /// Convenience: encrypt and return the pasteable wire string.
    static func encryptToWire(key: [UInt8], nonce: [UInt8], plaintext: [UInt8]) -> String {
        let result = encrypt(key: key, nonce: nonce, plaintext: plaintext)
        return wire(nonce: nonce, tag: result.tag, ciphertext: result.ciphertext)
    }

    // MARK: - Helpers

    /// A passphrase of 32 bytes or more is used as a raw key; anything shorter
    /// is hashed once with SHA-256.
    static func keyBytes(fromPassphrase text: String) -> [UInt8] {
        let raw = Array(text.utf8)
        if raw.count >= 32 { return raw }
        return Array(SHA256.hash(data: Data(raw)))
    }

    static func randomNonce() -> [UInt8] {
        (0..<nonceSize).map { _ in UInt8.random(in: 0...255) }
    }

    static func equalConstantTime(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }

    static func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func unhex(_ text: String) throws -> [UInt8] {
        let cleaned = text.filter { !$0.isWhitespace }
        guard cleaned.count % 2 == 0 else {
            throw FathomError.message("Hex must have an even number of digits.")
        }
        var out: [UInt8] = []
        var index = cleaned.startIndex
        while index < cleaned.endIndex {
            let next = cleaned.index(index, offsetBy: 2)
            guard let byte = UInt8(cleaned[index..<next], radix: 16) else {
                throw FathomError.message("Not valid hex: \(cleaned[index..<next]).")
            }
            out.append(byte)
            index = next
        }
        return out
    }

    // MARK: - Self-test

    private static func hamming(_ a: [UInt8], _ b: [UInt8]) -> Int {
        var d = 0
        for i in 0..<min(a.count, b.count) {
            var v = a[i] ^ b[i]
            while v != 0 {
                d += Int(v & 1)
                v >>= 1
            }
        }
        return d
    }

    static func selfTest() -> [String] {
        var lines: [String] = []

        var cover = true
        for parts in partitions {
            var seen = [Int](repeating: 0, count: 32)
            for q in parts {
                if q.count != 4 { cover = false }
                for i in q {
                    if seen[i] != 0 { cover = false }
                    seen[i] = 1
                }
            }
            if parts.count != 8 || seen.contains(0) { cover = false }
        }
        lines.append("Partitions cover 32 bytes × 8 groups: \(cover ? "ok" : "FAIL")")

        var roundTripOk = true
        for _ in 0..<40 {
            let key = (0..<32).map { _ in UInt8.random(in: 0...255) }
            let nonce = randomNonce()
            let length = 1 + Int.random(in: 0..<150)
            let pt = (0..<length).map { _ in UInt8.random(in: 0...255) }
            let e = encrypt(key: key, nonce: nonce, plaintext: pt)
            do {
                let back = try decrypt(key: key, nonce: nonce, tag: e.tag, ciphertext: e.ciphertext)
                if back != pt { roundTripOk = false }
            } catch {
                roundTripOk = false
            }
        }
        lines.append("Round trip, 40 random messages: \(roundTripOk ? "all ok" : "FAILED")")

        var caught = 0
        for _ in 0..<20 {
            let key = (0..<32).map { _ in UInt8.random(in: 0...255) }
            let nonce = randomNonce()
            let pt = (0..<40).map { _ in UInt8.random(in: 0...255) }
            var e = encrypt(key: key, nonce: nonce, plaintext: pt)
            let index = Int.random(in: 0..<e.ciphertext.count)
            e.ciphertext[index] ^= 0x01
            do {
                _ = try decrypt(key: key, nonce: nonce, tag: e.tag, ciphertext: e.ciphertext)
            } catch {
                caught += 1
            }
        }
        lines.append("Tampered ciphertext rejected: \(caught)/20")

        let km = keyMaterial(from: (0..<32).map { _ in UInt8.random(in: 0...255) })
        var permOk = true
        for _ in 0..<200 {
            let b = (0..<32).map { _ in UInt8.random(in: 0...255) }
            if decBlock(encBlock(b, km), km) != b { permOk = false }
        }
        lines.append("E then D returns the block, 200 tries: \(permOk ? "all ok" : "FAILED")")

        var minP = Int.max, maxP = 0, sumP = 0
        for bit in 0..<256 {
            let p = (0..<32).map { _ in UInt8.random(in: 0...255) }
            let c0 = encBlock(p, km)
            var q = p
            q[bit >> 3] ^= UInt8(1 << (bit & 7))
            let d = hamming(c0, encBlock(q, km))
            minP = min(minP, d)
            maxP = max(maxP, d)
            sumP += d
        }
        lines.append(String(format: "Avalanche, 1 plaintext bit: mean %.1f / 128, min %d, max %d",
                            Double(sumP) / 256.0, minP, maxP))

        let block = (0..<32).map { _ in UInt8.random(in: 0...255) }
        let keyBase = (0..<16).map { _ in UInt8.random(in: 0...255) }
        let baseCipher = encBlock(block, keyMaterial(from: keyBase))
        var minK = Int.max, maxK = 0, sumK = 0
        for bit in 0..<128 {
            var k2 = keyBase
            k2[bit >> 3] ^= UInt8(1 << (bit & 7))
            let d = hamming(baseCipher, encBlock(block, keyMaterial(from: k2)))
            minK = min(minK, d)
            maxK = max(maxK, d)
            sumK += d
        }
        lines.append(String(format: "Avalanche, 1 key bit: mean %.1f / 128, min %d, max %d",
                            Double(sumK) / 128.0, minK, maxK))

        let key = (0..<32).map { _ in UInt8.random(in: 0...255) }
        let nonce = randomNonce()
        let pt = Array("wire round trip".utf8)
        let line = encryptToWire(key: key, nonce: nonce, plaintext: pt)
        do {
            let parsed = try parseWire(line)
            let back = try decrypt(key: key, nonce: parsed.nonce, tag: parsed.tag, ciphertext: parsed.ciphertext)
            lines.append("Wire string round trip: \(back == pt ? "ok" : "FAILED")")
        } catch {
            lines.append("Wire string round trip: FAILED")
        }

        return lines
    }
}
