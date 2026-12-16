//
//  PeerChat.swift
//  Fathom
//
//  End-to-end encrypted chat over the internet.
//
//  Transport is a relay: a room code is hashed, and the hash becomes a topic
//  on ntfy.sh. Peers publish small JSON envelopes there and read them back
//  over a server-sent-event stream. The relay only ever sees ciphertext.
//
//  Each launch makes a fresh X25519 key pair. Peers swap public keys, derive
//  a shared key with HKDF-SHA256 salted with the room, and every message is
//  encrypted under that key with FATHOM-256. The safety code is a short
//  fingerprint of both public keys: read it out loud and check it matches on
//  both phones before trusting the chat.
//

import Foundation
import Combine
import CryptoKit

struct ConnectedPeer: Identifiable, Equatable {
    let name: String
    var safetyCode: String?

    var id: String { name }
}

struct PeerMessage: Identifiable {
    let id = UUID()
    let text: String
    let name: String
    let incoming: Bool
    let verified: Bool
}

final class PeerChat: ObservableObject {
    static let relayBase = URL(string: "https://ntfy.sh")!
    static let keyInfo = Data("FATHOM-256 P2P v1".utf8)

    @Published private(set) var isJoined = false
    @Published private(set) var connected: [ConnectedPeer] = []
    @Published private(set) var messages: [PeerMessage] = []
    @Published private(set) var status = "Enter a room code to start."

    private let myName = "Fathom-" + String(UUID().uuidString.prefix(4))
    private let relayID = String(UUID().uuidString.prefix(8)).lowercased()
    private let identity = Curve25519.KeyAgreement.PrivateKey()
    private var symmetricKeys: [String: SymmetricKey] = [:]
    private var relayNames: [String: String] = [:]
    private var relayReplied: Set<String> = []
    private var seenMessageIDs: Set<String> = []
    private var relayTopic: String?
    private var roomSalt: Data?
    private var relayTask: Task<Void, Never>?

    deinit {
        relayTask?.cancel()
    }

    // MARK: - Room

    func join(room code: String) {
        let cleaned = code
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        guard !cleaned.isEmpty else {
            status = "Enter a room code first."
            return
        }

        leaveRoom()

        let salt = Data(SHA256.hash(data: Data(("FATHOM-ROOM-v1:" + cleaned).utf8)))
        roomSalt = salt
        relayTopic = "fathom-" + salt.prefix(8).map { String(format: "%02x", $0) }.joined()
        seenMessageIDs = []
        relayReplied = []
        relayNames = [:]

        DispatchQueue.main.async {
            self.isJoined = true
            self.status = "In the room. Waiting for the other phone…"
        }

        relayTask = Task { [weak self] in
            guard let self else { return }
            await self.publishHello(re: false)
            while !Task.isCancelled {
                await self.streamOnce()
                if Task.isCancelled { break }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    func leaveRoom() {
        relayTask?.cancel()
        relayTask = nil
        relayTopic = nil
        roomSalt = nil
        relayNames = [:]
        relayReplied = []
        DispatchQueue.main.async {
            self.isJoined = false
            self.connected.removeAll()
            self.symmetricKeys.removeAll()
            self.status = "Left the room."
        }
    }

    // MARK: - Sending

    func send(_ text: String) {
        let bytes = Array(text.utf8)
        let peers = relayNames
        guard !peers.isEmpty else {
            status = "Waiting for the other phone to join."
            return
        }

        var sent = false
        for (id, name) in peers {
            guard let key = keyBytes(for: name) else { continue }
            let wire = FathomCipher.encryptToWire(key: key, nonce: FathomCipher.randomNonce(), plaintext: bytes)
            let payload: [String: Any] = ["type": "msg", "from": relayID, "to": id, "wire": wire]
            sent = true
            Task { await self.publish(payload) }
        }

        guard sent else {
            status = "Waiting for the key exchange to finish."
            return
        }
        messages.append(PeerMessage(text: text, name: myName, incoming: false, verified: true))
    }

    // MARK: - Relay transport

    private func publish(_ payload: [String: Any]) async {
        guard let topic = relayTopic,
              let body = try? JSONSerialization.data(withJSONObject: payload) else { return }
        var request = URLRequest(url: Self.relayBase.appendingPathComponent(topic))
        request.httpMethod = "POST"
        request.httpBody = body
        _ = try? await URLSession.shared.data(for: request)
    }

    private func publishHello(re: Bool) async {
        let hello: [String: Any] = [
            "type": "hello",
            "from": relayID,
            "name": myName,
            "key": identity.publicKey.rawRepresentation.base64EncodedString(),
            "re": re
        ]
        await publish(hello)
    }

    private func streamOnce() async {
        guard let topic = relayTopic else { return }
        var components = URLComponents(
            url: Self.relayBase.appendingPathComponent(topic).appendingPathComponent("sse"),
            resolvingAgainstBaseURL: false
        )
        let since = Int(Date().timeIntervalSince1970) - 600
        components?.queryItems = [URLQueryItem(name: "since", value: String(since))]
        guard let url = components?.url else { return }

        do {
            let (bytes, _) = try await URLSession.shared.bytes(from: url)
            for try await line in bytes.lines {
                guard line.hasPrefix("data:") else { continue }
                let json = String(line.dropFirst(5)).trimmingCharacters(in: .whitespaces)
                guard let data = json.data(using: .utf8),
                      let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
                if let event = object["event"] as? String, event != "message" { continue }
                if let id = object["id"] as? String {
                    if seenMessageIDs.contains(id) { continue }
                    seenMessageIDs.insert(id)
                }
                guard let body = object["message"] as? String,
                      let payloadData = body.data(using: .utf8),
                      let payload = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else { continue }
                await handleRelay(payload)
            }
        } catch {
            // Connection dropped or the phone went offline: try again next loop.
        }
    }

    private func handleRelay(_ payload: [String: Any]) async {
        guard let type = payload["type"] as? String,
              let from = payload["from"] as? String,
              from != relayID else { return }

        switch type {
        case "hello":
            guard let keyText = payload["key"] as? String else { return }
            let name = payload["name"] as? String ?? from
            relayNames[from] = name
            _ = adoptKey(name: name, rawKey: keyText, salt: roomSalt ?? Data())
            let re = payload["re"] as? Bool ?? false
            if !re && !relayReplied.contains(from) {
                relayReplied.insert(from)
                await publishHello(re: true)
            }

        case "msg":
            guard payload["to"] as? String == relayID,
                  let wire = payload["wire"] as? String,
                  let name = relayNames[from] else { return }
            deliver(wire: wire, from: name)

        default:
            break
        }
    }

    // MARK: - Keys

    private func adoptKey(name: String, rawKey: String, salt: Data) -> Bool {
        guard let raw = Data(base64Encoded: rawKey),
              let publicKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw),
              let shared = try? identity.sharedSecretFromKeyAgreement(with: publicKey) else { return false }
        let key = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: Self.keyInfo,
            outputByteCount: 32
        )
        let code = Self.safetyCode(identity.publicKey.rawRepresentation, publicKey.rawRepresentation)
        DispatchQueue.main.async {
            self.symmetricKeys[name] = key
            if let index = self.connected.firstIndex(where: { $0.name == name }) {
                self.connected[index].safetyCode = code
            } else {
                self.connected.append(ConnectedPeer(name: name, safetyCode: code))
            }
            self.status = "Connected to \(name). Compare the safety code out loud."
        }
        return true
    }

    private func keyBytes(for name: String) -> [UInt8]? {
        guard let key = symmetricKeys[name] else { return nil }
        return key.withUnsafeBytes { Array($0) }
    }

    /// A short fingerprint of both public keys, in a fixed order, so both
    /// phones compute the same text for the pair.
    static func safetyCode(_ first: Data, _ second: Data) -> String {
        let hexPair = [first, second]
            .map { $0.map { String(format: "%02x", $0) }.joined() }
            .sorted()
            .joined()
        let digest = SHA256.hash(data: Data(hexPair.utf8))
        return digest.prefix(4).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Receiving

    private func deliver(wire: String, from name: String) {
        var plaintext: String?
        if let key = keyBytes(for: name),
           let parsed = try? FathomCipher.parseWire(wire),
           let bytes = try? FathomCipher.decrypt(key: key, nonce: parsed.nonce, tag: parsed.tag, ciphertext: parsed.ciphertext) {
            plaintext = String(decoding: bytes, as: UTF8.self)
        }
        DispatchQueue.main.async {
            if let plaintext {
                self.messages.append(PeerMessage(text: plaintext, name: name, incoming: true, verified: true))
            } else {
                self.messages.append(PeerMessage(text: "A message from \(name) could not be verified.",
                                                 name: name, incoming: true, verified: false))
            }
        }
    }
}
