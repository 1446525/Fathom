//
//  PeerChat.swift
//  Fathom
//
//  End-to-end encrypted chat between nearby devices.
//
//  Transport is MultipeerConnectivity (Wi-Fi and Bluetooth, no server).
//  Each launch makes a fresh X25519 key pair. Peers swap public keys, derive
//  a shared key with HKDF-SHA256, and every message is encrypted under that
//  key with FATHOM-256. The safety code is a short fingerprint of both
//  public keys that the two people read to each other out loud.
//

import Foundation
import Combine
import CryptoKit
import MultipeerConnectivity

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

final class PeerChat: NSObject, ObservableObject {
    static let serviceType = "fathom-p2p"

    @Published private(set) var nearby: [String] = []
    @Published private(set) var connected: [ConnectedPeer] = []
    @Published private(set) var messages: [PeerMessage] = []
    @Published private(set) var status = "Looking for peers on this network…"

    private let myPeerID = MCPeerID(displayName: "Fathom-" + String(UUID().uuidString.prefix(4)))
    private let identity = Curve25519.KeyAgreement.PrivateKey()
    private let session: MCSession
    private let advertiser: MCNearbyServiceAdvertiser
    private let browser: MCNearbyServiceBrowser
    private var discoveredPeers: [String: MCPeerID] = [:]
    private var symmetricKeys: [String: SymmetricKey] = [:]

    override init() {
        session = MCSession(peer: myPeerID, securityIdentity: nil, encryptionPreference: .required)
        advertiser = MCNearbyServiceAdvertiser(peer: myPeerID, discoveryInfo: nil, serviceType: Self.serviceType)
        browser = MCNearbyServiceBrowser(peer: myPeerID, serviceType: Self.serviceType)
        super.init()
        session.delegate = self
        advertiser.delegate = self
        browser.delegate = self
        advertiser.startAdvertisingPeer()
        browser.startBrowsingForPeers()
    }

    deinit {
        advertiser.stopAdvertisingPeer()
        browser.stopBrowsingForPeers()
        session.disconnect()
    }

    // MARK: - Actions

    func invite(_ name: String) {
        guard let peer = discoveredPeers[name] else { return }
        status = "Invited \(name)."
        browser.invitePeer(peer, to: session, withContext: nil, timeout: 30)
    }

    func send(_ text: String) {
        let bytes = Array(text.utf8)
        let targets = session.connectedPeers.filter { symmetricKeys[$0.displayName] != nil }
        guard !targets.isEmpty else {
            status = "Waiting for the key exchange to finish."
            return
        }

        var sent = false
        for peer in targets {
            guard let key = keyBytes(for: peer.displayName) else { continue }
            let wire = FathomCipher.encryptToWire(key: key, nonce: FathomCipher.randomNonce(), plaintext: bytes)
            let envelope: [String: Any] = ["type": "msg", "wire": wire]
            guard let data = try? JSONSerialization.data(withJSONObject: envelope) else { continue }
            do {
                try session.send(data, toPeers: [peer], with: .reliable)
                sent = true
            } catch {
                status = "Could not send to \(peer.displayName): \(error.localizedDescription)"
            }
        }

        guard sent else { return }
        messages.append(PeerMessage(text: text, name: myPeerID.displayName, incoming: false, verified: true))
    }

    // MARK: - Key handling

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

    private func sendHello(to peers: [MCPeerID]?) {
        let targets = peers ?? session.connectedPeers
        guard !targets.isEmpty else { return }
        let hello: [String: Any] = [
            "type": "hello",
            "name": myPeerID.displayName,
            "key": identity.publicKey.rawRepresentation.base64EncodedString()
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: hello) else { return }
        try? session.send(data, toPeers: targets, with: .reliable)
    }

    private func handle(_ data: Data, from name: String) {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let type = object["type"] as? String else { return }

        switch type {
        case "hello":
            guard let keyText = object["key"] as? String,
                  let raw = Data(base64Encoded: keyText),
                  let publicKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw) else { return }
            do {
                let shared = try identity.sharedSecretFromKeyAgreement(with: publicKey)
                let key = shared.hkdfDerivedSymmetricKey(
                    using: SHA256.self,
                    salt: Data(Self.serviceType.utf8),
                    sharedInfo: Data("FATHOM-256 P2P v1".utf8),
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
                    self.status = "Connected to \(name)."
                }
            } catch {
                DispatchQueue.main.async {
                    self.status = "Key exchange with \(name) failed."
                }
            }

        case "msg":
            guard let wire = object["wire"] as? String else { return }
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

        default:
            break
        }
    }
}

// MARK: - MCSessionDelegate

extension PeerChat: MCSessionDelegate {
    func session(_ session: MCSession, peer peerID: MCPeerID, didChange state: MCSessionState) {
        let name = peerID.displayName
        switch state {
        case .connected:
            DispatchQueue.main.async {
                if !self.connected.contains(where: { $0.name == name }) {
                    self.connected.append(ConnectedPeer(name: name, safetyCode: nil))
                }
                self.nearby.removeAll { $0 == name }
                self.status = "Connected to \(name). Exchanging keys…"
            }
            sendHello(to: [peerID])

        case .notConnected:
            DispatchQueue.main.async {
                self.connected.removeAll { $0.name == name }
                self.symmetricKeys[name] = nil
                if self.connected.isEmpty {
                    self.status = "Looking for peers on this network…"
                } else {
                    self.status = "\(name) left."
                }
            }

        case .connecting:
            DispatchQueue.main.async {
                self.status = "Connecting to \(name)…"
            }

        @unknown default:
            break
        }
    }

    func session(_ session: MCSession, didReceive data: Data, fromPeer peerID: MCPeerID) {
        handle(data, from: peerID.displayName)
    }

    func session(_ session: MCSession, didReceive stream: InputStream, withName streamName: String, fromPeer peerID: MCPeerID) {}

    func session(_ session: MCSession, didStartReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, with progress: Progress) {}

    func session(_ session: MCSession, didFinishReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, at localURL: URL?, withError error: Error?) {}
}

// MARK: - Discovery

extension PeerChat: MCNearbyServiceBrowserDelegate {
    func browser(_ browser: MCNearbyServiceBrowser, foundPeer peerID: MCPeerID, withDiscoveryInfo info: [String: String]?) {
        let name = peerID.displayName
        DispatchQueue.main.async {
            self.discoveredPeers[name] = peerID
            if !self.nearby.contains(name) && !self.connected.contains(where: { $0.name == name }) {
                self.nearby.append(name)
            }
        }
    }

    func browser(_ browser: MCNearbyServiceBrowser, lostPeer peerID: MCPeerID) {
        let name = peerID.displayName
        DispatchQueue.main.async {
            self.discoveredPeers[name] = nil
            self.nearby.removeAll { $0 == name }
        }
    }

    func browser(_ browser: MCNearbyServiceBrowser, didNotStartBrowsingForPeers error: Error) {
        DispatchQueue.main.async {
            self.status = "Could not look for peers: \(error.localizedDescription)"
        }
    }
}

extension PeerChat: MCNearbyServiceAdvertiserDelegate {
    func advertiser(_ advertiser: MCNearbyServiceAdvertiser,
                    didReceiveInvitationFromPeer peerID: MCPeerID,
                    withContext context: Data?,
                    invitationHandler: @escaping (Bool, MCSession?) -> Void) {
        invitationHandler(true, session)
    }

    func advertiser(_ advertiser: MCNearbyServiceAdvertiser, didNotStartAdvertisingPeer error: Error) {
        DispatchQueue.main.async {
            self.status = "Could not advertise: \(error.localizedDescription)"
        }
    }
}
