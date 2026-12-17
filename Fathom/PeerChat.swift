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
    var isVerified = false

    var id: String { name }
}

enum MessageDeliveryState: String, Codable, Equatable {
    case sending = "Sending"
    case delivered = "Delivered"
    case failed = "Failed"
}

struct MessageReply: Codable, Equatable {
    let messageID: UUID
    let senderName: String
    let preview: String
}

struct MessageReaction: Codable, Equatable, Identifiable {
    let emoji: String
    let actorID: String
    let revision: Int
    let isActive: Bool

    var id: String { "\(actorID):\(emoji)" }
}

struct MessageReactionEvent: Codable, Equatable {
    let format: String
    let messageID: UUID
    let emoji: String
    let actorID: String
    let revision: Int
    let isActive: Bool
}

private struct ReplyTextEnvelope: Codable {
    let format: String
    let text: String
    let reply: MessageReply
}

private struct ReplyAttachmentHeader: Codable {
    let format: String
    let fileName: String?
    let contentType: String?
    let reply: MessageReply
}

struct DecryptedReplyAttachment {
    let fileName: String?
    let contentType: String?
    let reply: MessageReply
    let data: Data
}

struct PeerMessage: Identifiable {
    let id: UUID
    let text: String
    let name: String
    let incoming: Bool
    let verified: Bool
    let imageData: Data?
    let fileName: String?
    let fileData: Data?
    let contentType: String?
    let reply: MessageReply?
    var reactions: [MessageReaction]
    var recipientStates: [String: MessageDeliveryState]
    var deliveryAttempts: [String: Int]

    var deliveryState: MessageDeliveryState? {
        guard !recipientStates.isEmpty else { return nil }
        if recipientStates.values.contains(.sending) { return .sending }
        if recipientStates.values.contains(.failed) { return .failed }
        return .delivered
    }

    var canReact: Bool {
        verified && (incoming || recipientStates.isEmpty || deliveryState == .delivered)
    }

    init(id: UUID = UUID(), text: String, name: String, incoming: Bool, verified: Bool,
         imageData: Data? = nil, fileName: String? = nil, fileData: Data? = nil,
         contentType: String? = nil, reply: MessageReply? = nil,
         reactions: [MessageReaction] = [],
         recipientStates: [String: MessageDeliveryState] = [:],
         deliveryAttempts: [String: Int] = [:]) {
        self.id = id
        self.text = text
        self.name = name
        self.incoming = incoming
        self.verified = verified
        self.imageData = imageData
        self.fileName = fileName
        self.fileData = fileData
        self.contentType = contentType
        self.reply = reply
        self.reactions = reactions
        self.recipientStates = recipientStates
        self.deliveryAttempts = deliveryAttempts
    }
}

final class PeerChat: ObservableObject {
    static let relayBase = URL(string: "https://ntfy.sh")!
    static let keyInfo = Data("FATHOM-256 P2P v1".utf8)
    static let maxImageBytes = 10 * 1024 * 1024
    static let maxFileBytes = 10 * 1024 * 1024
    private static let imageEnvelopeOverhead = 12 + 16
    private static let replyTextFormat = "fathom-reply-text-v1"
    static let reactionEventFormat = "fathom-reaction-v1"
    static let availableReactions = ["👍", "❤️", "😂", "😮", "😢", "🙏"]
    private static let maxReactionRevision = 1_000_000_000
    private static let replyAttachmentMagic = Data("FATHOM-REPLY-ATTACHMENT-v1\n".utf8)
    private static let replyMetadataLimit = 64 * 1024
    private static let replyAttachmentOverhead = replyAttachmentMagic.count + 4
    private static let fileEnvelopeOverhead = replyMetadataLimit + replyAttachmentOverhead + 12 + 16
    private static let imageTitlePrefix = "fathom-image-v1"
    private static let fileTitlePrefix = "fathom-file-v1"

    @Published private(set) var isJoined = false
    @Published private(set) var isRestoringHistory = false
    @Published private(set) var connected: [ConnectedPeer] = []
    @Published private(set) var messages: [PeerMessage] = []
    @Published private(set) var status = "Enter a room code to start."

    private let myName = "Fathom-" + String(UUID().uuidString.prefix(4))
    private let relayID = String(UUID().uuidString.prefix(8)).lowercased()
    private let identity = Curve25519.KeyAgreement.PrivateKey()
    private var symmetricKeys: [String: SymmetricKey] = [:]
    private var relayNames: [String: String] = [:]
    private var relayReactionIDs: [String: String] = [:]
    private var localReactionActorID: String?
    private var relayReplied: Set<String> = []
    private var seenMessageIDs: Set<String> = []
    private var receivedDeliveryIDs: Set<UUID> = []
    private var relayTopic: String?
    private var roomSalt: Data?
    private var relayTask: Task<Void, Never>?
    private let historyStore = ChatHistoryStore()
    private var historyRoomID: String?
    private var historyClearedAt: Date?
    private var roomGeneration = UUID()

    var hasHistoryRoom: Bool { historyRoomID != nil }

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

        relayTask?.cancel()
        relayTask = nil
        connected.removeAll()
        symmetricKeys.removeAll()
        isJoined = true
        isRestoringHistory = true
        messages = []

        let salt = Data(SHA256.hash(data: Data(("FATHOM-ROOM-v1:" + cleaned).utf8)))
        let roomID = salt.map { String(format: "%02x", $0) }.joined()
        roomSalt = salt
        historyRoomID = roomID
        localReactionActorID = reactionActorID(for: roomID)
        if let timestamp = UserDefaults.standard.object(forKey: historyClearKey(roomID: roomID)) as? Double {
            historyClearedAt = Date(timeIntervalSince1970: timestamp)
        } else {
            historyClearedAt = nil
        }
        relayTopic = "fathom-" + salt.prefix(8).map { String(format: "%02x", $0) }.joined()
        seenMessageIDs = []
        receivedDeliveryIDs = []
        relayReplied = []
        relayNames = [:]
        relayReactionIDs = [:]
        let generation = UUID()
        roomGeneration = generation
        status = "Restoring encrypted room history…"

        historyStore.load(roomID: roomID) { [weak self] result in
            guard let self else { return }
            DispatchQueue.main.async {
                guard self.roomGeneration == generation else { return }
                self.isRestoringHistory = false
                switch result {
                case .success(let restoredMessages):
                    self.messages = restoredMessages
                    self.receivedDeliveryIDs = Set(restoredMessages.filter(\.incoming).map(\.id))
                    self.status = restoredMessages.isEmpty
                        ? "In the room. Waiting for the other phone…"
                        : "Encrypted room history restored. Waiting for the other phone…"
                case .failure:
                    self.messages = []
                    self.status = "Couldn’t restore encrypted room history. New messages can still be saved."
                }
                self.startRelay()
            }
        }
    }

    func leaveRoom() {
        roomGeneration = UUID()
        relayTask?.cancel()
        relayTask = nil
        relayTopic = nil
        roomSalt = nil
        relayNames = [:]
        relayReactionIDs = [:]
        localReactionActorID = nil
        relayReplied = []
        isJoined = false
        isRestoringHistory = false
        connected.removeAll()
        symmetricKeys.removeAll()
        status = "Left the room."
    }

    func clearCurrentRoomHistory() {
        guard let roomID = historyRoomID else { return }
        let clearedAt = Date()
        historyClearedAt = clearedAt
        UserDefaults.standard.set(clearedAt.timeIntervalSince1970, forKey: historyClearKey(roomID: roomID))
        messages.removeAll()
        status = "Clearing saved room history…"
        if isJoined {
            roomGeneration = UUID()
            relayTask?.cancel()
            relayTask = nil
            startRelay()
        }
        historyStore.erase(roomID: roomID) { [weak self] erased in
            guard let self else { return }
            DispatchQueue.main.async {
                guard self.historyRoomID == roomID else { return }
                self.status = erased ? "Saved room history cleared." : "Couldn’t clear saved room history."
            }
        }
    }

    private func historyClearKey(roomID: String) -> String {
        "Fathom.ChatHistoryCleared.\(roomID)"
    }

    private func reactionActorID(for roomID: String) -> String {
        let key = "Fathom.ChatReactionActorID.\(roomID)"
        if let stored = UserDefaults.standard.string(forKey: key),
           let id = UUID(uuidString: stored) {
            return id.uuidString.lowercased()
        }
        let id = UUID().uuidString.lowercased()
        UserDefaults.standard.set(id, forKey: key)
        return id
    }

    private func persistCurrentRoomHistory() {
        guard let roomID = historyRoomID else { return }
        historyStore.save(messages: messages, roomID: roomID) { [weak self] saved in
            guard !saved, let self else { return }
            DispatchQueue.main.async {
                guard self.historyRoomID == roomID else { return }
                self.status = "Couldn’t save encrypted room history."
            }
        }
    }

    private func startRelay() {
        let generation = roomGeneration
        relayTask = Task { [weak self] in
            guard let self else { return }
            await self.publishHello(re: false)
            while !Task.isCancelled, self.roomGeneration == generation {
                await self.streamOnce(generation: generation)
                if Task.isCancelled || self.roomGeneration != generation { break }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    private func appendMessage(_ message: PeerMessage, roomID: String, generation: UUID) {
        DispatchQueue.main.async {
            guard self.historyRoomID == roomID, self.roomGeneration == generation else { return }
            self.messages.append(message)
            self.persistCurrentRoomHistory()
        }
    }

    func confirmPeer(name: String, safetyCode: String) {
        guard let index = connected.firstIndex(where: { $0.name == name }),
              connected[index].safetyCode == safetyCode else { return }
        connected[index].isVerified = true
        status = "Verified \(name)’s identity for this room."
    }

    // MARK: - Sending

    func send(_ text: String, reply: MessageReply? = nil) {
        let peers = relayNames
        guard !peers.isEmpty else {
            status = "Waiting for the other phone to join."
            return
        }

        let messageID = UUID()
        let recipientStates = Dictionary(uniqueKeysWithValues: peers.keys.map { ($0, MessageDeliveryState.sending) })
        let attempts = Dictionary(uniqueKeysWithValues: peers.keys.map { ($0, 1) })
        messages.append(PeerMessage(id: messageID, text: text, name: myName, incoming: false,
                                    verified: true, reply: reply, recipientStates: recipientStates,
                                    deliveryAttempts: attempts))
        persistCurrentRoomHistory()

        for peerID in peers.keys {
            Task { await self.transmitText(text, messageID: messageID, to: peerID, attempt: 1, reply: reply) }
        }
    }

    func sendImage(_ imageData: Data, reply: MessageReply? = nil) async -> UUID? {
        guard imageData.count <= Self.maxImageBytes else {
            DispatchQueue.main.async { self.status = "Images must be 10 MB or smaller." }
            return nil
        }
        guard relayTopic != nil, let roomID = historyRoomID else {
            DispatchQueue.main.async { self.status = "Join a room before sending a photo." }
            return nil
        }
        let generation = roomGeneration

        let peers = relayNames
        guard !peers.isEmpty else {
            DispatchQueue.main.async { self.status = "Waiting for the other phone to join." }
            return nil
        }

        let messageID = UUID()
        let recipientStates = Dictionary(uniqueKeysWithValues: peers.keys.map { ($0, MessageDeliveryState.sending) })
        let attempts = Dictionary(uniqueKeysWithValues: peers.keys.map { ($0, 1) })
        appendMessage(PeerMessage(id: messageID, text: "", name: myName, incoming: false,
                                  verified: true, imageData: imageData, reply: reply,
                                  recipientStates: recipientStates, deliveryAttempts: attempts),
                      roomID: roomID, generation: generation)
        await transmitImage(imageData, messageID: messageID, to: Array(peers.keys), attempts: attempts,
                            reply: reply)
        return messageID
    }

    func sendFile(_ data: Data, fileName: String, contentType: String,
                  reply: MessageReply? = nil) async -> UUID? {
        guard data.count <= Self.maxFileBytes else {
            DispatchQueue.main.async { self.status = "Files must be 10 MB or smaller." }
            return nil
        }
        guard relayTopic != nil, let roomID = historyRoomID else {
            DispatchQueue.main.async { self.status = "Join a room before sending a file." }
            return nil
        }
        let generation = roomGeneration
        let peers = relayNames
        guard !peers.isEmpty else {
            DispatchQueue.main.async { self.status = "Waiting for the other phone to join." }
            return nil
        }

        let messageID = UUID()
        let recipientStates = Dictionary(uniqueKeysWithValues: peers.keys.map { ($0, MessageDeliveryState.sending) })
        let attempts = Dictionary(uniqueKeysWithValues: peers.keys.map { ($0, 1) })
        appendMessage(PeerMessage(id: messageID, text: "", name: myName, incoming: false,
                                  verified: true, fileName: fileName, fileData: data,
                                  contentType: contentType, reply: reply,
                                  recipientStates: recipientStates, deliveryAttempts: attempts),
                      roomID: roomID, generation: generation)
        await transmitFile(data, fileName: fileName, contentType: contentType,
                           messageID: messageID, to: Array(peers.keys), attempts: attempts,
                           reply: reply)
        return messageID
    }

    func retryMessage(_ messageID: UUID) {
        guard let index = messages.firstIndex(where: { $0.id == messageID && !$0.incoming }) else { return }
        var message = messages[index]
        let failedPeerIDs = message.recipientStates.compactMap { $0.value == .failed ? $0.key : nil }
        guard !failedPeerIDs.isEmpty else { return }

        var attempts: [String: Int] = [:]
        for peerID in failedPeerIDs {
            let nextAttempt = (message.deliveryAttempts[peerID] ?? 0) + 1
            message.deliveryAttempts[peerID] = nextAttempt
            message.recipientStates[peerID] = .sending
            attempts[peerID] = nextAttempt
        }
        messages[index] = message

        if let imageData = message.imageData {
            Task {
                await self.transmitImage(imageData, messageID: messageID, to: failedPeerIDs,
                                         attempts: attempts, reply: message.reply)
            }
        } else if let fileData = message.fileData, let fileName = message.fileName {
            let contentType = message.contentType ?? "application/octet-stream"
            Task {
                await self.transmitFile(fileData, fileName: fileName, contentType: contentType,
                                        messageID: messageID, to: failedPeerIDs, attempts: attempts,
                                        reply: message.reply)
            }
        } else {
            for peerID in failedPeerIDs {
                guard let attempt = attempts[peerID] else { continue }
                Task {
                    await self.transmitText(message.text, messageID: messageID, to: peerID,
                                            attempt: attempt, reply: message.reply)
                }
            }
        }
    }

    func hasReacted(to messageID: UUID, with emoji: String) -> Bool {
        guard let message = messages.first(where: { $0.id == messageID }),
              let actorID = localReactionActorID else { return false }
        return message.reactions.contains {
            $0.emoji == emoji && $0.actorID == actorID && $0.isActive
        }
    }

    func toggleReaction(messageID: UUID, emoji: String) {
        guard isJoined,
              !relayNames.isEmpty,
              Self.availableReactions.contains(emoji),
              let actorID = localReactionActorID,
              let index = messages.firstIndex(where: { $0.id == messageID }),
              messages[index].canReact else { return }

        let message = messages[index]
        let current = message.reactions.first { $0.emoji == emoji && $0.actorID == actorID }
        let previousRevision = current?.revision ?? 0
        guard previousRevision < Self.maxReactionRevision else { return }

        let event = MessageReactionEvent(
            format: Self.reactionEventFormat,
            messageID: messageID,
            emoji: emoji,
            actorID: actorID,
            revision: previousRevision + 1,
            isActive: !(current?.isActive ?? false)
        )
        let reaction = MessageReaction(emoji: emoji, actorID: actorID,
                                       revision: event.revision, isActive: event.isActive)
        messages[index].reactions = Self.applyingReaction(reaction, to: message.reactions)
        persistCurrentRoomHistory()

        let peerIDs = Array(relayNames.keys)
        let generation = roomGeneration
        Task {
            await self.transmitReaction(event, to: peerIDs, generation: generation)
        }
    }

    static func applyingReaction(_ reaction: MessageReaction,
                                 to reactions: [MessageReaction]) -> [MessageReaction] {
        var updated = reactions
        if let index = updated.firstIndex(where: {
            $0.emoji == reaction.emoji && $0.actorID == reaction.actorID
        }) {
            guard reaction.revision > updated[index].revision else { return updated }
            updated[index] = reaction
        } else {
            updated.append(reaction)
        }
        return updated
    }

    private func transmitReaction(_ event: MessageReactionEvent, to peerIDs: [String],
                                  generation: UUID) async {
        guard let encoded = try? JSONEncoder().encode(event) else { return }
        for peerID in peerIDs {
            guard roomGeneration == generation,
                  let name = relayNames[peerID],
                  let key = keyBytes(for: name) else { continue }
            let wire = FathomCipher.encryptToWire(
                key: key,
                nonce: FathomCipher.randomNonce(),
                plaintext: Array(encoded)
            )
            await publish(["type": "reaction", "from": relayID, "to": peerID, "wire": wire])
        }
    }

    private func transmitText(_ text: String, messageID: UUID, to peerID: String, attempt: Int,
                              reply: MessageReply? = nil) async {
        guard let name = relayNames[peerID], let key = keyBytes(for: name) else {
            updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
            return
        }
        let plaintext: [UInt8]
        do {
            plaintext = try Self.encodeTextMessage(text, reply: reply)
        } catch {
            updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
            return
        }
        let wire = FathomCipher.encryptToWire(key: key, nonce: FathomCipher.randomNonce(), plaintext: plaintext)
        let payload: [String: Any] = [
            "type": "msg", "from": relayID, "to": peerID,
            "messageID": messageID.uuidString, "wire": wire
        ]
        if await publishDelivery(payload) {
            scheduleDeliveryTimeout(messageID: messageID, peerID: peerID, attempt: attempt)
        } else {
            updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
        }
    }

    private func transmitImage(_ imageData: Data, messageID: UUID, to peerIDs: [String],
                               attempts: [String: Int], reply: MessageReply? = nil) async {
        guard let topic = relayTopic else {
            for peerID in peerIDs {
                if let attempt = attempts[peerID] {
                    updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
                }
            }
            return
        }

        let attachmentData: Data
        if let reply {
            guard let wrapped = try? Self.wrapReplyAttachment(data: imageData, reply: reply) else {
                for peerID in peerIDs {
                    if let attempt = attempts[peerID] {
                        updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
                    }
                }
                return
            }
            attachmentData = wrapped
        } else {
            attachmentData = imageData
        }

        for peerID in peerIDs {
            guard let attempt = attempts[peerID],
                  let name = relayNames[peerID],
                  let key = symmetricKeys[name],
                  let sealed = try? AES.GCM.seal(attachmentData, using: key),
                  let encryptedData = sealed.combined else {
                if let attempt = attempts[peerID] {
                    updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
                }
                continue
            }

            var request = URLRequest(url: Self.relayBase.appendingPathComponent(topic))
            request.httpMethod = "PUT"
            request.setValue("encrypted-image.bin", forHTTPHeaderField: "Filename")
            request.setValue("\(Self.imageTitlePrefix):\(relayID):\(peerID):\(messageID.uuidString)", forHTTPHeaderField: "Title")
            request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
            request.httpBody = encryptedData

            do {
                let (_, response) = try await URLSession.shared.data(for: request)
                guard let response = response as? HTTPURLResponse,
                      (200..<300).contains(response.statusCode) else {
                    updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
                    continue
                }
                scheduleDeliveryTimeout(messageID: messageID, peerID: peerID, attempt: attempt)
            } catch {
                updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
            }
        }
    }

    private func transmitFile(_ fileData: Data, fileName: String, contentType: String,
                              messageID: UUID, to peerIDs: [String], attempts: [String: Int],
                              reply: MessageReply? = nil) async {
        guard let topic = relayTopic else {
            for peerID in peerIDs {
                if let attempt = attempts[peerID] {
                    updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
                }
            }
            return
        }

        let plaintext: Data
        if let reply {
            guard let wrapped = try? Self.wrapReplyAttachment(data: fileData, fileName: fileName,
                                                              contentType: contentType, reply: reply) else {
                for peerID in peerIDs {
                    if let attempt = attempts[peerID] {
                        updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
                    }
                }
                return
            }
            plaintext = wrapped
        } else {
            var legacyPayload = Data(fileName.utf8)
            legacyPayload.append(0)
            legacyPayload.append(contentsOf: contentType.utf8)
            legacyPayload.append(0)
            legacyPayload.append(fileData)
            plaintext = legacyPayload
        }

        for peerID in peerIDs {
            guard let attempt = attempts[peerID],
                  let name = relayNames[peerID],
                  let key = symmetricKeys[name],
                  let sealed = try? AES.GCM.seal(plaintext, using: key),
                  let encryptedData = sealed.combined else {
                if let attempt = attempts[peerID] {
                    updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
                }
                continue
            }

            var request = URLRequest(url: Self.relayBase.appendingPathComponent(topic))
            request.httpMethod = "PUT"
            request.setValue("encrypted-file.bin", forHTTPHeaderField: "Filename")
            request.setValue("\(Self.fileTitlePrefix):\(relayID):\(peerID):\(messageID.uuidString)", forHTTPHeaderField: "Title")
            request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
            request.httpBody = encryptedData

            do {
                let (_, response) = try await URLSession.shared.data(for: request)
                guard let response = response as? HTTPURLResponse,
                      (200..<300).contains(response.statusCode) else {
                    updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
                    continue
                }
                scheduleDeliveryTimeout(messageID: messageID, peerID: peerID, attempt: attempt)
            } catch {
                updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
            }
        }
    }

    static func wrapReplyAttachment(data: Data, fileName: String? = nil,
                                    contentType: String? = nil,
                                    reply: MessageReply) throws -> Data {
        let header = ReplyAttachmentHeader(format: "fathom-reply-attachment-v1",
                                           fileName: fileName, contentType: contentType,
                                           reply: reply)
        let headerData = try JSONEncoder().encode(header)
        guard headerData.count <= replyMetadataLimit else {
            throw FathomError.message("The reply details are too large to send.")
        }
        let length = UInt32(headerData.count)
        var payload = replyAttachmentMagic
        payload.append(contentsOf: [
            UInt8((length >> 24) & 0xff),
            UInt8((length >> 16) & 0xff),
            UInt8((length >> 8) & 0xff),
            UInt8(length & 0xff)
        ])
        payload.append(headerData)
        payload.append(data)
        return payload
    }

    static func unwrapReplyAttachment(_ data: Data) throws -> DecryptedReplyAttachment? {
        guard data.starts(with: replyAttachmentMagic) else { return nil }
        let lengthOffset = replyAttachmentMagic.count
        guard data.count >= lengthOffset + 4 else {
            throw FathomError.message("The encrypted reply details are invalid.")
        }
        let headerLength = (Int(data[lengthOffset]) << 24)
            | (Int(data[lengthOffset + 1]) << 16)
            | (Int(data[lengthOffset + 2]) << 8)
            | Int(data[lengthOffset + 3])
        let headerStart = lengthOffset + 4
        let dataStart = headerStart + headerLength
        guard headerLength > 0,
              headerLength <= replyMetadataLimit,
              dataStart <= data.count else {
            throw FathomError.message("The encrypted reply details are invalid.")
        }
        let headerData = data.subdata(in: headerStart..<dataStart)
        let header = try JSONDecoder().decode(ReplyAttachmentHeader.self, from: headerData)
        guard header.format == "fathom-reply-attachment-v1" else {
            throw FathomError.message("The encrypted reply details are invalid.")
        }
        return DecryptedReplyAttachment(
            fileName: header.fileName,
            contentType: header.contentType,
            reply: header.reply,
            data: data.subdata(in: dataStart..<data.count)
        )
    }

    static func encodeTextMessage(_ text: String, reply: MessageReply?) throws -> [UInt8] {
        guard let reply else { return Array(text.utf8) }
        let envelope = ReplyTextEnvelope(format: replyTextFormat, text: text, reply: reply)
        return Array(try JSONEncoder().encode(envelope))
    }

    static func decodeTextMessage(_ bytes: [UInt8]) -> (text: String, reply: MessageReply?) {
        if let envelope = try? JSONDecoder().decode(ReplyTextEnvelope.self, from: Data(bytes)),
           envelope.format == replyTextFormat {
            return (envelope.text, envelope.reply)
        }
        return (String(decoding: bytes, as: UTF8.self), nil)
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

    private func publishDelivery(_ payload: [String: Any]) async -> Bool {
        guard let topic = relayTopic,
              let body = try? JSONSerialization.data(withJSONObject: payload) else { return false }
        var request = URLRequest(url: Self.relayBase.appendingPathComponent(topic))
        request.httpMethod = "POST"
        request.httpBody = body
        do {
            let (_, response) = try await URLSession.shared.data(for: request)
            guard let response = response as? HTTPURLResponse else { return false }
            return (200..<300).contains(response.statusCode)
        } catch {
            return false
        }
    }

    private func updateDelivery(messageID: UUID, peerID: String, attempt: Int, state: MessageDeliveryState) {
        DispatchQueue.main.async {
            guard let index = self.messages.firstIndex(where: { $0.id == messageID }),
                  self.messages[index].deliveryAttempts[peerID] == attempt,
                  self.messages[index].recipientStates[peerID] != .delivered else { return }
            self.messages[index].recipientStates[peerID] = state
        }
    }

    private func markDelivered(messageID: UUID, peerID: String) {
        DispatchQueue.main.async {
            guard let index = self.messages.firstIndex(where: { $0.id == messageID }),
                  self.messages[index].recipientStates[peerID] != nil else { return }
            self.messages[index].recipientStates[peerID] = .delivered
        }
    }

    private func scheduleDeliveryTimeout(messageID: UUID, peerID: String, attempt: Int) {
        Task {
            try? await Task.sleep(nanoseconds: 30_000_000_000)
            self.updateDelivery(messageID: messageID, peerID: peerID, attempt: attempt, state: .failed)
        }
    }

    private func publishHello(re: Bool) async {
        let hello: [String: Any] = [
            "type": "hello",
            "from": relayID,
            "name": myName,
            "key": identity.publicKey.rawRepresentation.base64EncodedString(),
            "reactionActorID": localReactionActorID ?? "",
            "re": re
        ]
        await publish(hello)
    }

    private func streamOnce(generation: UUID) async {
        guard roomGeneration == generation, let topic = relayTopic else { return }
        var components = URLComponents(
            url: Self.relayBase.appendingPathComponent(topic).appendingPathComponent("sse"),
            resolvingAgainstBaseURL: false
        )
        let recentMessagesStart = Date().timeIntervalSince1970 - 600
        let clearedHistoryStart = (historyClearedAt?.timeIntervalSince1970 ?? 0) + 1
        let since = Int(max(recentMessagesStart, clearedHistoryStart))
        components?.queryItems = [URLQueryItem(name: "since", value: String(since))]
        guard let url = components?.url else { return }

        do {
            let (bytes, _) = try await URLSession.shared.bytes(from: url)
            for try await line in bytes.lines {
                guard roomGeneration == generation, !Task.isCancelled else { return }
                guard line.hasPrefix("data:") else { continue }
                let json = String(line.dropFirst(5)).trimmingCharacters(in: .whitespaces)
                guard let data = json.data(using: .utf8),
                      let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
                if let event = object["event"] as? String, event != "message" { continue }
                if let id = object["id"] as? String {
                    if seenMessageIDs.contains(id) { continue }
                    seenMessageIDs.insert(id)
                }
                if let title = object["title"] as? String,
                   let attachment = object["attachment"] as? [String: Any] {
                    if title.hasPrefix("\(Self.imageTitlePrefix):") {
                        await receiveImageAttachment(attachment, title: title, generation: generation)
                        continue
                    }
                    if title.hasPrefix("\(Self.fileTitlePrefix):") {
                        await receiveFileAttachment(attachment, title: title, generation: generation)
                        continue
                    }
                }
                guard let body = object["message"] as? String,
                      let payloadData = body.data(using: .utf8),
                      let payload = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else { continue }
                await handleRelay(payload, generation: generation)
            }
        } catch {
            // Connection dropped or the phone went offline: try again next loop.
        }
    }

    private func handleRelay(_ payload: [String: Any], generation: UUID) async {
        guard roomGeneration == generation,
              let type = payload["type"] as? String,
              let from = payload["from"] as? String,
              from != relayID else { return }

        switch type {
        case "hello":
            guard let keyText = payload["key"] as? String else { return }
            let name = payload["name"] as? String ?? from
            relayNames[from] = name
            if let actorIDText = payload["reactionActorID"] as? String,
               let actorID = UUID(uuidString: actorIDText)?.uuidString.lowercased(),
               actorID != localReactionActorID {
                let stalePeerIDs = relayReactionIDs
                    .filter { $0.key != from && $0.value == actorID }
                    .map(\.key)
                for stalePeerID in stalePeerIDs {
                    relayReactionIDs.removeValue(forKey: stalePeerID)
                }
                relayReactionIDs[from] = actorID
            } else {
                relayReactionIDs.removeValue(forKey: from)
            }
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
            let messageID = (payload["messageID"] as? String).flatMap { UUID(uuidString: $0) }
            await deliver(wire: wire, from: from, name: name, messageID: messageID, generation: generation)

        case "ack":
            guard payload["to"] as? String == relayID,
                  let messageIDText = payload["messageID"] as? String,
                  let messageID = UUID(uuidString: messageIDText),
                  let wire = payload["wire"] as? String,
                  let name = relayNames[from],
                  let key = keyBytes(for: name),
                  let parsed = try? FathomCipher.parseWire(wire),
                  let plaintext = try? FathomCipher.decrypt(key: key, nonce: parsed.nonce,
                                                           tag: parsed.tag, ciphertext: parsed.ciphertext),
                  String(decoding: plaintext, as: UTF8.self) == "FATHOM-ACK-v1:\(messageID.uuidString)" else { return }
            markDelivered(messageID: messageID, peerID: from)

        case "reaction":
            await receiveReaction(payload, from: from, generation: generation)

        default:
            break
        }
    }

    private func receiveReaction(_ payload: [String: Any], from peerID: String, generation: UUID) async {
        guard roomGeneration == generation,
              payload["to"] as? String == relayID,
              let wire = payload["wire"] as? String,
              let name = relayNames[peerID],
              let expectedActorID = relayReactionIDs[peerID],
              let key = keyBytes(for: name),
              let parsed = try? FathomCipher.parseWire(wire),
              let plaintext = try? FathomCipher.decrypt(key: key, nonce: parsed.nonce,
                                                        tag: parsed.tag, ciphertext: parsed.ciphertext),
              let event = try? JSONDecoder().decode(MessageReactionEvent.self, from: Data(plaintext)),
              event.format == Self.reactionEventFormat,
              event.actorID == expectedActorID,
              event.actorID != localReactionActorID,
              Self.availableReactions.contains(event.emoji),
              event.revision > 0,
              event.revision <= Self.maxReactionRevision else { return }

        let reaction = MessageReaction(emoji: event.emoji, actorID: event.actorID,
                                       revision: event.revision, isActive: event.isActive)
        DispatchQueue.main.async {
            guard self.roomGeneration == generation,
                  let index = self.messages.firstIndex(where: { $0.id == event.messageID }),
                  self.messages[index].verified else { return }
            let updated = Self.applyingReaction(reaction, to: self.messages[index].reactions)
            guard updated != self.messages[index].reactions else { return }
            self.messages[index].reactions = updated
            self.persistCurrentRoomHistory()
        }
    }

    private func receiveImageAttachment(_ attachment: [String: Any], title: String, generation: UUID) async {
        guard roomGeneration == generation, let roomID = historyRoomID else { return }
        let parts = title.split(separator: ":", omittingEmptySubsequences: false)
        guard (parts.count == 3 || parts.count == 4),
              parts[0] == Substring(Self.imageTitlePrefix) else { return }
        let senderID = String(parts[1])
        let recipientID = String(parts[2])
        let messageID: UUID?
        if parts.count == 4 {
            guard let parsedID = UUID(uuidString: String(parts[3])) else { return }
            messageID = parsedID
        } else {
            messageID = nil
        }
        guard senderID != relayID,
              recipientID == relayID,
              let senderName = relayNames[senderID],
              let key = symmetricKeys[senderName],
              let size = attachment["size"] as? Int,
              size >= Self.imageEnvelopeOverhead,
              size <= Self.maxImageBytes + Self.imageEnvelopeOverhead + Self.replyMetadataLimit + Self.replyAttachmentOverhead,
              let urlString = attachment["url"] as? String,
              let url = URL(string: urlString),
              url.scheme == "https",
              url.host == Self.relayBase.host,
              url.path.hasPrefix("/file/") else { return }

        do {
            let (encryptedData, response) = try await URLSession.shared.data(from: url)
            guard let response = response as? HTTPURLResponse,
                  (200..<300).contains(response.statusCode),
                  encryptedData.count >= Self.imageEnvelopeOverhead,
                  encryptedData.count <= Self.maxImageBytes + Self.imageEnvelopeOverhead + Self.replyMetadataLimit + Self.replyAttachmentOverhead else {
                throw URLError(.badServerResponse)
            }

            let sealedBox = try AES.GCM.SealedBox(combined: encryptedData)
            let decryptedData = try AES.GCM.open(sealedBox, using: key)
            let replyPayload = try Self.unwrapReplyAttachment(decryptedData)
            let imageData = replyPayload?.data ?? decryptedData
            guard imageData.count <= Self.maxImageBytes,
                  roomGeneration == generation else {
                throw FathomError.message("The decrypted photo is too large or the room changed.")
            }
            if let messageID {
                if receivedDeliveryIDs.insert(messageID).inserted {
                    appendMessage(PeerMessage(text: "", name: senderName, incoming: true,
                                              verified: true, imageData: imageData,
                                              reply: replyPayload?.reply),
                                  roomID: roomID, generation: generation)
                }
                await sendAcknowledgement(messageID: messageID, to: senderID, name: senderName)
            } else {
                appendMessage(PeerMessage(text: "", name: senderName, incoming: true,
                                          verified: true, imageData: imageData,
                                          reply: replyPayload?.reply),
                              roomID: roomID, generation: generation)
            }
        } catch {
            DispatchQueue.main.async {
                guard self.roomGeneration == generation else { return }
                self.status = "Couldn’t download or verify the photo from \(senderName)."
            }
        }
    }

    private func receiveFileAttachment(_ attachment: [String: Any], title: String, generation: UUID) async {
        guard roomGeneration == generation, let roomID = historyRoomID else { return }
        let parts = title.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 4,
              parts[0] == Substring(Self.fileTitlePrefix),
              let messageID = UUID(uuidString: String(parts[3])) else { return }
        let senderID = String(parts[1])
        let recipientID = String(parts[2])
        guard senderID != relayID,
              recipientID == relayID,
              let senderName = relayNames[senderID],
              let key = symmetricKeys[senderName],
              let size = attachment["size"] as? Int,
              size >= 2,
              size <= Self.maxFileBytes + Self.fileEnvelopeOverhead,
              let urlString = attachment["url"] as? String,
              let url = URL(string: urlString),
              url.scheme == "https",
              url.host == Self.relayBase.host,
              url.path.hasPrefix("/file/") else { return }

        do {
            let (encryptedData, response) = try await URLSession.shared.data(from: url)
            guard let response = response as? HTTPURLResponse,
                  (200..<300).contains(response.statusCode),
                  encryptedData.count >= 28,
                  encryptedData.count <= Self.maxFileBytes + Self.fileEnvelopeOverhead else {
                throw URLError(.badServerResponse)
            }

            let sealedBox = try AES.GCM.SealedBox(combined: encryptedData)
            let decryptedData = try AES.GCM.open(sealedBox, using: key)
            let replyPayload = try Self.unwrapReplyAttachment(decryptedData)
            let fileName: String
            let contentType: String
            let fileData: Data
            if let replyPayload {
                guard let wrappedFileName = replyPayload.fileName,
                      !wrappedFileName.isEmpty,
                      wrappedFileName.utf8.count <= 4096,
                      let wrappedContentType = replyPayload.contentType,
                      wrappedContentType.utf8.count <= 4096 else {
                    throw FathomError.message("The encrypted file details are invalid.")
                }
                fileName = wrappedFileName
                contentType = wrappedContentType
                fileData = replyPayload.data
            } else {
                guard let nameSeparator = decryptedData.firstIndex(of: 0) else {
                    throw FathomError.message("The encrypted file details are invalid.")
                }
                let contentTypeStart = decryptedData.index(after: nameSeparator)
                guard let typeSeparator = decryptedData[contentTypeStart...].firstIndex(of: 0),
                      let legacyFileName = String(data: decryptedData[..<nameSeparator], encoding: .utf8),
                      !legacyFileName.isEmpty,
                      legacyFileName.utf8.count <= 4096,
                      let legacyContentType = String(data: decryptedData[contentTypeStart..<typeSeparator], encoding: .utf8),
                      legacyContentType.utf8.count <= 4096 else {
                    throw FathomError.message("The encrypted file details are invalid.")
                }
                fileName = legacyFileName
                contentType = legacyContentType
                fileData = Data(decryptedData[decryptedData.index(after: typeSeparator)...])
            }
            guard fileData.count <= Self.maxFileBytes, roomGeneration == generation else {
                throw FathomError.message("The decrypted file is too large or the room changed.")
            }

            if receivedDeliveryIDs.insert(messageID).inserted {
                appendMessage(PeerMessage(id: messageID, text: "", name: senderName, incoming: true,
                                          verified: true, fileName: fileName, fileData: fileData,
                                          contentType: contentType, reply: replyPayload?.reply),
                              roomID: roomID, generation: generation)
            }
            await sendAcknowledgement(messageID: messageID, to: senderID, name: senderName)
        } catch {
            DispatchQueue.main.async {
                guard self.roomGeneration == generation else { return }
                self.status = "Couldn’t download or verify the file from \(senderName)."
            }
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
                let codeChanged = self.connected[index].safetyCode != code
                self.connected[index].safetyCode = code
                if codeChanged {
                    self.connected[index].isVerified = false
                    self.status = "The safety code for \(name) changed. Compare it again before trusting this peer."
                }
            } else {
                self.connected.append(ConnectedPeer(name: name, safetyCode: code))
                self.status = "Connected to \(name). Compare the full safety code on both devices."
            }
        }
        return true
    }

    private func keyBytes(for name: String) -> [UInt8]? {
        guard let key = symmetricKeys[name] else { return nil }
        return key.withUnsafeBytes { Array($0) }
    }

    /// A full SHA-256 fingerprint of both public keys, in a fixed order, so
    /// both phones compute the same safety code.
    static func safetyCode(_ first: Data, _ second: Data) -> String {
        let orderedKeys = [first, second].sorted { $0.lexicographicallyPrecedes($1) }
        var input = Data("FATHOM-PEER-SAFETY-CODE-v2".utf8)
        orderedKeys.forEach { input.append($0) }
        let digest = SHA256.hash(data: input)
        let characters = Array(digest.map { String(format: "%02X", $0) }.joined())
        return stride(from: 0, to: characters.count, by: 4)
            .map { String(characters[$0..<min($0 + 4, characters.count)]) }
            .joined(separator: " ")
    }

    // MARK: - Receiving

    private func sendAcknowledgement(messageID: UUID, to peerID: String, name: String) async {
        guard let key = keyBytes(for: name) else { return }
        let plaintext = Array("FATHOM-ACK-v1:\(messageID.uuidString)".utf8)
        let wire = FathomCipher.encryptToWire(key: key, nonce: FathomCipher.randomNonce(), plaintext: plaintext)
        let payload: [String: Any] = [
            "type": "ack", "from": relayID, "to": peerID,
            "messageID": messageID.uuidString, "wire": wire
        ]
        await publish(payload)
    }

    private func deliver(wire: String, from peerID: String, name: String, messageID: UUID?, generation: UUID) async {
        guard roomGeneration == generation, let roomID = historyRoomID else { return }
        guard let key = keyBytes(for: name),
              let parsed = try? FathomCipher.parseWire(wire),
              let bytes = try? FathomCipher.decrypt(key: key, nonce: parsed.nonce,
                                                    tag: parsed.tag, ciphertext: parsed.ciphertext) else {
            DispatchQueue.main.async {
                guard self.roomGeneration == generation else { return }
                self.messages.append(PeerMessage(text: "A message from \(name) could not be verified.",
                                                 name: name, incoming: true, verified: false))
            }
            return
        }
        guard roomGeneration == generation else { return }

        let decoded = Self.decodeTextMessage(bytes)
        if let messageID {
            if receivedDeliveryIDs.insert(messageID).inserted {
                appendMessage(PeerMessage(text: decoded.text, name: name, incoming: true,
                                          verified: true, reply: decoded.reply),
                              roomID: roomID, generation: generation)
            }
            await sendAcknowledgement(messageID: messageID, to: peerID, name: name)
        } else {
            appendMessage(PeerMessage(text: decoded.text, name: name, incoming: true,
                                      verified: true, reply: decoded.reply),
                          roomID: roomID, generation: generation)
        }
    }
}
