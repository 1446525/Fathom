//
//  FathomTests.swift
//  FathomTests
//

import Testing
@testable import Fathom

struct FathomTests {

    @Test func safetyCodeIsSymmetricAndUsesFullFingerprint() {
        let firstKey = Data(repeating: 0x11, count: 32)
        let secondKey = Data(repeating: 0xA7, count: 32)
        let code = PeerChat.safetyCode(firstKey, secondKey)

        #expect(code == PeerChat.safetyCode(secondKey, firstKey))
        #expect(code.split(separator: " ").count == 16)
        #expect(code != PeerChat.safetyCode(firstKey, Data(repeating: 0xA8, count: 32)))
    }

    @Test func deliveryStateWaitsForAllRecipientsAndReportsFailure() {
        var message = PeerMessage(text: "hello", name: "me", incoming: false, verified: true,
                                  recipientStates: ["peer-a": .sending, "peer-b": .failed])
        #expect(message.deliveryState == .sending)

        message.recipientStates["peer-a"] = .delivered
        #expect(message.deliveryState == .failed)

        message.recipientStates["peer-b"] = .delivered
        #expect(message.deliveryState == .delivered)
    }

    @Test func textReplyEnvelopeRoundTripsAndLegacyTextRemainsUnchanged() throws {
        let reply = MessageReply(messageID: UUID(), senderName: "Fathom-1234", preview: "Earlier message")
        let encodedReply = try PeerChat.encodeTextMessage("A reply", reply: reply)
        let decodedReply = PeerChat.decodeTextMessage(encodedReply)
        #expect(decodedReply.text == "A reply")
        #expect(decodedReply.reply == reply)

        let legacyText = "An older message format"
        let encodedLegacy = try PeerChat.encodeTextMessage(legacyText, reply: nil)
        let decodedLegacy = PeerChat.decodeTextMessage(encodedLegacy)
        #expect(decodedLegacy.text == legacyText)
        #expect(decodedLegacy.reply == nil)
    }

    @Test func attachmentReplyEnvelopePreservesAttachmentAndQuote() throws {
        let data = Data([0x00, 0x7F, 0xFF, 0x20])
        let reply = MessageReply(messageID: UUID(), senderName: "peer", preview: "See this file")
        let wrapped = try PeerChat.wrapReplyAttachment(data: data, fileName: "notes.pdf",
                                                       contentType: "application/pdf", reply: reply)
        let decoded = try #require(PeerChat.unwrapReplyAttachment(wrapped))
        #expect(decoded.data == data)
        #expect(decoded.fileName == "notes.pdf")
        #expect(decoded.contentType == "application/pdf")
        #expect(decoded.reply == reply)
        #expect(try PeerChat.unwrapReplyAttachment(data).map(\.data) == nil)
    }

    @Test func reactionEventsAreEncryptedAndRoundTrip() throws {
        let event = MessageReactionEvent(format: PeerChat.reactionEventFormat,
                                         messageID: UUID(), emoji: "❤️",
                                         actorID: UUID().uuidString.lowercased(),
                                         revision: 1, isActive: true)
        let plaintext = try JSONEncoder().encode(event)
        let key = [UInt8](repeating: 0x5A, count: 32)
        let wire = FathomCipher.encryptToWire(key: key, nonce: FathomCipher.randomNonce(),
                                              plaintext: Array(plaintext))
        #expect(!wire.contains(event.emoji))

        let parsed = try FathomCipher.parseWire(wire)
        let decrypted = try FathomCipher.decrypt(key: key, nonce: parsed.nonce,
                                                 tag: parsed.tag, ciphertext: parsed.ciphertext)
        #expect(try JSONDecoder().decode(MessageReactionEvent.self, from: Data(decrypted)) == event)
    }

    @Test func reactionStateIgnoresStaleEventsAndAppliesRemoval() {
        let active = MessageReaction(emoji: "👍", actorID: "actor", revision: 2, isActive: true)
        let staleRemoval = MessageReaction(emoji: "👍", actorID: "actor", revision: 1, isActive: false)
        #expect(PeerChat.applyingReaction(staleRemoval, to: [active]) == [active])

        let removal = MessageReaction(emoji: "👍", actorID: "actor", revision: 3, isActive: false)
        #expect(PeerChat.applyingReaction(removal, to: [active]) == [removal])
    }

    @Test func oldStoredHistoryWithoutReplyDecodes() throws {
        let legacyRecord: [String: Any] = [
            "id": UUID().uuidString,
            "text": "older saved message",
            "name": "peer",
            "incoming": true,
            "verified": true
        ]
        let data = try JSONSerialization.data(withJSONObject: legacyRecord)
        let message = try JSONDecoder().decode(StoredPeerMessage.self, from: data).peerMessage
        #expect(message.text == "older saved message")
        #expect(message.reply == nil)
        #expect(message.reactions.isEmpty)
    }

    @Test func storedHistoryRecordPreservesTextPhotoAndFileData() throws {
        let imageData = Data([0x00, 0x7F, 0xFF])
        let fileData = Data("encrypted file history".utf8)
        let reply = MessageReply(messageID: UUID(), senderName: "me", preview: "Earlier message")
        let reactions = [MessageReaction(emoji: "👍", actorID: "actor-a", revision: 2, isActive: true),
                         MessageReaction(emoji: "❤️", actorID: "actor-b", revision: 1, isActive: true)]
        let message = PeerMessage(text: "saved text", name: "peer", incoming: true,
                                  verified: true, imageData: imageData,
                                  fileName: "report.pdf", fileData: fileData,
                                  contentType: "application/pdf", reply: reply,
                                  reactions: reactions)
        let encoded = try JSONEncoder().encode(StoredPeerMessage(message))
        let restored = try JSONDecoder().decode(StoredPeerMessage.self, from: encoded).peerMessage

        #expect(restored.id == message.id)
        #expect(restored.text == message.text)
        #expect(restored.name == message.name)
        #expect(restored.incoming == message.incoming)
        #expect(restored.imageData == imageData)
        #expect(restored.fileName == "report.pdf")
        #expect(restored.fileData == fileData)
        #expect(restored.contentType == "application/pdf")
        #expect(restored.reply == reply)
        #expect(restored.reactions == reactions)
    }

}
