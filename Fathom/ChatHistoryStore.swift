//
//  ChatHistoryStore.swift
//  Fathom
//

import Foundation
import CryptoKit
import Security

struct StoredPeerMessage: Codable {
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
    let reactions: [MessageReaction]?

    init(_ message: PeerMessage) {
        id = message.id
        text = message.text
        name = message.name
        incoming = message.incoming
        verified = message.verified
        imageData = message.imageData
        fileName = message.fileName
        fileData = message.fileData
        contentType = message.contentType
        reply = message.reply
        reactions = message.reactions
    }

    var peerMessage: PeerMessage {
        PeerMessage(id: id, text: text, name: name, incoming: incoming,
                    verified: verified, imageData: imageData, fileName: fileName,
                    fileData: fileData, contentType: contentType, reply: reply,
                    reactions: reactions ?? [])
    }
}

final class ChatHistoryStore {
    private let queue = DispatchQueue(label: "Fathom.ChatHistoryStore")

    func load(roomID: String, completion: @escaping (Result<[PeerMessage], Error>) -> Void) {
        queue.async {
            do {
                completion(.success(try self.loadFromDisk(roomID: roomID)))
            } catch {
                completion(.failure(error))
            }
        }
    }

    func save(messages: [PeerMessage], roomID: String, completion: ((Bool) -> Void)? = nil) {
        let records = messages.map(StoredPeerMessage.init)
        queue.async {
            do {
                let plaintext = try JSONEncoder().encode(records)
                guard let key = try self.encryptionKey(roomID: roomID, createIfMissing: true) else {
                    completion?(false)
                    return
                }
                let box = try AES.GCM.seal(plaintext, using: key, authenticating: Data(roomID.utf8))
                guard let encrypted = box.combined else {
                    completion?(false)
                    return
                }
                let directory = try self.historyDirectory()
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: nil)
                try encrypted.write(to: directory.appendingPathComponent("\(roomID).fathom-history"), options: .atomic)
                completion?(true)
            } catch {
                completion?(false)
            }
        }
    }

    func erase(roomID: String, completion: ((Bool) -> Void)? = nil) {
        queue.async {
            do {
                let url = try self.historyDirectory().appendingPathComponent("\(roomID).fathom-history")
                if FileManager.default.fileExists(atPath: url.path) {
                    try FileManager.default.removeItem(at: url)
                }
                let service = "\(Bundle.main.bundleIdentifier ?? "Fathom").chat-history"
                let keyQuery: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: service,
                    kSecAttrAccount as String: "chat-history-encryption-key.\(roomID)"
                ]
                let keyStatus = SecItemDelete(keyQuery as CFDictionary)
                guard keyStatus == errSecSuccess || keyStatus == errSecItemNotFound else {
                    throw HistoryStoreError.keychainUnavailable
                }
                completion?(true)
            } catch {
                completion?(false)
            }
        }
    }

    private func loadFromDisk(roomID: String) throws -> [PeerMessage] {
        let url = try historyDirectory().appendingPathComponent("\(roomID).fathom-history")
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        let encrypted = try Data(contentsOf: url, options: .mappedIfSafe)
        guard let key = try encryptionKey(roomID: roomID, createIfMissing: false) else {
            throw HistoryStoreError.missingEncryptionKey
        }
        let box = try AES.GCM.SealedBox(combined: encrypted)
        let plaintext = try AES.GCM.open(box, using: key, authenticating: Data(roomID.utf8))
        return try JSONDecoder().decode([StoredPeerMessage].self, from: plaintext).map(\.peerMessage)
    }

    private func historyDirectory() throws -> URL {
        guard let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            throw HistoryStoreError.storageUnavailable
        }
        return support
            .appendingPathComponent("Fathom", isDirectory: true)
            .appendingPathComponent("ChatHistory", isDirectory: true)
    }

    private func encryptionKey(roomID: String, createIfMissing: Bool) throws -> SymmetricKey? {
        let service = "\(Bundle.main.bundleIdentifier ?? "Fathom").chat-history"
        let account = "chat-history-encryption-key.\(roomID)"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            guard let data = result as? Data, data.count == 32 else {
                throw HistoryStoreError.invalidEncryptionKey
            }
            return SymmetricKey(data: data)
        }
        guard status == errSecItemNotFound else { throw HistoryStoreError.keychainUnavailable }
        guard createIfMissing else { return nil }

        let newKey = SymmetricKey(size: .bits256)
        let keyData = newKey.withUnsafeBytes { Data($0) }
        var addQuery = query
        addQuery.removeValue(forKey: kSecReturnData as String)
        addQuery.removeValue(forKey: kSecMatchLimit as String)
        addQuery[kSecValueData as String] = keyData
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            return try encryptionKey(roomID: roomID, createIfMissing: false)
        }
        guard addStatus == errSecSuccess else { throw HistoryStoreError.keychainUnavailable }
        return newKey
    }

    private enum HistoryStoreError: Error {
        case missingEncryptionKey
        case invalidEncryptionKey
        case keychainUnavailable
        case storageUnavailable
    }
}
