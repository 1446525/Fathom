//
//  ContentView.swift
//  Fathom
//

import SwiftUI
import UIKit
import PhotosUI
import ImageIO
import QuickLook
import UniformTypeIdentifiers

struct ContentView: View {
    enum Mode: String, CaseIterable, Identifiable {
        case encode = "Encode"
        case decode = "Decode"
        case chat = "Chat"
        case test = "Test"

        var id: String { rawValue }
    }

    @State private var isRevealed = false
    @State private var mode: Mode = .encode
    @State private var passphrase = ""
    @State private var showPassphrase = false

    @State private var plaintext = ""
    @State private var encodedWire = ""
    @State private var encodeStatus = "Enter a passphrase, then tap Encrypt."
    @State private var encodeIsError = false

    @State private var wireToDecode = ""
    @State private var decodedPlaintext = ""
    @State private var decodeStatus = "Enter the matching passphrase, paste a wire string, and tap Decrypt."
    @State private var decodeIsError = false

    @State private var draft = ""
    @State private var pendingReply: MessageReply?
    @State private var messageSearchText = ""
    @State private var selectedPhoto: PhotosPickerItem?
    @State private var isSendingImage = false
    @State private var imageSendStatus: String?
    @State private var imageSendFailed = false
    @State private var showFileImporter = false
    @State private var isSendingFile = false
    @State private var fileSendStatus: String?
    @State private var fileSendFailed = false
    @State private var previewFileURL: URL?
    @State private var photoViewerItem: PhotoViewerItem?
    @State private var roomCode = ""
    @State private var roomCodeCopied = false
    @State private var showClearHistoryConfirmation = false
    @StateObject private var chat = PeerChat()

    @State private var testLines: [String] = []
    @State private var testing = false

    var body: some View {
        Group {
            if isRevealed {
                secureInterface
                    .transition(.opacity)
            } else {
                CalculatorView {
                    withAnimation(.easeInOut(duration: 0.25)) {
                        isRevealed = true
                    }
                }
                .transition(.opacity)
            }
        }
    }

    private var secureInterface: some View {
        NavigationStack {
            ScrollViewReader { scrollProxy in
                Form {
                Section {
                    Picker("Mode", selection: $mode) {
                        ForEach(Mode.allCases) { item in
                            Text(item.rawValue).tag(item)
                        }
                    }
                    .pickerStyle(.segmented)
                }

                if mode == .encode || mode == .decode {
                    passphraseSection
                }

                switch mode {
                case .encode:
                    encodeSection
                case .decode:
                    decodeSection
                case .chat:
                    chatSection(scrollProxy: scrollProxy)
                case .test:
                    testSection
                }
            }
            .navigationTitle("FATHOM-256")
            .confirmationDialog("Clear this room’s saved history?", isPresented: $showClearHistoryConfirmation, titleVisibility: .visible) {
                Button("Clear Saved History", role: .destructive) {
                    chat.clearCurrentRoomHistory()
                }
                Button("Cancel", role: .cancel) { }
            } message: {
                Text("This permanently removes saved messages, photos and files for this room from this device.")
            }
            .fileImporter(isPresented: $showFileImporter, allowedContentTypes: [.item],
                          allowsMultipleSelection: false) { result in
                handleFileImport(result, reply: pendingReply)
            }
            .quickLookPreview($previewFileURL)
            .fullScreenCover(item: $photoViewerItem) { item in
                PhotoFullScreenViewer(image: item.image)
            }
            .onChange(of: previewFileURL) { oldURL, newURL in
                if oldURL != nil, newURL == nil, let oldURL {
                    try? FileManager.default.removeItem(at: oldURL)
                }
            }
            }
        }
    }

    // MARK: - Passphrase

    private var passphraseSection: some View {
        Section {
            Group {
                if showPassphrase {
                    TextField("Enter a passphrase", text: $passphrase)
                } else {
                    SecureField("Enter a passphrase", text: $passphrase)
                }
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            Toggle("Show passphrase", isOn: $showPassphrase)
            Text("Use the same passphrase when decrypting. It isn’t saved by the app.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        } header: {
            Text("Encryption passphrase")
        } footer: {
            Text("FATHOM-256 is experimental and hasn’t been independently audited. Don’t use it for highly sensitive information.")
        }
    }

    // MARK: - Encode

    @ViewBuilder
    private var encodeSection: some View {
        Section {
            ZStack(alignment: .topLeading) {
                TextEditor(text: $plaintext)
                    .scrollContentBackground(.hidden)
                if plaintext.isEmpty {
                    Text("Write a message to encrypt")
                        .foregroundStyle(.tertiary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 8)
                        .allowsHitTesting(false)
                }
            }
            .frame(minHeight: 110)
            HStack {
                Text("\(plaintext.utf8.count) bytes")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Clear") {
                    plaintext = ""
                }
                .font(.footnote)
            }
            Button("Encrypt") {
                encrypt()
            }
            .buttonStyle(.borderedProminent)
            .disabled(passphrase.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        } header: {
            Text("Plaintext")
        } footer: {
            Text(encodeStatus)
                .foregroundStyle(encodeIsError ? Color.red : Color.secondary)
        }

        Section {
            if encodedWire.isEmpty {
                Text("No result yet.")
                    .foregroundStyle(.tertiary)
            } else {
                TextEditor(text: $encodedWire)
                    .font(.system(.footnote, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .frame(minHeight: 110)
                HStack {
                    Button {
                        UIPasteboard.general.string = encodedWire
                        encodeStatus = "Copied \(encodedWire.count) characters to the clipboard."
                        encodeIsError = false
                    } label: {
                        Label("Copy", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    Spacer()
                    Button("Open in Decode") {
                        wireToDecode = encodedWire
                        decodedPlaintext = ""
                        mode = .decode
                    }
                    .buttonStyle(.bordered)
                }
            }
        } header: {
            Text("Wire string")
        } footer: {
            Text("fathom1:nonce:tag:ciphertext — one line to send, nonce included. A fresh random nonce is generated for every message.")
        }
    }

    // MARK: - Decode

    @ViewBuilder
    private var decodeSection: some View {
        Section {
            TextEditor(text: $wireToDecode)
                .font(.system(.footnote, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .frame(minHeight: 120)
            HStack {
                Button {
                    if let pasted = UIPasteboard.general.string {
                        wireToDecode = pasted
                        decodeStatus = "Pasted \(pasted.count) characters."
                        decodeIsError = false
                    } else {
                        decodeStatus = "The clipboard is empty."
                        decodeIsError = true
                    }
                } label: {
                    Label("Paste", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(.bordered)
                Spacer()
                Button("Clear") {
                    wireToDecode = ""
                    decodedPlaintext = ""
                    decodeStatus = "Enter the matching passphrase, paste a wire string, and tap Decrypt."
                    decodeIsError = false
                }
                .font(.footnote)
            }
            Button("Decrypt & verify") {
                decrypt()
            }
            .buttonStyle(.borderedProminent)
            .disabled(
                passphrase.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    || wireToDecode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            )
        } header: {
            Text("Wire string")
        } footer: {
            Text(decodeStatus)
                .foregroundStyle(decodeIsError ? Color.red : Color.secondary)
        }

        Section {
            if decodedPlaintext.isEmpty {
                Text("Nothing decoded yet.")
                    .foregroundStyle(.tertiary)
            } else {
                Text(decodedPlaintext)
                    .textSelection(.enabled)
                Button {
                    UIPasteboard.general.string = decodedPlaintext
                    decodeStatus = "Copied the plaintext to the clipboard."
                    decodeIsError = false
                } label: {
                    Label("Copy plaintext", systemImage: "doc.on.doc")
                }
                .buttonStyle(.bordered)
            }
        } header: {
            Text("Decoded message")
        } footer: {
            Text("The tag is checked before anything is shown. A wrong passphrase or an edited wire string is refused.")
        }
    }

    // MARK: - Chat

    @ViewBuilder
    private func chatSection(scrollProxy: ScrollViewProxy) -> some View {
        Section {
            TextField("Room code", text: $roomCode)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .onChange(of: roomCode) { _, _ in
                    roomCodeCopied = false
                }
            HStack {
                Button(chat.isJoined ? "Leave" : "Join room") {
                    pendingReply = nil
                    if chat.isJoined {
                        chat.leaveRoom()
                    } else {
                        chat.join(room: roomCode)
                    }
                }
                .buttonStyle(.borderedProminent)

                Button {
                    createRoom()
                } label: {
                    Label("Create room", systemImage: "plus")
                }
                .buttonStyle(.bordered)
                .disabled(chat.isJoined)
            }
            if !roomCode.isEmpty {
                HStack {
                    Text(chat.isJoined ? "Share this code" : "Room code")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        UIPasteboard.general.string = roomCode
                        roomCodeCopied = true
                    } label: {
                        Label(roomCodeCopied ? "Copied" : "Copy code", systemImage: roomCodeCopied ? "checkmark" : "doc.on.doc")
                    }
                    .buttonStyle(.borderless)
                }
                .font(.footnote)
            }
            Text(chat.status)
                .font(.footnote)
                .foregroundStyle(.secondary)
            if chat.isJoined && chat.hasHistoryRoom {
                Button(role: .destructive) {
                    showClearHistoryConfirmation = true
                } label: {
                    Label("Clear saved history", systemImage: "trash")
                }
                .disabled(chat.isRestoringHistory)
            }
        } header: {
            Text("Room")
        } footer: {
            Text("Create a room and share its code, or enter a code to join. It works on any network: Wi-Fi, 5G, 4G or LTE. Only a hash of the code reaches the relay, and messages leave the phone sealed.")
        }

        if chat.isJoined && (chat.connected.isEmpty || chat.connected.contains(where: { !$0.isVerified })) {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Label("Identity verification required", systemImage: "exclamationmark.shield.fill")
                        .font(.headline)
                        .foregroundStyle(.orange)
                    if chat.connected.isEmpty {
                        Text("No peer identities have been verified yet. Compare each peer’s safety code before trusting the room.")
                    } else {
                        let names = chat.connected.filter { !$0.isVerified }.map(\.name).joined(separator: ", ")
                        Text("Unverified: \(names). Compare the complete safety code on both devices before trusting these peers.")
                    }
                }
                .padding(.vertical, 4)
            }
        }

        if !chat.connected.isEmpty {
            Section {
                ForEach(chat.connected) { peer in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text(peer.name)
                            Spacer()
                            Label(peer.isVerified ? "Verified" : "Unverified",
                                  systemImage: peer.isVerified ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(peer.isVerified ? Color.green : Color.orange)
                        }
                        Text(peer.safetyCode ?? "Exchanging keys…")
                            .font(.system(.footnote, design: .monospaced))
                            .textSelection(.enabled)
                            .foregroundStyle(.secondary)
                        if let safetyCode = peer.safetyCode, !peer.isVerified {
                            Button("I compared the code") {
                                chat.confirmPeer(name: peer.name, safetyCode: safetyCode)
                            }
                            .buttonStyle(.bordered)
                            .accessibilityHint("Confirms this peer only after you compare every group of the safety code with their device.")
                        }
                    }
                    .padding(.vertical, 3)
                }
            } header: {
                Text("Connected")
            } footer: {
                Text("Compare all 16 groups of this 256-bit safety code on both devices. Confirm a peer only when every group matches; a changed code requires a new comparison.")
            }
        }

        if !chat.messages.isEmpty {
            Section {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                    TextField("Search messages and files", text: $messageSearchText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityLabel("Search room messages and file names")
                        .accessibilityHint("Filters this room’s conversation as you type.")
                    if !messageSearchText.isEmpty {
                        Button {
                            messageSearchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Clear search")
                    }
                }
                if filteredMessages.isEmpty {
                    Text("No messages match “\(messageSearchText.trimmingCharacters(in: .whitespacesAndNewlines))”.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(filteredMessages) { message in
                        messageRow(message, scrollProxy: scrollProxy)
                            .id(message.id)
                    }
                }
            } header: {
                Text("Messages")
            }
        }

        Section {
            HStack {
                PhotosPicker(selection: $selectedPhoto, matching: .images) {
                    Label("Photo", systemImage: "photo")
                }
                .buttonStyle(.borderless)
                .disabled(chat.connected.isEmpty || isSendingImage)
                .onChange(of: selectedPhoto) { _, item in
                    guard let item else { return }
                    let reply = pendingReply
                    Task { await loadAndSendImage(item, reply: reply) }
                }
                Button {
                    showFileImporter = true
                } label: {
                    Label("File", systemImage: "doc")
                }
                .buttonStyle(.borderless)
                .disabled(chat.connected.isEmpty || isSendingFile)
                if isSendingImage || isSendingFile {
                    ProgressView()
                        .controlSize(.small)
                        .accessibilityLabel(isSendingFile ? "Sending encrypted file" : "Sending encrypted photo")
                }
                Spacer()
            }

            if let pendingReply {
                replyComposerPreview(pendingReply)
            }

            HStack {
                TextField("Message", text: $draft)
                    .textInputAutocapitalization(.sentences)
                Button("Send") {
                    chat.send(draft, reply: pendingReply)
                    draft = ""
                    pendingReply = nil
                }
                .buttonStyle(.borderedProminent)
                .disabled(draft.isEmpty || chat.connected.isEmpty)
            }

            if let imageSendStatus {
                Text(imageSendStatus)
                    .font(.footnote)
                    .foregroundStyle(imageSendFailed ? Color.red : Color.secondary)
            }
            if let fileSendStatus {
                Text(fileSendStatus)
                    .font(.footnote)
                    .foregroundStyle(fileSendFailed ? Color.red : Color.secondary)
            }
        } footer: {
            Text("Text, photos and files are encrypted on this device before they reach the relay. Encrypted attachments expire from the relay after about three hours. Files up to 10 MB are supported. FATHOM-256 is experimental; don’t use it for highly sensitive information.")
        }
    }

    // MARK: - Test

    @ViewBuilder
    private var testSection: some View {
        Section {
            Button {
                runSelfTest()
            } label: {
                HStack {
                    Text("Run self-test")
                    Spacer()
                    if testing {
                        ProgressView()
                    }
                }
            }
            ForEach(testLines, id: \.self) { line in
                Text(line)
                    .font(.system(.footnote, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Self-test")
        } footer: {
            Text("Checks partition coverage, round trips, tamper rejection, the block cipher as a permutation, avalanche for every plaintext and key bit, and the wire string.")
        }
    }

    // MARK: - Actions

    private func createRoom() {
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        var generator = SystemRandomNumberGenerator()
        let code = String((0..<12).map { _ in
            alphabet[Int.random(in: 0..<alphabet.count, using: &generator)]
        })
        pendingReply = nil
        roomCode = code
        chat.join(room: code)
    }

    private func loadAndSendImage(_ item: PhotosPickerItem, reply: MessageReply?) async {
        isSendingImage = true
        imageSendFailed = false
        imageSendStatus = "Preparing photo…"
        defer {
            isSendingImage = false
            selectedPhoto = nil
        }

        do {
            guard let originalData = try await item.loadTransferable(type: Data.self),
                  let imageData = downsampledJPEG(from: originalData) else {
                throw FathomError.message("Couldn’t read this photo.")
            }
            guard imageData.count <= PeerChat.maxImageBytes else {
                throw FathomError.message("This photo is too large to send (10 MB maximum).")
            }
            imageSendStatus = "Encrypting and sending photo…"
            guard await chat.sendImage(imageData, reply: reply) != nil else {
                throw FathomError.message("Couldn’t queue the photo for delivery.")
            }
            if let reply, pendingReply == reply { pendingReply = nil }
            imageSendStatus = nil
        } catch {
            imageSendFailed = true
            imageSendStatus = error.localizedDescription
        }
    }

    private func handleFileImport(_ result: Result<[URL], Error>, reply: MessageReply?) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            Task { await loadAndSendFile(url, reply: reply) }
        case .failure(let error):
            let nsError = error as NSError
            guard nsError.code != NSUserCancelledError else { return }
            fileSendFailed = true
            fileSendStatus = error.localizedDescription
        }
    }

    private func loadAndSendFile(_ url: URL, reply: MessageReply?) async {
        isSendingFile = true
        fileSendFailed = false
        fileSendStatus = "Preparing file…"
        defer { isSendingFile = false }

        let hasScopedAccess = url.startAccessingSecurityScopedResource()
        defer {
            if hasScopedAccess { url.stopAccessingSecurityScopedResource() }
        }

        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .contentTypeKey, .isRegularFileKey])
            guard values.isRegularFile != false else {
                throw FathomError.message("Choose a file, not a folder.")
            }
            if let size = values.fileSize, size > PeerChat.maxFileBytes {
                throw FathomError.message("This file is too large to send (10 MB maximum).")
            }
            let fileData = try Data(contentsOf: url, options: .mappedIfSafe)
            guard fileData.count <= PeerChat.maxFileBytes else {
                throw FathomError.message("This file is too large to send (10 MB maximum).")
            }

            let fileName = url.lastPathComponent
            let contentType = values.contentType?.identifier
                ?? UTType(filenameExtension: url.pathExtension)?.identifier
                ?? UTType.data.identifier
            fileSendStatus = "Encrypting and sending file…"
            guard await chat.sendFile(fileData, fileName: fileName, contentType: contentType,
                                      reply: reply) != nil else {
                throw FathomError.message("Couldn’t queue the file for delivery.")
            }
            if let reply, pendingReply == reply { pendingReply = nil }
            fileSendStatus = nil
        } catch {
            fileSendFailed = true
            fileSendStatus = error.localizedDescription
        }
    }

    private func downsampledJPEG(from data: Data) -> Data? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil) else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: 1600,
            kCGImageSourceCreateThumbnailWithTransform: true
        ]
        guard let thumbnail = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else {
            return nil
        }
        return UIImage(cgImage: thumbnail).jpegData(compressionQuality: 0.78)
    }

    private var filteredMessages: [PeerMessage] {
        let query = messageSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return chat.messages }
        return chat.messages.filter { message in
            message.text.localizedCaseInsensitiveContains(query)
                || (message.fileName?.localizedCaseInsensitiveContains(query) ?? false)
        }
    }

    private func messageRow(_ message: PeerMessage, scrollProxy: ScrollViewProxy) -> some View {
        let summaries = reactionSummaries(for: message)
        return VStack(alignment: .leading, spacing: 2) {
            if let reply = message.reply {
                Button {
                    messageSearchText = ""
                    DispatchQueue.main.async {
                        withAnimation(.easeInOut(duration: 0.2)) {
                            scrollProxy.scrollTo(reply.messageID, anchor: .center)
                        }
                    }
                } label: {
                    HStack(spacing: 8) {
                        RoundedRectangle(cornerRadius: 1.5)
                            .fill(Color.accentColor)
                            .frame(width: 3)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(reply.senderName)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.primary)
                            Text(reply.preview)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        Spacer(minLength: 4)
                    }
                    .padding(.vertical, 4)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("In reply to \(reply.senderName): \(reply.preview)")
                .accessibilityHint("Jumps to the original message")
            }
            if let imageData = message.imageData, let image = UIImage(data: imageData) {
                Button {
                    photoViewerItem = PhotoViewerItem(image: image)
                } label: {
                    Image(uiImage: image)
                        .resizable()
                        .scaledToFit()
                        .frame(maxWidth: 260, maxHeight: 260)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(message.incoming ? "Photo from \(message.name)" : "Photo sent")
                .accessibilityHint("Opens photo full screen")
            } else if message.imageData != nil {
                Label("Photo couldn’t be displayed", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            } else if let fileName = message.fileName, let fileData = message.fileData {
                Button {
                    openFileAttachment(fileName: fileName, data: fileData)
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "doc.text")
                            .font(.title2)
                            .foregroundStyle(Color.accentColor)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(fileName)
                                .font(.body.weight(.medium))
                                .lineLimit(2)
                                .multilineTextAlignment(.leading)
                            Text(Self.fileSizeDescription(fileData.count))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 4)
                        Image(systemName: "arrow.up.right.square")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Open \(fileName), \(Self.fileSizeDescription(fileData.count))")
                .accessibilityHint("Opens the decrypted file preview")
            } else if message.fileName != nil {
                Label("File couldn’t be opened", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            } else {
                Text(message.text)
            }
            if !summaries.isEmpty {
                HStack(spacing: 6) {
                    ForEach(summaries) { summary in
                        Button {
                            chat.toggleReaction(messageID: message.id, emoji: summary.emoji)
                        } label: {
                            HStack(spacing: 4) {
                                Text(summary.emoji)
                                Text("\(summary.count)")
                                    .font(.caption.weight(.medium))
                            }
                            .foregroundStyle(summary.isMine ? Color.accentColor : Color.primary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(
                                Capsule().fill(summary.isMine
                                               ? Color.accentColor.opacity(0.14)
                                               : Color.secondary.opacity(0.10))
                            )
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("\(summary.emoji), \(summary.count) reactions\(summary.isMine ? ", you reacted" : "")")
                        .accessibilityHint("Toggles your reaction")
                        .disabled(!chat.isJoined || chat.connected.isEmpty || !message.canReact)
                    }
                }
            }
            HStack(spacing: 8) {
                Text(caption(for: message))
                    .font(.caption)
                    .foregroundStyle(message.verified ? Color.secondary : Color.red)
                Button {
                    selectReply(to: message)
                } label: {
                    Label("Reply", systemImage: "arrowshape.turn.up.left")
                }
                .font(.caption)
                .buttonStyle(.borderless)
                Menu {
                    ForEach(PeerChat.availableReactions, id: \.self) { emoji in
                        let selected = chat.hasReacted(to: message.id, with: emoji)
                        Button("\(emoji) \(selected ? "Remove" : "React")") {
                            chat.toggleReaction(messageID: message.id, emoji: emoji)
                        }
                    }
                } label: {
                    Label("React", systemImage: "face.smiling")
                }
                .font(.caption)
                .accessibilityLabel("Choose a reaction")
                .disabled(!chat.isJoined || chat.connected.isEmpty || !message.canReact)
                Spacer(minLength: 4)
                if let deliveryState = message.deliveryState {
                    Label(deliveryState.rawValue, systemImage: deliverySymbol(for: deliveryState))
                        .font(.caption)
                        .foregroundStyle(deliveryColor(for: deliveryState))
                    if deliveryState == .failed {
                        Button {
                            chat.retryMessage(message.id)
                        } label: {
                            Label("Retry", systemImage: "arrow.clockwise")
                        }
                        .font(.caption)
                        .buttonStyle(.borderless)
                    }
                }
            }
        }
    }

    private func reactionSummaries(for message: PeerMessage) -> [MessageReactionSummary] {
        PeerChat.availableReactions.compactMap { emoji in
            let count = message.reactions.filter { $0.emoji == emoji && $0.isActive }.count
            guard count > 0 else { return nil }
            return MessageReactionSummary(emoji: emoji, count: count,
                                          isMine: chat.hasReacted(to: message.id, with: emoji))
        }
    }

    private func selectReply(to message: PeerMessage) {
        let fullPreview: String
        if !message.text.isEmpty {
            fullPreview = message.text.replacingOccurrences(of: "\n", with: " ")
        } else if let fileName = message.fileName {
            fullPreview = "File · \(fileName)"
        } else if message.imageData != nil {
            fullPreview = "Photo"
        } else {
            fullPreview = "Message"
        }
        let preview = fullPreview.count > 100 ? String(fullPreview.prefix(100)) + "…" : fullPreview
        pendingReply = MessageReply(messageID: message.id, senderName: message.name, preview: preview)
    }

    private func replyComposerPreview(_ reply: MessageReply) -> some View {
        HStack(spacing: 10) {
            RoundedRectangle(cornerRadius: 1.5)
                .fill(Color.accentColor)
                .frame(width: 3)
            VStack(alignment: .leading, spacing: 2) {
                Text("Replying to \(reply.senderName)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.primary)
                Text(reply.preview)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            Button {
                pendingReply = nil
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Cancel reply")
        }
        .padding(.vertical, 4)
    }

    private func openFileAttachment(fileName: String, data: Data) {
        let requestedName = URL(fileURLWithPath: fileName).lastPathComponent
        let safeName = requestedName.isEmpty ? "attachment" : requestedName
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(UUID().uuidString)-\(safeName)")
        do {
            try data.write(to: url, options: .atomic)
            previewFileURL = url
        } catch {
            fileSendFailed = true
            fileSendStatus = "Couldn’t open the file: \(error.localizedDescription)"
        }
    }

    private static func fileSizeDescription(_ size: Int) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file)
    }

    private func caption(for message: PeerMessage) -> String {
        let content = message.fileName != nil ? "file" : (message.imageData == nil ? "message" : "photo")
        if message.incoming {
            return "\(message.name) · \(content) · \(message.verified ? "tag verified" : "NOT VERIFIED")"
        }
        return "You · \(content)"
    }

    private func deliverySymbol(for state: MessageDeliveryState) -> String {
        switch state {
        case .sending: return "clock"
        case .delivered: return "checkmark.circle.fill"
        case .failed: return "exclamationmark.circle.fill"
        }
    }

    private func deliveryColor(for state: MessageDeliveryState) -> Color {
        switch state {
        case .sending: return .secondary
        case .delivered: return .green
        case .failed: return .red
        }
    }

    private func keyBytes() throws -> [UInt8] {
        guard !passphrase.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw FathomError.message("Enter a passphrase.")
        }
        return FathomCipher.keyBytes(fromPassphrase: passphrase)
    }

    private func encrypt() {
        do {
            let key = try keyBytes()
            let nonce = FathomCipher.randomNonce()
            let bytes = Array(plaintext.utf8)
            encodedWire = FathomCipher.encryptToWire(key: key, nonce: nonce, plaintext: bytes)
            encodeStatus = "Encrypted \(bytes.count) bytes."
            encodeIsError = false
        } catch {
            encodedWire = ""
            encodeStatus = error.localizedDescription
            encodeIsError = true
        }
    }

    private func decrypt() {
        do {
            let key = try keyBytes()
            let parsed = try FathomCipher.parseWire(wireToDecode)
            let bytes = try FathomCipher.decrypt(key: key, nonce: parsed.nonce, tag: parsed.tag, ciphertext: parsed.ciphertext)
            decodedPlaintext = String(decoding: bytes, as: UTF8.self)
            decodeStatus = "Tag verified. Decrypted \(bytes.count) bytes."
            decodeIsError = false
        } catch {
            decodedPlaintext = ""
            decodeStatus = error.localizedDescription
            decodeIsError = true
        }
    }

    private func runSelfTest() {
        testing = true
        testLines = []
        DispatchQueue.main.async {
            testLines = FathomCipher.selfTest()
            testing = false
        }
    }
}

private struct MessageReactionSummary: Identifiable {
    let emoji: String
    let count: Int
    let isMine: Bool

    var id: String { emoji }
}

private struct PhotoViewerItem: Identifiable {
    let id = UUID()
    let image: UIImage
}

private struct PhotoFullScreenViewer: View {
    @Environment(\.dismiss) private var dismiss
    @GestureState private var dragTranslation = CGSize.zero
    @State private var scale: CGFloat = 1
    @State private var baseScale: CGFloat = 1
    @State private var committedOffset = CGSize.zero

    let image: UIImage

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            GeometryReader { geometry in
                Image(uiImage: image)
                    .resizable()
                    .aspectRatio(contentMode: .fit)
                    .frame(width: geometry.size.width, height: geometry.size.height)
                    .scaleEffect(scale)
                    .offset(displayedOffset(in: geometry.size))
                    .accessibilityLabel("Full-screen photo")
                    .simultaneousGesture(
                        MagnifyGesture()
                            .onChanged { value in
                                scale = clampedScale(baseScale * value.magnification)
                            }
                            .onEnded { value in
                                baseScale = clampedScale(baseScale * value.magnification)
                                scale = baseScale
                                if baseScale == 1 {
                                    committedOffset = .zero
                                } else {
                                    committedOffset = clampedOffset(committedOffset, in: geometry.size, scale: baseScale)
                                }
                            }
                    )
                    .simultaneousGesture(
                        DragGesture(minimumDistance: 5)
                            .updating($dragTranslation) { value, state, _ in
                                guard scale > 1 else { return }
                                state = value.translation
                            }
                            .onEnded { value in
                                guard scale > 1 else { return }
                                committedOffset = clampedOffset(
                                    CGSize(width: committedOffset.width + value.translation.width,
                                           height: committedOffset.height + value.translation.height),
                                    in: geometry.size,
                                    scale: scale
                                )
                            }
                    )
            }
            .overlay(alignment: .topTrailing) {
                Button {
                    dismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.headline.weight(.semibold))
                        .foregroundStyle(.white)
                        .frame(width: 44, height: 44)
                        .background(Color.white.opacity(0.18), in: Circle())
                }
                .accessibilityLabel("Close photo viewer")
                .padding(12)
            }
            .overlay(alignment: .bottom) {
                Text("Pinch to zoom")
                    .font(.footnote)
                    .foregroundStyle(.white.opacity(0.8))
                    .padding(.bottom, 12)
                    .accessibilityHidden(true)
            }
        }
        .background(Color.black)
    }

    private func clampedScale(_ value: CGFloat) -> CGFloat {
        min(max(value, 1), 5)
    }

    private func displayedOffset(in viewport: CGSize) -> CGSize {
        clampedOffset(
            CGSize(width: committedOffset.width + dragTranslation.width,
                   height: committedOffset.height + dragTranslation.height),
            in: viewport,
            scale: scale
        )
    }

    private func clampedOffset(_ proposed: CGSize, in viewport: CGSize, scale: CGFloat) -> CGSize {
        let fittedScale = min(viewport.width / image.size.width, viewport.height / image.size.height)
        let maxX = max(0, (image.size.width * fittedScale * scale - viewport.width) / 2)
        let maxY = max(0, (image.size.height * fittedScale * scale - viewport.height) / 2)
        return CGSize(width: min(max(proposed.width, -maxX), maxX),
                      height: min(max(proposed.height, -maxY), maxY))
    }
}

#Preview {
    ContentView()
}
