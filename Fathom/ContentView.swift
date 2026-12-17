//
//  ContentView.swift
//  Fathom
//

import SwiftUI
import UIKit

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
    @State private var passphrase = "correct horse battery staple"
    @State private var showPassphrase = false

    @State private var plaintext = "Meet me at the lighthouse at midnight."
    @State private var encodedWire = ""
    @State private var encodeStatus = "Type a message and tap Encrypt."
    @State private var encodeIsError = false

    @State private var wireToDecode = ""
    @State private var decodedPlaintext = ""
    @State private var decodeStatus = "Paste a fathom1 wire string and tap Decrypt."
    @State private var decodeIsError = false

    @State private var draft = ""
    @State private var roomCode = ""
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
            Form {
                Section {
                    Picker("Mode", selection: $mode) {
                        ForEach(Mode.allCases) { item in
                            Text(item.rawValue).tag(item)
                        }
                    }
                    .pickerStyle(.segmented)
                }

                passphraseSection

                switch mode {
                case .encode:
                    encodeSection
                case .decode:
                    decodeSection
                case .chat:
                    chatSection
                case .test:
                    testSection
                }
            }
            .navigationTitle("FATHOM-256")
        }
    }

    // MARK: - Passphrase

    private var passphraseSection: some View {
        Section {
            Group {
                if showPassphrase {
                    TextField("Passphrase", text: $passphrase)
                } else {
                    SecureField("Passphrase", text: $passphrase)
                }
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            Toggle("Show passphrase", isOn: $showPassphrase)
        } header: {
            Text("Passphrase")
        } footer: {
            Text("32 bytes or more is used as a raw key; anything shorter is hashed once with SHA-256. Original design, not vetted — use AES-GCM or XChaCha20-Poly1305 for anything real.")
        }
    }

    // MARK: - Encode

    @ViewBuilder
    private var encodeSection: some View {
        Section {
            TextEditor(text: $plaintext)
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
                    decodeStatus = "Paste a fathom1 wire string and tap Decrypt."
                    decodeIsError = false
                }
                .font(.footnote)
            }
            Button("Decrypt & verify") {
                decrypt()
            }
            .buttonStyle(.borderedProminent)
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
    private var chatSection: some View {
        Section {
            TextField("Room code", text: $roomCode)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button(chat.isJoined ? "Leave" : "Join room") {
                if chat.isJoined {
                    chat.leaveRoom()
                } else {
                    chat.join(room: roomCode)
                }
            }
            .buttonStyle(.borderedProminent)
            Text(chat.status)
                .font(.footnote)
                .foregroundStyle(.secondary)
        } header: {
            Text("Room")
        } footer: {
            Text("Both phones type the same room code. It works on any network: Wi-Fi, 5G, 4G or LTE. Only a hash of the code reaches the relay, and messages leave the phone sealed.")
        }

        if !chat.connected.isEmpty {
            Section {
                ForEach(chat.connected) { peer in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(peer.name)
                        Text(peer.safetyCode ?? "Exchanging keys…")
                            .font(.system(.footnote, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("Connected")
            } footer: {
                Text("Read the safety code out loud and check both phones show the same one. If they differ, the connection is not private.")
            }
        }

        if !chat.messages.isEmpty {
            Section {
                ForEach(chat.messages.indices, id: \.self) { index in
                    messageRow(chat.messages[index])
                }
            } header: {
                Text("Messages")
            }
        }

        Section {
            HStack {
                TextField("Message", text: $draft)
                    .textInputAutocapitalization(.sentences)
                Button("Send") {
                    chat.send(draft)
                    draft = ""
                }
                .buttonStyle(.borderedProminent)
                .disabled(draft.isEmpty || chat.connected.isEmpty)
            }
        } footer: {
            Text("Messages are sealed with FATHOM-256 under a key only the two phones hold, then relayed as ciphertext. The relay cannot read them.")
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

    private func messageRow(_ message: PeerMessage) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(message.text)
            Text(caption(for: message))
                .font(.caption)
                .foregroundStyle(message.verified ? Color.secondary : Color.red)
        }
    }

    private func caption(for message: PeerMessage) -> String {
        if message.incoming {
            return "\(message.name) · \(message.verified ? "tag verified" : "NOT VERIFIED")"
        }
        return "You · encrypted for every connected peer"
    }

    private func keyBytes() throws -> [UInt8] {
        guard !passphrase.utf8.isEmpty else {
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

#Preview {
    ContentView()
}
