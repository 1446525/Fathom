//
//  ContentView.swift
//  Fathom
//

import SwiftUI

struct ContentView: View {
    @State private var passphrase = "correct horse battery staple"
    @State private var showPassphrase = false
    @State private var plaintext = "Meet me at the lighthouse at midnight."
    @State private var nonceHex = ""
    @State private var tagHex = ""
    @State private var ciphertextHex = ""
    @State private var status = "Type a message and tap Encrypt."
    @State private var statusIsError = false
    @State private var testLines: [String] = []
    @State private var testing = false

    var body: some View {
        NavigationStack {
            Form {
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
                    Text("32 bytes or more is used as a raw key. Anything shorter is hashed with SHA-256.")
                }

                Section("Plaintext") {
                    TextEditor(text: $plaintext)
                        .frame(minHeight: 100)
                    Button("Encrypt") {
                        encrypt()
                    }
                    .buttonStyle(.borderedProminent)
                }

                Section {
                    TextField("Nonce (hex)", text: $nonceHex)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Tag (hex)", text: $tagHex)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextEditor(text: $ciphertextHex)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .frame(minHeight: 100)
                    Button("Decrypt & verify") {
                        decrypt()
                    }
                } header: {
                    Text("Wire format")
                } footer: {
                    Text("Nonce 16 bytes, tag 16 bytes, ciphertext any length. Decryption refuses unless the tag matches.")
                }

                Section {
                    Text(status)
                        .font(.footnote)
                        .foregroundStyle(statusIsError ? .red : .secondary)
                }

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
                    Text("Original design, not vetted. Novelty is not security. Use AES-GCM or XChaCha20-Poly1305 for anything real.")
                }
            }
            .navigationTitle("FATHOM-256")
        }
    }

    private func keyBytes() throws -> [UInt8] {
        let raw = Array(passphrase.utf8)
        guard !raw.isEmpty else {
            throw FathomError.message("Enter a passphrase.")
        }
        return FathomCipher.keyBytes(fromPassphrase: passphrase)
    }

    private func setStatus(_ text: String, error: Bool = false) {
        status = text
        statusIsError = error
    }

    private func encrypt() {
        do {
            let key = try keyBytes()
            let nonce = FathomCipher.randomNonce()
            let result = FathomCipher.encrypt(key: key, nonce: nonce, plaintext: Array(plaintext.utf8))
            nonceHex = FathomCipher.hex(nonce)
            tagHex = FathomCipher.hex(result.tag)
            ciphertextHex = FathomCipher.hex(result.ciphertext)
            setStatus("Encrypted \(result.ciphertext.count) bytes.")
        } catch {
            setStatus(error.localizedDescription, error: true)
        }
    }

    private func decrypt() {
        do {
            let key = try keyBytes()
            let nonce = try FathomCipher.unhex(nonceHex)
            let tag = try FathomCipher.unhex(tagHex)
            let ciphertext = try FathomCipher.unhex(ciphertextHex)
            guard nonce.count == FathomCipher.nonceSize else {
                throw FathomError.message("Nonce must be 16 bytes (32 hex characters).")
            }
            guard tag.count == FathomCipher.tagSize else {
                throw FathomError.message("Tag must be 16 bytes (32 hex characters).")
            }
            let bytes = try FathomCipher.decrypt(key: key, nonce: nonce, tag: tag, ciphertext: ciphertext)
            plaintext = String(decoding: bytes, as: UTF8.self)
            setStatus("Tag verified. Decrypted \(bytes.count) bytes.")
        } catch {
            setStatus(error.localizedDescription, error: true)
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
