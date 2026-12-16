//
//  LockView.swift
//  Fathom
//

import SwiftUI

/// Shown over the app whenever it is locked: password setup on first launch,
/// then unlock on every subsequent launch and when returning from background.
struct LockView: View {
    @ObservedObject var appLock: AppLock

    @State private var password = ""
    @State private var confirm = ""
    @State private var status: String?
    @State private var isWrong = false
    @FocusState private var fieldFocused: Bool

    private var isSettingUp: Bool { !appLock.hasPassword }

    var body: some View {
        VStack(spacing: 24) {
            Spacer()

            Image(systemName: isSettingUp ? "lock.badge.clock" : "lock.fill")
                .font(.system(size: 52, weight: .light))
                .foregroundStyle(.tint)

            VStack(spacing: 6) {
                Text(isSettingUp ? "Set an app password" : "FATHOM-256 is locked")
                    .font(.title3.weight(.semibold))
                Text(isSettingUp
                     ? "You'll need it every time the app starts."
                     : "Enter the app password to continue.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            VStack(spacing: 12) {
                SecureField("App password", text: $password)
                    .textFieldStyle(.roundedBorder)
                    .textContentType(.newPassword)
                    .submitLabel(isSettingUp ? .next : .go)
                    .focused($fieldFocused)
                    .onSubmit { isSettingUp ? advanceSetup() : unlock() }

                if isSettingUp {
                    SecureField("Confirm password", text: $confirm)
                        .textFieldStyle(.roundedBorder)
                        .textContentType(.newPassword)
                        .submitLabel(.go)
                        .onSubmit(advanceSetup)
                }

                Button(isSettingUp ? "Set password & unlock" : "Unlock") {
                    isSettingUp ? advanceSetup() : unlock()
                }
                .buttonStyle(.borderedProminent)
                .disabled(password.isEmpty || (isSettingUp && confirm.isEmpty))
            }
            .padding(.horizontal, 40)

            if let status {
                Text(status)
                    .font(.footnote)
                    .foregroundStyle(isWrong ? Color.red : Color.secondary)
                    .multilineTextAlignment(.center)
            }

            Spacer()
            Spacer()
        }
        .padding()
        .animation(.easeInOut(duration: 0.2), value: status)
    }

    private func advanceSetup() {
        guard !confirm.isEmpty else {
            fieldFocused = false
            return
        }
        guard password == confirm else {
            isWrong = true
            status = "Passwords don't match. Try again."
            password = ""
            confirm = ""
            fieldFocused = true
            return
        }
        appLock.setPassword(password)
        clearFields()
    }

    private func unlock() {
        if appLock.unlock(password: password) {
            clearFields()
        } else {
            isWrong = true
            status = "Wrong password."
            password = ""
            fieldFocused = true
        }
    }

    private func clearFields() {
        password = ""
        confirm = ""
        status = nil
        isWrong = false
        fieldFocused = false
    }
}
