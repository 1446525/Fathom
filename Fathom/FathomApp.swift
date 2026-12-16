//
//  FathomApp.swift
//  Fathom
//

import SwiftUI

@main
struct FathomApp: App {
    @StateObject private var appLock = AppLock()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ZStack {
                // Kept alive underneath so state (and the chat connection)
                // survive locking; hidden and untouchable while locked.
                ContentView()
                    .opacity(appLock.isLocked ? 0 : 1)
                    .allowsHitTesting(!appLock.isLocked)
                    .accessibilityHidden(appLock.isLocked)

                if appLock.isLocked {
                    LockView(appLock: appLock)
                }
            }
            .animation(.easeInOut(duration: 0.2), value: appLock.isLocked)
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                appLock.lock()
            }
        }
    }
}
