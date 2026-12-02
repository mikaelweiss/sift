import SwiftUI

struct CheckForUpdatesView: View {
    let updater: AppUpdater

    var body: some View {
        Button("Check for Updates…", action: updater.showUpdateWindow)
            .disabled(!updater.canCheckForUpdates)
    }
}
