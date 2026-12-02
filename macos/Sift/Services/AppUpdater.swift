import Foundation
import Sparkle

@Observable
final class AppUpdater: NSObject, SPUUpdaterDelegate {
    enum Status: Equatable {
        case idle
        case checking
        case upToDate
        case available(version: String)
        case unsupported(reason: String)
        case failed(message: String)
    }

    private(set) var status: Status = .idle
    private(set) var canCheckForUpdates = false

    @ObservationIgnored private var controller: SPUStandardUpdaterController!
    @ObservationIgnored private var observation: NSKeyValueObservation?

    override init() {
        super.init()
        controller = SPUStandardUpdaterController(
            startingUpdater: true,
            updaterDelegate: self,
            userDriverDelegate: nil
        )
        observation = controller.updater.observe(\.canCheckForUpdates, options: [.initial, .new]) { [weak self] _, change in
            self?.canCheckForUpdates = change.newValue ?? false
        }
    }

    var currentVersion: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "?"
        let build = info?["CFBundleVersion"] as? String ?? "?"
        return "\(version) (\(build))"
    }

    /// Checks the appcast without showing Sparkle's window, so Settings can report the result inline.
    func checkForUpdates() {
        guard !controller.updater.sessionInProgress else {
            showUpdateWindow()
            return
        }
        status = .checking
        controller.updater.checkForUpdateInformation()
    }

    /// Sparkle's window offers the found update and downloads and installs it.
    func showUpdateWindow() {
        controller.updater.checkForUpdates()
    }

    func updater(_ updater: SPUUpdater, didFindValidUpdate item: SUAppcastItem) {
        status = .available(version: item.displayVersionString)
    }

    func updaterDidNotFindUpdate(_ updater: SPUUpdater, error: Error) {
        let nsError = error as NSError
        let reason = (nsError.userInfo[SPUNoUpdateFoundReasonKey] as? NSNumber)
            .flatMap { SPUNoUpdateFoundReason(rawValue: $0.int32Value) }
        switch reason {
        case .systemIsTooOld, .systemIsTooNew, .hardwareDoesNotSupportARM64:
            status = .unsupported(reason: nsError.localizedRecoverySuggestion ?? nsError.localizedDescription)
        default:
            status = .upToDate
        }
    }

    func updater(_ updater: SPUUpdater, didAbortWithError error: Error) {
        let nsError = error as NSError
        let expectedCodes = [SUError.noUpdateError, .installationCanceledError].map { Int($0.rawValue) }
        if nsError.domain == SUSparkleErrorDomain, expectedCodes.contains(nsError.code) { return }
        status = .failed(message: nsError.localizedDescription)
    }
}
