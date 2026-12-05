import CompanionLink
import SwiftUI
import UserNotifications

/// "Watch tap to approve" (OP-42): the request from the iPhone, one tap to approve or decline.
struct WatchApprovalView: View {
    let prompt: WatchApprovalPrompt
    let answer: (Bool) -> Void

    var body: some View {
        ScrollView {
            VStack(spacing: 10) {
                Image(systemName: prompt.kind == .pair ? "applewatch.radiowaves.left.and.right" : "lock.open")
                    .font(.title2)
                    .foregroundStyle(.tint)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.headline)
                    .multilineTextAlignment(.center)
                if let site = prompt.site {
                    Text(site)
                        .font(.footnote)
                        .multilineTextAlignment(.center)
                }
                if let device = prompt.device {
                    Text(device)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                Button {
                    answer(true)
                } label: {
                    Text("watchApproval.approve")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("watch.approval.approve")
                Button(role: .cancel) {
                    answer(false)
                } label: {
                    Text("watchApproval.decline")
                        .frame(maxWidth: .infinity)
                }
                .accessibilityIdentifier("watch.approval.decline")
            }
            .padding(.horizontal, 4)
        }
    }

    private var title: LocalizedStringKey {
        switch prompt.kind {
        case .pair: "watchApproval.pairTitle"
        case .unlock: "watchApproval.unlockTitle"
        case .fill: "watchApproval.fillTitle"
        }
    }
}

/// The local notification of a request when the app is not in front, with Approve and Decline
/// actions (answered through `WatchApprovalModel.answer`). Approve needs the Watch unlocked.
@MainActor
final class WatchApprovalNotifier: NSObject, UNUserNotificationCenterDelegate {
    static let category = "me.somalabs.onepass.watch-approval"
    static let approveAction = "approve"
    static let declineAction = "decline"

    private let model: WatchApprovalModel

    init(model: WatchApprovalModel) {
        self.model = model
        super.init()
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        let approve = UNNotificationAction(
            identifier: Self.approveAction, title: String(localized: "watchApproval.approve"),
            options: [.authenticationRequired])
        let decline = UNNotificationAction(
            identifier: Self.declineAction, title: String(localized: "watchApproval.decline"),
            options: [.destructive])
        center.setNotificationCategories([
            UNNotificationCategory(identifier: Self.category, actions: [approve, decline], intentIdentifiers: [])
        ])
    }

    /// Asked once the Watch is paired (the user is in the app, tapping Approve on the pairing).
    func requestAuthorization() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    /// No secret in it: the kind of request, the site and the device asking.
    func post(_ prompt: WatchApprovalPrompt) {
        let content = UNMutableNotificationContent()
        content.title = switch prompt.kind {
        case .pair: String(localized: "watchApproval.pairTitle")
        case .unlock: String(localized: "watchApproval.unlockTitle")
        case .fill: String(localized: "watchApproval.fillTitle")
        }
        content.body = [prompt.site, prompt.device].compactMap { $0 }.joined(separator: "\n")
        content.categoryIdentifier = Self.category
        content.interruptionLevel = .timeSensitive
        content.userInfo = ["id": prompt.id]
        let request = UNNotificationRequest(identifier: prompt.id, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse
    ) async {
        let action = response.actionIdentifier
        guard let id = response.notification.request.content.userInfo["id"] as? String else { return }
        await MainActor.run {
            switch action {
            case Self.approveAction: model.answer(id, approve: true)
            case Self.declineAction: model.answer(id, approve: false)
            // A tap on the notification itself opens the app, where the prompt waits.
            default: break
            }
        }
    }

    /// In front: the prompt shows in the app, no banner.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        []
    }
}
