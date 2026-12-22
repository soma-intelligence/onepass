import DesignKit
import SwiftUI
import VaultKit

/// "Ajouter une passkey", the last row of a login's card (editor and detail). A passkey cannot be
/// typed in: the site creates it, and Cleon, as the AutoFill provider, saves it into this login.
/// So the row opens the page where the site enrolls a passkey: the `enroll` address the site
/// publishes at /.well-known/passkey-endpoints when it has one, else the site itself. That request
/// goes to the login's own site, and only on a tap.
struct AddPasskeyRow: View {
    @Environment(\.openURL) private var openURL
    let item: FfiItem
    /// No website on the login: what the row does instead (the editor adds a website row).
    let onNoWebsite: () -> Void
    /// Ends the suggestion for this item, when Watchtower made one.
    var onIgnore: (() -> Void)?
    @State private var opening = false
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private var host: String? { PasskeyEnrollment.host(of: item) }

    var body: some View {
        HStack(spacing: 0) {
            addButton
            if let onIgnore {
                RowMoreMenu(label: Text("app.actionsFor \(String(localized: "item.passkeyAvailable"))")) {
                    Button("Ignorer", action: onIgnore)
                        .accessibilityIdentifier("item.watchtower.ignore.\(PasskeySupport.check)")
                }
                .padding(.trailing, Theme.Space.s)
            }
        }
    }

    private var addButton: some View {
        Button {
            guard let host else { return onNoWebsite() }
            opening = true
            Task {
                let url = await PasskeyEnrollment.page(for: host)
                opening = false
                openURL(url)
            }
        } label: {
            // Same "+" row as the editor's other add rows. Without a website, what to do first sits at
            // the end, or under the label at the accessibility text sizes.
            let layout = dynamicTypeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.xxs))
                : AnyLayout(HStackLayout(spacing: Theme.Space.s))
            layout {
                Label("item.addPasskey", systemImage: "plus")
                    .font(.body.weight(.medium))
                    .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                if !dynamicTypeSize.isAccessibilitySize { Spacer(minLength: Theme.Space.s) }
                if opening {
                    ProgressView().controlSize(.small)
                } else if host == nil {
                    Text("item.addWebsiteFirst")
                        .font(.footnote)
                        .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                }
            }
            .cardRowTarget()
        }
        .buttonStyle(.plain)
        .accessibilityHint(host == nil ? Text(verbatim: "") : Text("item.openInBrowser"))
        .accessibilityIdentifier("item.addPasskey")
    }
}

enum PasskeyEnrollment {
    /// The host of the login's main website, nil when it has none.
    static func host(of item: FfiItem) -> String? {
        guard let raw = (item.urls.first { $0.primary } ?? item.urls.first)?.url else { return nil }
        let host = URL(string: raw)?.host() ?? URL(string: "https://" + raw)?.host()
        return host?.isEmpty == false ? host : nil
    }

    /// The site's passkey enrollment page (W3C passkey endpoints), or its home page.
    static func page(for host: String) async -> URL {
        let home = URL(string: "https://\(host)") ?? URL(string: "https://example.com")!
        guard let wellKnown = URL(string: "https://\(host)/.well-known/passkey-endpoints") else { return home }
        var request = URLRequest(url: wellKnown, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 4)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }
        guard let (data, response) = try? await session.data(for: request),
            (response as? HTTPURLResponse)?.statusCode == 200,
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            let enroll = object["enroll"] as? String,
            let url = URL(string: enroll), url.scheme == "https",
            let enrollHost = url.host(), sameSite(enrollHost, host)
        else { return home }
        return url
    }

    /// The enroll page stays on the login's site (same last two labels): a redirect elsewhere is
    /// not followed.
    static func sameSite(_ a: String, _ b: String) -> Bool {
        func base(_ h: String) -> String { h.lowercased().split(separator: ".").suffix(2).joined(separator: ".") }
        return base(a) == base(b)
    }
}
