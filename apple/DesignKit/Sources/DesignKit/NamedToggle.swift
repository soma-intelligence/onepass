import SwiftUI

/// A switch that says its own name. On the Mac, SwiftUI draws a `Toggle`'s title as a text beside an
/// unnamed checkbox, in a form as in a stack, so VoiceOver read "checkbox, checked". The title is
/// looked up in the app's catalog.
public struct NamedToggle: View {
    private let title: LocalizedStringKey
    @Binding private var isOn: Bool

    public init(_ title: LocalizedStringKey, isOn: Binding<Bool>) {
        self.title = title
        _isOn = isOn
    }

    public var body: some View {
        Toggle(isOn: $isOn) {
            // Named on the switch itself: read once.
            Text(title).accessibilityHidden(true)
        }
        .accessibilityLabel(Text(title))
    }
}
