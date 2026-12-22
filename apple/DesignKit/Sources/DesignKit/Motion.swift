import SwiftUI

/// The motion of docs/design-rules.md 6.2, one name per use: springs without bounce, interruptible.
/// With Reduce Motion on, movement gives way to a short fade; feedback stays.
public enum Motion {
    /// Seconds of the spring of a control, of a layout change, and of the Reduce Motion fade.
    public static let controlDuration: Double = 0.3
    public static let layoutDuration: Double = 0.4
    public static let fadeDuration: Double = 0.2
    /// The scale of a pressed control.
    public static let pressScale: CGFloat = 0.97

    /// A control that changes state: a press, a fold, a value that moves.
    public static func control(reduceMotion: Bool) -> Animation {
        reduceMotion ? fade : .spring(duration: controlDuration, bounce: 0)
    }

    /// A layout that changes: rows that come or leave, content that swaps.
    public static func layout(reduceMotion: Bool) -> Animation {
        reduceMotion ? fade : .spring(duration: layoutDuration, bounce: 0)
    }

    /// Reduce Motion, and what only fades.
    public static let fade = Animation.easeOut(duration: fadeDuration)

    /// The other name of `control`, for the callers that use it.
    public static func fold(reduceMotion: Bool) -> Animation { control(reduceMotion: reduceMotion) }

    /// The other name of `layout`, for the callers that use it.
    public static func list(reduceMotion: Bool) -> Animation { layout(reduceMotion: reduceMotion) }

    /// Content revealed by a fold: fades in while settling down a few points from under its
    /// header, and simply fades out (the exit is the system answering, it stays quick).
    public static func reveal(reduceMotion: Bool) -> AnyTransition {
        reduceMotion
            ? .opacity
            : .asymmetric(insertion: .opacity.combined(with: .offset(y: -8)), removal: .opacity)
    }

    /// How long a "copied" check stays before the control returns to its usual symbol.
    public static let copiedHold: Duration = .milliseconds(1400)
}

#if os(iOS)
/// Any card or tile that acts as a button: shrinks to 97% the moment the finger lands, springs back
/// on release. With Reduce Motion the card dims instead of moving.
public struct PressableButtonStyle: ButtonStyle {
    private let scale: CGFloat

    public init(scale: CGFloat = Motion.pressScale) {
        self.scale = scale
    }

    public func makeBody(configuration: Configuration) -> some View {
        PressableBody(configuration: configuration, scale: scale)
    }
}

private struct PressableBody: View {
    @Environment(\.isEnabled) private var isEnabled
    let configuration: ButtonStyleConfiguration
    let scale: CGFloat

    var body: some View {
        configuration.label
            .pressedAppearance(configuration.isPressed && isEnabled, scale: scale)
    }
}

/// A row inside a card: highlighted the instant it is touched, the highlight fading on release, as
/// a list row.
public struct RowHighlightButtonStyle: ButtonStyle {
    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(Color.primary.opacity(configuration.isPressed ? 0.08 : 0))
            .animation(configuration.isPressed ? nil : Motion.fade, value: configuration.isPressed)
            .contentShape(.rect)
    }
}

extension View {
    /// The pressed look of `PressableButtonStyle`, for a view that receives its pressed state from
    /// elsewhere.
    public func pressedAppearance(_ pressed: Bool, scale: CGFloat = Motion.pressScale) -> some View {
        modifier(PressedAppearance(pressed: pressed, scale: scale))
    }
}

private struct PressedAppearance: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let pressed: Bool
    let scale: CGFloat

    func body(content: Content) -> some View {
        content
            .scaleEffect(pressed && !reduceMotion ? scale : 1)
            .opacity(pressed && reduceMotion ? 0.7 : 1)
            // Retargets on release, so a quick tap never waits for the end of the way down.
            .animation(Motion.control(reduceMotion: reduceMotion), value: pressed)
    }
}
#endif
