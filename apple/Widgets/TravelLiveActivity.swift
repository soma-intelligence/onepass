import ActivityKit
import GlanceKit
import SwiftUI
import WidgetKit

/// The Travel Mode trip on the Lock Screen and in the Dynamic Island, variant A "Compte à
/// rebours" of the approved mockup (motion-onboarding/cleon). Counts, times and a time zone only:
/// never a vault name or a destination.
struct TravelLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: TravelActivityAttributes.self) { context in
            TravelLockScreenView(attributes: context.attributes, state: context.state)
                .activityBackgroundTint(Color(red: 22 / 255, green: 22 / 255, blue: 28 / 255).opacity(0.55))
                .activitySystemActionForegroundColor(.white)
        } dynamicIsland: { context in
            let look = TravelLook(attributes: context.attributes, state: context.state)
            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    TravelExpandedLeading(look: look)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    TravelExpandedTrailing(look: look)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    TravelProgressRow(look: look, buttonHeight: 40)
                        .padding(.top, 12)
                }
            } compactLeading: {
                TravelCompactLeading(look: look)
            } compactTrailing: {
                TravelCompactTrailing(look: look)
            } minimal: {
                TravelMinimal(look: look)
            }
            .keylineTint(look.tint)
        }
    }
}

// MARK: - What each phase shows

/// Title, figure, unit, glyph and colour of a phase (the mockup's `derive()`), shared by every
/// presentation so they never disagree.
struct TravelLook {
    let attributes: TravelActivityAttributes
    let state: TravelActivityState

    var phase: TravelActivityState.Phase { state.phase }
    var leaving: Int { max(attributes.leavingCount, state.hiddenCount) }

    /// Teal before, orange under an hour, green with Travel Mode on, violet at the return.
    var tint: Color {
        switch phase {
        case .upcoming: Color(red: 0x14 / 255, green: 0xB8 / 255, blue: 0xA6 / 255)
        case .soon: Color(red: 1, green: 0x95 / 255, blue: 0)
        case .hiding, .active, .newTimeZone: Color(red: 0x34 / 255, green: 0xC7 / 255, blue: 0x59 / 255)
        case .backHome: Color(red: 0x8E / 255, green: 0x8C / 255, blue: 0xF5 / 255)
        case .restored: .white
        }
    }

    var title: LocalizedStringResource {
        switch phase {
        case .upcoming, .soon: Self.text("travel.activity.departure")
        case .hiding: Self.text("travel.activity.hiding")
        case .active: Self.text("travel.activity.active")
        case .newTimeZone: Self.text("travel.activity.newTimeZone")
        case .backHome: Self.text("travel.activity.backHome")
        case .restored: Self.text("travel.activity.restored")
        }
    }

    var unit: LocalizedStringResource? {
        switch phase {
        case .active, .backHome: Self.text("travel.activity.hidden")
        case .restored: Self.text("travel.activity.visible")
        default: nil
        }
    }

    /// The header glyph (expanded and Lock Screen).
    var symbol: String {
        switch phase {
        case .upcoming, .soon: "airplane"
        case .hiding: "eye.slash"
        case .active, .newTimeZone: "checkmark.shield"
        case .backHome, .restored: "house"
        }
    }

    /// The compact leading glyph: the hiding ring has its own view.
    var compactSymbol: String {
        phase == .restored ? "checkmark" : symbol
    }

    /// The figure of the counters (nil: a countdown or a time zone instead).
    var count: Int? {
        switch phase {
        case .hiding, .active, .backHome: state.hiddenCount
        case .restored: attributes.vaultCount
        case .upcoming, .soon, .newTimeZone: nil
        }
    }

    var countsDown: Bool { phase == .upcoming || phase == .soon }

    /// The countdown's interval: departure minus the 3 h lead, to departure.
    var countdown: ClosedRange<Date> {
        let start = min(Date.now, state.departure)
        return start...max(start, state.departure)
    }

    var leadInterval: ClosedRange<Date> {
        state.departure.addingTimeInterval(-TravelActivityPlanner.lead)...state.departure
    }

    var utc: String { TravelOffsetFormat.utc(state.utcOffsetMinutes ?? 0) }
    var shift: String { TravelOffsetFormat.shift(state.shiftMinutes ?? 0) }

    static func text(_ key: String.LocalizationValue) -> LocalizedStringResource {
        LocalizedStringResource(key, table: "TravelActivity")
    }
}

// MARK: - Motion

/// Numbers roll and glyphs swap between updates, unless the screen is in Always-On or Reduce
/// Motion is on: then the new value just shows. Every transition the system runs here lasts well
/// under 2 s (Live Activity limit).
private struct TravelMotion: ViewModifier {
    let value: Double
    @Environment(\.isLuminanceReduced) private var luminanceReduced
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        if luminanceReduced || reduceMotion {
            content.contentTransition(.identity)
        } else {
            content
                .contentTransition(.numericText(value: value))
                .animation(.spring(duration: 0.45, bounce: 0.3), value: value)
        }
    }
}

private struct TravelGlyphMotion: ViewModifier {
    let symbol: String
    @Environment(\.isLuminanceReduced) private var luminanceReduced
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        if luminanceReduced || reduceMotion {
            content.contentTransition(.identity)
        } else {
            content
                .contentTransition(.symbolEffect(.replace))
                .animation(.smooth(duration: 0.35), value: symbol)
        }
    }
}

extension View {
    fileprivate func travelNumber(_ value: Double) -> some View { modifier(TravelMotion(value: value)) }
    fileprivate func travelGlyph(_ symbol: String) -> some View { modifier(TravelGlyphMotion(symbol: symbol)) }
}

// MARK: - Pieces

/// The big figure: countdown, "2/4", "4", "UTC+9" or "5/5".
private struct TravelFigure: View {
    let look: TravelLook
    /// Compact trailing: h:mm countdown, "+9 h" and "Retour" instead.
    var compact = false

    var body: some View {
        Group {
            if look.countsDown {
                Text(timerInterval: look.countdown, countsDown: true, showsHours: true)
                    .monospacedDigit()
            } else {
                switch look.phase {
                case .hiding:
                    Text(verbatim: "\(look.state.hiddenCount)/\(look.leaving)").travelNumber(Double(look.state.hiddenCount))
                case .newTimeZone:
                    Text(verbatim: compact ? look.shift : look.utc).travelNumber(Double(look.state.utcOffsetMinutes ?? 0))
                case .backHome where compact:
                    Text(TravelLook.text("travel.activity.back"))
                case .restored:
                    Text(verbatim: "\(look.attributes.vaultCount)/\(look.attributes.vaultCount)")
                        .travelNumber(Double(look.attributes.vaultCount))
                default:
                    Text(verbatim: "\(look.count ?? 0)").travelNumber(Double(look.count ?? 0))
                }
            }
        }
        .foregroundStyle(look.tint)
    }
}

/// The phase glyph in the phase colour.
private struct TravelGlyph: View {
    let symbol: String
    let tint: Color
    var size: CGFloat = 17

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size, weight: .semibold))
            .foregroundStyle(tint)
            .travelGlyph(symbol)
            .accessibilityHidden(true)
    }
}

/// A 26 pt ring around a glyph: the departure lead running down by itself, or the hidden vaults.
private struct TravelRing: View {
    let look: TravelLook
    var size: CGFloat = 26

    var body: some View {
        ZStack {
            Circle().stroke(.white.opacity(0.2), lineWidth: size * 0.16)
            if look.countsDown {
                // Runs on its own between updates, with no timer in the app.
                ProgressView(timerInterval: look.leadInterval, countsDown: false) {
                    EmptyView()
                } currentValueLabel: {
                    EmptyView()
                }
                .progressViewStyle(.circular)
                .tint(look.tint)
            } else {
                Circle()
                    .trim(from: 0, to: ringProgress)
                    .stroke(look.tint, style: StrokeStyle(lineWidth: size * 0.16, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(.spring(duration: 0.45, bounce: 0.2), value: ringProgress)
            }
            TravelGlyph(symbol: ringSymbol, tint: look.tint, size: size * 0.42)
        }
        .frame(width: size, height: size)
    }

    private var ringProgress: Double {
        switch look.phase {
        case .hiding: look.state.hiddenProgress(leaving: look.leaving)
        default: 1
        }
    }

    private var ringSymbol: String {
        switch look.phase {
        case .upcoming, .soon: "airplane"
        case .hiding: "eye.slash"
        case .active, .newTimeZone, .restored: "checkmark.shield"
        case .backHome: "house"
        }
    }
}

/// The departure bar and the one button ("Activer", "Désactiver").
private struct TravelProgressRow: View {
    let look: TravelLook
    var buttonHeight: CGFloat = 40
    /// The Lock Screen puts its button next to the figure instead.
    var showsButton = true

    var body: some View {
        HStack(spacing: 12) {
            bar
            if showsButton, let action = look.state.action {
                TravelActionButton(action: action, tripID: look.attributes.tripID, height: buttonHeight)
            }
        }
    }

    @ViewBuilder private var bar: some View {
        if look.countsDown {
            ProgressView(timerInterval: look.leadInterval, countsDown: false) {
                EmptyView()
            } currentValueLabel: {
                EmptyView()
            }
            .progressViewStyle(.linear)
            .tint(look.tint)
            .frame(maxWidth: .infinity)
        } else {
            Capsule()
                .fill(look.tint)
                .frame(height: 6)
                .frame(maxWidth: .infinity)
                .animation(.smooth(duration: 0.4), value: look.phase)
        }
    }
}

private struct TravelActionButton: View {
    let action: TravelActivityState.Action
    let tripID: String
    var height: CGFloat = 40

    var body: some View {
        Group {
            switch action {
            case .enter:
                Button(intent: EnterTravelModeIntent(tripID: tripID)) { label("travel.activity.enter") }
                    .tint(Color(red: 0x58 / 255, green: 0x56 / 255, blue: 0xD6 / 255))
            case .exit:
                Button(intent: ExitTravelModeIntent(tripID: tripID)) { label("travel.activity.exit") }
                    .tint(.white.opacity(0.16))
            }
        }
        .buttonStyle(.borderedProminent)
        .buttonBorderShape(.capsule)
        .foregroundStyle(.white)
        .fixedSize()
    }

    private func label(_ key: String.LocalizationValue) -> some View {
        Text(TravelLook.text(key))
            .font(.system(size: 15, weight: .semibold))
            .lineLimit(1)
            .frame(minHeight: height - 14)
            .padding(.horizontal, 4)
    }
}

/// The Cléon mark: two columns of three dots and a bar (the mockup's `LAT`).
struct LatticeMark: View {
    var body: some View {
        Canvas { context, size in
            let s = min(size.width, size.height) / 100
            for (x, y) in [(23.5, 24.0), (23.5, 50), (23.5, 76), (49.5, 24), (49.5, 50), (49.5, 76)] {
                let rect = CGRect(x: (x - 9) * s, y: (y - 9) * s, width: 18 * s, height: 18 * s)
                context.fill(Path(ellipseIn: rect), with: .color(.white))
            }
            let bar = CGRect(x: 67.5 * s, y: 15 * s, width: 18 * s, height: 70 * s)
            context.fill(Path(roundedRect: bar, cornerRadius: 9 * s), with: .color(.white))
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Dynamic Island

struct TravelCompactLeading: View {
    let look: TravelLook

    var body: some View {
        Group {
            if look.phase == .hiding {
                TravelRing(look: look, size: 22)
            } else {
                TravelGlyph(symbol: look.compactSymbol, tint: look.tint, size: 16)
            }
        }
        .frame(minWidth: 24)
        .padding(.leading, 2)
    }
}

struct TravelCompactTrailing: View {
    let look: TravelLook

    var body: some View {
        Group {
            if look.countsDown {
                // h:mm:ss in a fixed width so the island does not jump every second.
                Text(timerInterval: look.countdown, countsDown: true, showsHours: true)
                    .monospacedDigit()
                    .multilineTextAlignment(.trailing)
                    .frame(width: 56, alignment: .trailing)
                    .foregroundStyle(look.tint)
            } else {
                TravelFigure(look: look, compact: true)
                    .frame(minWidth: 28, alignment: .trailing)
            }
        }
        .font(.system(size: 15, weight: .semibold))
        .lineLimit(1)
        .minimumScaleFactor(0.8)
    }
}

struct TravelMinimal: View {
    let look: TravelLook

    var body: some View {
        TravelRing(look: look, size: 24)
    }
}

struct TravelExpandedLeading: View {
    let look: TravelLook

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(look.title)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(.white.opacity(0.6))
                .lineLimit(1)
            TravelGlyph(symbol: look.symbol, tint: look.tint, size: 20)
        }
        .padding(.leading, 6)
        .padding(.top, 4)
    }
}

struct TravelExpandedTrailing: View {
    let look: TravelLook

    var body: some View {
        VStack(alignment: .trailing, spacing: 0) {
            TravelFigure(look: look)
                .font(.system(size: 26, weight: .semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            if let unit = look.unit {
                Text(unit)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.white.opacity(0.6))
                    .transition(.blurReplace)
            }
        }
        .padding(.trailing, 6)
        .padding(.top, 4)
    }
}

// MARK: - Lock Screen

/// Header (glyph, title, mark), the figure with its unit and the button, then the bar. The
/// height follows the content.
struct TravelLockScreenView: View {
    let attributes: TravelActivityAttributes
    let state: TravelActivityState

    var body: some View {
        let look = TravelLook(attributes: attributes, state: state)
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                TravelGlyph(symbol: look.symbol, tint: look.tint, size: 17)
                    .frame(width: 20, height: 20)
                Text(look.title)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(.white.opacity(0.72))
                    .lineLimit(1)
                Spacer(minLength: 8)
                LatticeMark()
                    .frame(width: 18, height: 18)
                    .opacity(0.9)
            }
            HStack(alignment: .center, spacing: 12) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    TravelFigure(look: look)
                        .font(.system(size: 40, weight: .semibold))
                        .tracking(-1)
                        .lineLimit(1)
                        .minimumScaleFactor(0.6)
                    if let unit = look.unit {
                        Text(unit)
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(.white.opacity(0.6))
                            .transition(.blurReplace)
                    }
                }
                Spacer(minLength: 8)
                if let action = state.action {
                    TravelActionButton(action: action, tripID: attributes.tripID, height: 40)
                        .transition(.blurReplace)
                }
            }
            .frame(minHeight: 46)
            .padding(.top, 6)
            TravelProgressRow(look: look, showsButton: false)
                .padding(.top, 12)
        }
        .padding(14)
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
    }
}

// MARK: - Previews

extension TravelActivityAttributes {
    static let preview = TravelActivityAttributes(
        tripID: "7A3E1C2B-0000-4000-8000-00000000A11E", tripStart: .now.addingTimeInterval(9_600),
        tripEnd: .now.addingTimeInterval(9_600 + 7 * 86_400), vaultCount: 5, leavingCount: 4)
}

extension TravelActivityState {
    static let upcoming = TravelActivityState(phase: .upcoming, departure: .now.addingTimeInterval(9_600), hiddenCount: 0)
    static let soon = TravelActivityState(phase: .soon, departure: .now.addingTimeInterval(2_700), hiddenCount: 0)
    static let hiding = TravelActivityState(phase: .hiding, departure: .now.addingTimeInterval(2_400), hiddenCount: 2)
    static let active = TravelActivityState(
        phase: .active, departure: .now.addingTimeInterval(2_400), hiddenCount: 4, activeSince: .now)
    static let newTimeZone = TravelActivityState(
        phase: .newTimeZone, departure: .now.addingTimeInterval(-36_000), hiddenCount: 4, activeSince: .now,
        utcOffsetMinutes: 540, shiftMinutes: 540)
    static let backHome = TravelActivityState(
        phase: .backHome, departure: .now.addingTimeInterval(-7 * 86_400), hiddenCount: 4, activeSince: .now)
    static let restored = TravelActivityState(
        phase: .restored, departure: .now.addingTimeInterval(-7 * 86_400), hiddenCount: 0)
}

#Preview("Lock Screen", as: .content, using: TravelActivityAttributes.preview) {
    TravelLiveActivity()
} contentStates: {
    TravelActivityState.upcoming
    TravelActivityState.soon
    TravelActivityState.hiding
    TravelActivityState.active
    TravelActivityState.newTimeZone
    TravelActivityState.backHome
    TravelActivityState.restored
}

#Preview("Compact", as: .dynamicIsland(.compact), using: TravelActivityAttributes.preview) {
    TravelLiveActivity()
} contentStates: {
    TravelActivityState.upcoming
    TravelActivityState.soon
    TravelActivityState.hiding
    TravelActivityState.active
    TravelActivityState.newTimeZone
    TravelActivityState.backHome
    TravelActivityState.restored
}

#Preview("Minimal", as: .dynamicIsland(.minimal), using: TravelActivityAttributes.preview) {
    TravelLiveActivity()
} contentStates: {
    TravelActivityState.soon
    TravelActivityState.hiding
    TravelActivityState.active
    TravelActivityState.backHome
}

#Preview("Expanded", as: .dynamicIsland(.expanded), using: TravelActivityAttributes.preview) {
    TravelLiveActivity()
} contentStates: {
    TravelActivityState.upcoming
    TravelActivityState.soon
    TravelActivityState.hiding
    TravelActivityState.active
    TravelActivityState.newTimeZone
    TravelActivityState.backHome
    TravelActivityState.restored
}
