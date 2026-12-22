import ActivityKit
import GlanceKit
import SwiftUI
import WidgetKit

/// The Travel Mode trip on the Lock Screen and in the Dynamic Island: the state, the figure, one
/// button. Counts, times and a time zone only: never a vault name or a destination.
struct TravelLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: TravelActivityAttributes.self) { context in
            TravelLockScreenView(attributes: context.attributes, state: context.state)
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
                    if let action = context.state.action {
                        TravelActionButton(action: action, tripID: context.attributes.tripID)
                            .padding(.top, 12)
                    }
                }
            } compactLeading: {
                TravelGlyph(look: look)
                    .padding(.leading, 4)
            } compactTrailing: {
                TravelCompactTrailing(look: look)
            } minimal: {
                TravelGlyph(look: look)
            }
        }
    }
}

// MARK: - What each phase shows

/// Title, figure, unit, glyph and colour of a phase, shared by every presentation so they never
/// disagree.
struct TravelLook {
    let attributes: TravelActivityAttributes
    let state: TravelActivityState

    var phase: TravelActivityState.Phase { state.phase }
    var leaving: Int { max(attributes.leavingCount, state.hiddenCount) }

    /// Orange under an hour, in the island only: the island is always black, the Lock Screen is
    /// not and orange is too pale there.
    var islandTint: Color { phase == .soon ? .orange : .primary }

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

    /// The glyph of the compact and minimal island.
    var symbol: String {
        switch phase {
        case .upcoming, .soon: "airplane"
        case .hiding: "eye.slash"
        case .active, .newTimeZone: "checkmark.shield"
        case .backHome: "house"
        case .restored: "checkmark"
        }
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

    var countdown: ClosedRange<Date> {
        let start = min(Date.now, state.departure)
        return start...max(start, state.departure)
    }

    var utc: String { TravelOffsetFormat.utc(state.utcOffsetMinutes ?? 0) }
    var shift: String { TravelOffsetFormat.shift(state.shiftMinutes ?? 0) }

    static func text(_ key: String.LocalizationValue) -> LocalizedStringResource {
        LocalizedStringResource(key, table: "TravelActivity")
    }
}

// MARK: - Pieces

/// The figure: countdown, "2/4", "4", "UTC+9" or "5/5".
private struct TravelFigure: View {
    let look: TravelLook
    /// Compact trailing: "+9 h" and "Retour" instead.
    var compact = false

    var body: some View {
        Group {
            if look.countsDown {
                Text(timerInterval: look.countdown, countsDown: true, showsHours: true)
            } else {
                switch look.phase {
                case .hiding:
                    Text(verbatim: "\(look.state.hiddenCount)/\(look.leaving)")
                case .newTimeZone:
                    Text(verbatim: compact ? look.shift : look.utc)
                case .backHome where compact:
                    Text(TravelLook.text("travel.activity.back"))
                case .restored:
                    Text(verbatim: "\(look.attributes.vaultCount)/\(look.attributes.vaultCount)")
                default:
                    Text(verbatim: "\(look.count ?? 0)")
                }
            }
        }
        .monospacedDigit()
    }
}

/// The phase in the compact and minimal island. The title is not on screen there, so VoiceOver
/// reads it here.
private struct TravelGlyph: View {
    let look: TravelLook

    var body: some View {
        Image(systemName: look.symbol)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(look.islandTint)
            .accessibilityLabel(Text(look.title))
    }
}

/// The one button: "Activer" or "Désactiver".
private struct TravelActionButton: View {
    let action: TravelActivityState.Action
    let tripID: String

    var body: some View {
        Group {
            switch action {
            case .enter:
                Button(intent: EnterTravelModeIntent(tripID: tripID)) { label("travel.activity.enter") }
            case .exit:
                Button(intent: ExitTravelModeIntent(tripID: tripID)) { label("travel.activity.exit") }
            }
        }
        .buttonStyle(.borderedProminent)
        .buttonBorderShape(.capsule)
        .tint(.glanceAccent)
        .foregroundStyle(.white)
        .fixedSize()
    }

    private func label(_ key: String.LocalizationValue) -> some View {
        Text(TravelLook.text(key))
            .font(.subheadline.weight(.semibold))
            .lineLimit(1)
            .frame(minHeight: 32)
            .padding(.horizontal, 4)
    }
}

// MARK: - Dynamic Island

struct TravelCompactTrailing: View {
    let look: TravelLook

    var body: some View {
        Group {
            if look.countsDown {
                // h:mm:ss in a fixed width so the island does not jump every second.
                TravelFigure(look: look, compact: true)
                    .multilineTextAlignment(.trailing)
                    .frame(width: 56, alignment: .trailing)
            } else {
                TravelFigure(look: look, compact: true)
                    .frame(minWidth: 28, alignment: .trailing)
            }
        }
        .font(.subheadline.weight(.semibold))
        .foregroundStyle(look.islandTint)
        .lineLimit(1)
        .minimumScaleFactor(0.8)
    }
}

struct TravelExpandedLeading: View {
    let look: TravelLook

    var body: some View {
        Text(look.title)
            .font(.subheadline)
            .lineLimit(2)
            .padding(.leading, 8)
            .padding(.top, 4)
    }
}

struct TravelExpandedTrailing: View {
    let look: TravelLook

    var body: some View {
        VStack(alignment: .trailing, spacing: 0) {
            TravelFigure(look: look)
                .font(.title2.weight(.semibold))
                .foregroundStyle(look.islandTint)
                .multilineTextAlignment(.trailing)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            if let unit = look.unit {
                Text(unit)
                    .font(.footnote)
                    .foregroundStyle(.glanceSecondary)
            }
        }
        .padding(.trailing, 8)
        .padding(.top, 4)
    }
}

// MARK: - Lock Screen

/// The title, then the figure with its unit and the button. The height follows the content.
struct TravelLockScreenView: View {
    let attributes: TravelActivityAttributes
    let state: TravelActivityState

    var body: some View {
        let look = TravelLook(attributes: attributes, state: state)
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(look.title)
                    .font(.subheadline)
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    TravelFigure(look: look)
                        .font(.largeTitle.weight(.semibold))
                    if let unit = look.unit {
                        Text(unit)
                            .font(.subheadline)
                            .foregroundStyle(.glanceSecondary)
                    }
                }
                .minimumScaleFactor(0.6)
            }
            .lineLimit(1)
            Spacer(minLength: 0)
            if let action = state.action {
                TravelActionButton(action: action, tripID: attributes.tripID)
            }
        }
        .padding(16)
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
