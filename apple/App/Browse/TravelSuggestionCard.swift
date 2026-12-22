import DesignKit
import SwiftUI
import VaultKit

/// "Tu voyages ?" (spec 2026-11-02, section 6.3): on Accueil (iPhone) and in the sidebar (iPad and
/// Mac) when `TravelDetection` finds the device far from its usual places. Oui opens the Travel Mode
/// confirmation, Non teaches the place, Plus tard stays quiet until home. With Travel Mode on and
/// the device home again: "De retour ?".
struct TravelSuggestionCard: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var compact = false

    var body: some View {
        switch model.travel.prompt {
        case .suggest(let reason, _):
            let text = Self.text(for: reason)
            card(
                title: text.title,
                detail: text.detail,
                symbol: text.symbol,
                error: Self.autoError(for: reason, message: model.travel.lastAutoError)
            ) {
                Button("app.yes") {
                    if case .flightFound = reason {
                        // The trip editor first, with the flight's dates: Travel Mode comes later.
                        model.travel.answerYesFlight()
                        model.travelSheet = .tripFromCalendar
                    } else {
                        model.travel.answerYes()
                        model.travelSheet = .enter
                    }
                }
                .cardActionStyle(quiet: compact)
                .accessibilityIdentifier("travel.suggest.yes")
                Button("travel.suggest.no") { withAnimation(Motion.layout(reduceMotion: reduceMotion)) { model.travel.answerNo() } }
                    .cardAnswerStyle(quiet: compact)
                    .accessibilityIdentifier("travel.suggest.no")
                Button("app.later") { withAnimation(Motion.layout(reduceMotion: reduceMotion)) { model.travel.answerNotNow() } }
                    .buttonStyle(.borderless)
                    .foregroundStyle(.secondaryInk)
                    .accessibilityIdentifier("travel.suggest.later")
            }
            .accessibilityIdentifier("travel.suggest")
        case .welcomeBack:
            card(
                title: "travel.welcome.title",
                detail: "travel.welcome.body",
                symbol: "airplane.arrival"
            ) {
                Button("travel.welcome.turnOff") { model.travelSheet = .exit }
                    .cardActionStyle(quiet: compact)
                    .accessibilityIdentifier("travel.welcome.exit")
                Button("app.later") { withAnimation(Motion.layout(reduceMotion: reduceMotion)) { model.travel.dismissWelcome() } }
                    .buttonStyle(.borderless)
                    .foregroundStyle(.secondaryInk)
                    .accessibilityIdentifier("travel.welcome.later")
            }
            .accessibilityIdentifier("travel.welcome")
        case .none, .autoEnter:
            // `.autoEnter`: AppModel enters Travel Mode at the unlock, the card has nothing to ask.
            EmptyView()
        }
    }

    /// The card's words follow why it appears. The airport reason is not produced yet (phase C) and
    /// speaks like "away" until its own text comes.
    private static func text(for reason: TravelReason)
        -> (title: LocalizedStringKey, detail: LocalizedStringKey, symbol: String) {
        switch reason {
        case .tripStarting:
            ("travel.trip.title", "travel.trip.body", "airplane.departure")
        case .newTimeZone:
            ("travel.timezone.title", "travel.timezone.body", "clock.arrow.2.circlepath")
        case .flightFound(_, let start, _):
            ("travel.flight.title", "travel.flight.body \(start.formatted(.dateTime.day().month(.abbreviated)))", "airplane")
        case .away, .atAirport:
            ("travel.suggest.title", "travel.suggest.body", "airplane.departure")
        }
    }

    /// Why the automatic entry failed, only on the trip's own card.
    private static func autoError(for reason: TravelReason, message: String?) -> String? {
        guard case .tripStarting = reason, let message else { return nil }
        return String(localized: "travel.auto.failed \(message)")
    }

    private func card<Buttons: View>(
        title: LocalizedStringKey, detail: LocalizedStringKey, symbol: String, error: String? = nil,
        @ViewBuilder buttons: () -> Buttons
    ) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Space.s) {
                Image(systemName: symbol)
                    .foregroundStyle(.secondaryInk)
                    .accessibilityHidden(true)
                Text(title)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .font(.headline)
            Text(detail)
                .font(.footnote)
                .foregroundStyle(.secondaryInk)
                .fixedSize(horizontal: false, vertical: true)
            if let error {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(Theme.RX.Palette.warning.color)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("travel.suggest.error")
            }
            HStack(spacing: Theme.Space.s) { buttons() }
                .controlSize(compact ? .regular : .large)
        }
        .accessibilityElement(children: .contain)
    }
}
