import Foundation

/// What the square "Score" and "Ton plan" widgets show, written by the app next to the codes
/// snapshot (`insights.json`). Counts and fixed step titles only: no item, site or vault name.
public struct GlanceInsights: Codable, Sendable, Hashable {
    /// The last Watchtower score over 100.
    public var score: Int?
    public var plan: GlancePlan?
    public var updatedAt: Date

    public init(score: Int? = nil, plan: GlancePlan? = nil, updatedAt: Date) {
        self.score = score
        self.plan = plan
        self.updatedAt = updatedAt
    }

    /// The headline under the score ring, from the same thresholds as Watchtower.
    public enum Headline: String, Sendable {
        case attention, almost, good

        public init(score: Int) {
            switch score {
            case 80...: self = .good
            case 60..<80: self = .almost
            default: self = .attention
            }
        }
    }
}

/// The plan built at onboarding: its steps in order and how many are done.
public struct GlancePlan: Codable, Sendable, Hashable {
    public struct Step: Codable, Sendable, Hashable, Identifiable {
        public var id: String
        /// Already localized by the app ("Changer 3 mots de passe exposés").
        public var title: String
        public var symbol: String
        public var tint: GlanceTint

        public init(id: String, title: String, symbol: String, tint: GlanceTint) {
            self.id = id
            self.title = title
            self.symbol = symbol
            self.tint = tint
        }
    }

    public var steps: [Step]
    public var done: Int

    public init(steps: [Step], done: Int) {
        self.steps = steps
        self.done = min(max(0, done), steps.count)
    }

    /// The next step, `nil` once every step is done.
    public var next: Step? { done < steps.count ? steps[done] : nil }
    public var finished: Bool { done >= steps.count }
}

public struct GlanceInsightsStore: Sendable {
    private let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    /// Next to `glance.json` in the App Group; nil when the group is unavailable.
    public static func shared() -> GlanceInsightsStore? {
        guard let container = AppGroup.containerURL() else { return nil }
        return GlanceInsightsStore(directory: container.appendingPathComponent("Library/OnePass", isDirectory: true))
    }

    private var fileURL: URL { directory.appendingPathComponent("insights.json") }

    public func read() -> GlanceInsights? {
        guard let data = try? Data(contentsOf: fileURL) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try? decoder.decode(GlanceInsights.self, from: data)
    }

    public func write(_ insights: GlanceInsights) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        let data = try encoder.encode(insights)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        #if os(iOS) || os(watchOS) || os(visionOS)
            try data.write(to: fileURL, options: [.atomic, .completeFileProtection])
        #else
            try data.write(to: fileURL, options: [.atomic])
        #endif
    }

    /// Changes one part and keeps the other: the score and the plan come from different places.
    @discardableResult
    public func update(now: Date = .now, _ change: (inout GlanceInsights) -> Void) throws -> GlanceInsights {
        let existing = read()
        var insights = existing ?? GlanceInsights(updatedAt: now)
        change(&insights)
        // Nothing new: no write, so the widgets are not reloaded for nothing.
        if let existing, existing.score == insights.score, existing.plan == insights.plan { return existing }
        insights.updatedAt = now
        try write(insights)
        return insights
    }

    public func clear() {
        try? FileManager.default.removeItem(at: fileURL)
    }
}
