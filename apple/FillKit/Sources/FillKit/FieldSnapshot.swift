import CoreGraphics
import Foundation

/// Attributes of one focused element, read once by the helper. Fixtures decode it from JSON, so
/// every field except `bundleID` may be missing.
public struct FieldSnapshot: Codable, Sendable, Equatable {
    public var role: String?
    public var subrole: String?
    public var title: String?
    public var placeholder: String?
    public var label: String?
    public var domIdentifier: String?
    public var domClasses: [String]
    /// The DOM `type` of a web input (`password`, `text`...), when the page exposes it.
    public var domInputType: String?
    public var frame: CGRect
    public var pid: Int32
    public var bundleID: String
    public var windowTitle: String?
    public var url: URL?
    /// Whether the field sits in a web area, whose address is then `url`. False for a browser's own
    /// address bar, where `url` is the window's document.
    public var inWebArea: Bool

    public init(
        role: String? = nil, subrole: String? = nil, title: String? = nil,
        placeholder: String? = nil, label: String? = nil, domIdentifier: String? = nil,
        domClasses: [String] = [], domInputType: String? = nil, frame: CGRect = .zero, pid: Int32 = 0,
        bundleID: String, windowTitle: String? = nil, url: URL? = nil, inWebArea: Bool = false
    ) {
        self.role = role
        self.subrole = subrole
        self.title = title
        self.placeholder = placeholder
        self.label = label
        self.domIdentifier = domIdentifier
        self.domClasses = domClasses
        self.domInputType = domInputType
        self.frame = frame
        self.pid = pid
        self.bundleID = bundleID
        self.windowTitle = windowTitle
        self.url = url
        self.inWebArea = inWebArea
    }

    private enum CodingKeys: String, CodingKey {
        case role, subrole, title, placeholder, label, domIdentifier, domClasses, domInputType
        case frame, pid, bundleID, windowTitle, url, inWebArea
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        role = try c.decodeIfPresent(String.self, forKey: .role)
        subrole = try c.decodeIfPresent(String.self, forKey: .subrole)
        title = try c.decodeIfPresent(String.self, forKey: .title)
        placeholder = try c.decodeIfPresent(String.self, forKey: .placeholder)
        label = try c.decodeIfPresent(String.self, forKey: .label)
        domIdentifier = try c.decodeIfPresent(String.self, forKey: .domIdentifier)
        domClasses = try c.decodeIfPresent([String].self, forKey: .domClasses) ?? []
        domInputType = try c.decodeIfPresent(String.self, forKey: .domInputType)
        frame = try c.decodeIfPresent(CGRect.self, forKey: .frame) ?? .zero
        pid = try c.decodeIfPresent(Int32.self, forKey: .pid) ?? 0
        bundleID = try c.decode(String.self, forKey: .bundleID)
        windowTitle = try c.decodeIfPresent(String.self, forKey: .windowTitle)
        url = try c.decodeIfPresent(URL.self, forKey: .url)
        inWebArea = try c.decodeIfPresent(Bool.self, forKey: .inWebArea) ?? false
    }
}
