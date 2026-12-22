import AppKit
import FillKit
import OnePassCore

/// The look the pill and the picker share. The helper does not link DesignKit: these are its roles
/// (`RX.Palette`, `RX.Radius`, `ItemIcon`), by value.
enum FillStyle {
    /// A card, and the row selection concentric with it, 8 pt inside.
    static let cardRadius: CGFloat = 20
    static let rowRadius: CGFloat = 12

    static let accent = NSColor(srgbRed: 0x58 / 255, green: 0x56 / 255, blue: 0xD6 / 255, alpha: 1)
    /// The selected row.
    static let accentSoft = dynamic(
        light: accent.withAlphaComponent(0.12),
        dark: NSColor(srgbRed: 0xA3 / 255, green: 0xA2 / 255, blue: 0xE8 / 255, alpha: 0.18))
    /// What the mouse is over.
    static let hover = dynamic(light: NSColor(white: 0, alpha: 0.06), dark: NSColor(white: 1, alpha: 0.1))

    private static func dynamic(light: NSColor, dark: NSColor) -> NSColor {
        NSColor(name: nil) { $0.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light }
    }

    /// The system material every surface sits on, dark and light with the system.
    @MainActor static func surface(radius: CGFloat) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .popover
        view.state = .active
        view.blendingMode = .behindWindow
        view.wantsLayer = true
        view.layer?.cornerRadius = radius
        view.layer?.cornerCurve = .continuous
        view.layer?.masksToBounds = true
        return view
    }

    /// A login's tile: its letter on its color, as the app draws an item with no brand icon.
    /// `leading` leaves room before it.
    static func tile(_ login: FfiFillCandidate, side: CGFloat, leading: CGFloat = 0) -> NSImage {
        let color = TileColor(hex: login.iconColor)
        let letter = String(login.iconLetter.prefix(1))
        return NSImage(size: NSSize(width: leading + side, height: side), flipped: false) { whole in
            let rect = CGRect(x: whole.maxX - side, y: whole.minY, width: side, height: side)
            let corner = side * 9 / 38
            let fill = color.map { NSColor(srgbRed: $0.red, green: $0.green, blue: $0.blue, alpha: 1) }
            (fill ?? .secondaryLabelColor).setFill()
            NSBezierPath(roundedRect: rect, xRadius: corner, yRadius: corner).fill()
            let ink: NSColor = color?.wantsDarkInk == true ? .black : .white
            let text = NSAttributedString(
                string: letter,
                attributes: [.font: NSFont.systemFont(ofSize: side * 0.5, weight: .semibold), .foregroundColor: ink])
            let size = text.size()
            text.draw(at: NSPoint(x: rect.midX - size.width / 2, y: rect.midY - size.height / 2))
            return true
        }
    }
}

/// The control next to a sign-in field (spec, Pill): a borderless, non-activating panel kept out of
/// screen capture, inside the field's trailing edge. It shows the login the app expects, icon and
/// account: a click fills it, and the chevron opens the picker. With none expected, the whole pill
/// opens the picker. It also shows a short message near the field ("Copied, paste with ⌘V", "Fill
/// stopped").
@MainActor
final class Pill {
    /// A click on the login shown.
    var onFill: (() -> Void)?
    /// A click on the chevron, or on a pill that shows no login.
    var onChoose: (() -> Void)?

    private let panel: NSPanel
    private let login = PillButton()
    private let chevron = PillButton()
    private let label = NSTextField(labelWithString: "")
    /// The pill's width once a login is shown, before the field's own width has its say.
    private var idealWidth: CGFloat = Pill.height
    /// The login on the pill, nil while the key alone shows.
    private var shown: FfiFillCandidate?
    /// Where the first button ends: at the chevron, or at the pill's own edge without one.
    private let endsAtChevron: NSLayoutConstraint
    private let endsAtEdge: NSLayoutConstraint
    private var messageTask: Task<Void, Never>?
    private static let height: CGFloat = 28
    private static let compactWidth = height * 2
    private static let maxWidth: CGFloat = 240
    private static let leastWidth: CGFloat = 112
    private static let tileSide: CGFloat = 18

    init() {
        panel = Self.makePanel()
        let content = FillStyle.surface(radius: Self.height / 2)
        endsAtChevron = login.trailingAnchor.constraint(equalTo: chevron.leadingAnchor)
        endsAtEdge = login.trailingAnchor.constraint(equalTo: content.trailingAnchor)
        login.target = self
        login.action = #selector(loginClicked)
        login.setAccessibilityIdentifier("fill.pill")
        login.imageHugsTitle = true
        // The text of a borderless button goes gray in a window that never takes the keyboard.
        login.contentTintColor = .labelColor
        login.font = .preferredFont(forTextStyle: .callout)
        login.cell?.lineBreakMode = .byTruncatingMiddle
        login.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        chevron.target = self
        chevron.action = #selector(chevronClicked)
        chevron.setAccessibilityIdentifier("fill.pill.choose")
        chevron.image = NSImage(systemSymbolName: "chevron.down", accessibilityDescription: nil)?
            .withSymbolConfiguration(.init(textStyle: .callout))
        chevron.contentTintColor = .secondaryLabelColor
        chevron.name(String(localized: "fill.pill.choose"))
        label.font = .preferredFont(forTextStyle: .callout)
        label.lineBreakMode = .byTruncatingTail
        label.isHidden = true
        for view in [login, chevron, label] {
            view.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(view)
        }
        NSLayoutConstraint.activate([
            login.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            chevron.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            chevron.widthAnchor.constraint(equalToConstant: Self.height),
            label.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 12),
            label.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -12),
            label.centerYAnchor.constraint(equalTo: content.centerYAnchor),
        ])
        for button in [login, chevron] {
            NSLayoutConstraint.activate([
                button.topAnchor.constraint(equalTo: content.topAnchor),
                button.bottomAnchor.constraint(equalTo: content.bottomAnchor),
            ])
        }
        panel.contentView = content
        reset()
    }

    var isVisible: Bool { panel.isVisible }

    /// Shows the pill at `axFrame`, the field's `AXFrame` (top-left coordinates), with no login yet.
    func show(at axFrame: CGRect) {
        guard messageTask == nil else { return }
        reset()
        place(size(in: axFrame), at: axFrame)
        panel.orderFrontRegardless()
    }

    /// The login a click fills from now on, on the pill already shown at `axFrame`.
    func offer(_ candidate: FfiFillCandidate, at axFrame: CGRect) {
        guard panel.isVisible, messageTask == nil else { return }
        let account = Self.account(of: candidate)
        shown = candidate
        endsAtEdge.isActive = false
        endsAtChevron.isActive = true
        chevron.isHidden = false
        login.name(String(localized: "fill.pill.fill \(account) \(candidate.vaultName)"))
        login.title = account
        drawLogin(withAccount: true)
        idealWidth = min(ceil(login.intrinsicContentSize.width) + 8 + Self.height, Self.maxWidth)
        place(size(in: axFrame), at: axFrame)
    }

    /// Follows the field when it moves or scrolls.
    func move(to axFrame: CGRect) {
        guard panel.isVisible, messageTask == nil else { return }
        place(size(in: axFrame), at: axFrame)
    }

    func hide() {
        guard messageTask == nil else { return }
        panel.orderOut(nil)
    }

    /// A message for a few seconds, at the field when its frame is known, else at the top of the
    /// screen with the mouse.
    func flash(_ text: String, near axFrame: CGRect?) {
        messageTask?.cancel()
        login.isHidden = true
        chevron.isHidden = true
        label.isHidden = false
        label.stringValue = text
        let width = min(max(ceil(label.intrinsicContentSize.width) + 24, 80), 420)
        let size = CGSize(width: width, height: Self.height)
        if let axFrame, axFrame != .zero {
            place(size, at: axFrame)
        } else {
            let screen = NSScreen.screens.first { NSMouseInRect(NSEvent.mouseLocation, $0.frame, false) } ?? NSScreen.main
            let visible = screen?.visibleFrame ?? .zero
            panel.setFrame(
                CGRect(x: visible.midX - width / 2, y: visible.maxY - size.height - 12, width: width, height: size.height),
                display: true)
        }
        panel.orderFrontRegardless()
        NSAccessibility.post(
            element: panel, notification: .announcementRequested,
            userInfo: [.announcement: text, .priority: NSAccessibilityPriorityLevel.high.rawValue])
        messageTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(3))
            guard let self, !Task.isCancelled else { return }
            self.messageTask = nil
            self.panel.orderOut(nil)
        }
    }

    /// What names a login in one line: its username, else its title.
    static func account(of candidate: FfiFillCandidate) -> String {
        [candidate.account, candidate.subtitle, candidate.title].compactMap { $0 }.first { !$0.isEmpty } ?? ""
    }

    /// The key alone: the picker is one click away while the app is asked for a login.
    private func reset() {
        shown = nil
        endsAtChevron.isActive = false
        endsAtEdge.isActive = true
        idealWidth = Self.height
        label.isHidden = true
        chevron.isHidden = true
        login.isHidden = false
        login.title = ""
        login.imagePosition = .imageOnly
        login.image = NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil)?
            .withSymbolConfiguration(.init(textStyle: .callout))
        login.name(String(localized: "fill.pill.help"))
    }

    private func drawLogin(withAccount: Bool) {
        guard let shown else { return }
        login.image = FillStyle.tile(shown, side: Self.tileSide, leading: withAccount ? 6 : 0)
        login.imagePosition = withAccount ? .imageLeading : .imageOnly
    }

    /// The account shows while it leaves room in the field, else the tile alone.
    private func size(in field: CGRect) -> CGSize {
        guard shown != nil else { return CGSize(width: Self.height, height: Self.height) }
        let width = ScreenGeometry.pillWidth(
            ideal: idealWidth, least: Self.leastWidth, compact: Self.compactWidth, field: field.width)
        let withAccount = width != Self.compactWidth
        if withAccount != (login.imagePosition == .imageLeading) { drawLogin(withAccount: withAccount) }
        return CGSize(width: width, height: Self.height)
    }

    /// Places a panel of `size` against the trailing edge of the field, on the field's screen.
    /// `AXFrame` is flipped around the main screen's height (the screen at the AppKit origin),
    /// which converts a frame on any screen of the arrangement.
    private func place(_ size: CGSize, at axFrame: CGRect) {
        let primaryHeight = NSScreen.screens.first?.frame.height ?? 0
        let field = ScreenGeometry.appKitRect(fromAX: axFrame, primaryScreenHeight: primaryHeight)
        let center = CGPoint(x: field.midX, y: field.midY)
        let screen = NSScreen.screens.first { $0.frame.contains(center) } ?? NSScreen.main
        let visible = screen?.visibleFrame ?? field
        let origin = ScreenGeometry.pillOrigin(field: field, pill: size, visible: visible)
        let frame = CGRect(origin: origin, size: size)
        if panel.frame != frame { panel.setFrame(frame, display: true) }
    }

    @objc private func loginClicked() {
        if shown != nil { onFill?() } else { onChoose?() }
    }

    @objc private func chevronClicked() {
        onChoose?()
    }

    private static func makePanel() -> NSPanel {
        let panel = NSPanel(
            contentRect: CGRect(x: 0, y: 0, width: height, height: height),
            styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: true)
        panel.isFloatingPanel = true
        panel.level = .popUpMenu
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.sharingType = .none
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
        return panel
    }
}

/// One part of the pill: borderless, lit under the mouse, and pressed by the first click in a panel
/// that never takes the keyboard.
private final class PillButton: NSButton {
    private var isOver = false { didSet { needsDisplay = true } }

    init() {
        super.init(frame: .zero)
        isBordered = false
        title = ""
        wantsLayer = true
        addTrackingArea(
            NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self))
    }

    required init?(coder: NSCoder) { nil }

    /// The one name of the button, seen under the mouse and spoken.
    func name(_ text: String) {
        toolTip = text
        setAccessibilityLabel(text)
    }

    override var wantsUpdateLayer: Bool { false }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func mouseEntered(with event: NSEvent) { isOver = true }
    override func mouseExited(with event: NSEvent) { isOver = false }
    override func viewDidHide() {
        super.viewDidHide()
        isOver = false
    }

    override func draw(_ dirtyRect: NSRect) {
        if isOver {
            FillStyle.hover.setFill()
            bounds.fill()
        }
        super.draw(dirtyRect)
    }
}
