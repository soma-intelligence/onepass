import AppKit
import FillKit
import OnePassCore

/// What the picker shows.
enum PickerState {
    case loading
    /// The logins to pick from. `note` says why the list is what it is (no match, URL unreadable).
    /// `host` is the web page an app that is no browser shows: the picker asks whether to offer its
    /// logins there (`onAnswer`).
    case list([FfiFillCandidate], note: String?, host: String? = nil)
    /// A message, with the one button that helps.
    case message(String, action: PickerAction?)
}

enum PickerAction {
    /// "Ouvrir Cléon": the app is not running or its bridge is down.
    case openApp
    /// The vault is locked: bring the app forward to unlock.
    case unlock
    /// The fill could not reach the field: copy the value instead.
    case copy
}

/// The account list (spec, Picker), opened by the pill or the shortcut: a search field, the
/// candidates, and "Remember for this app" for an app target. A non-activating panel that takes
/// the keyboard without taking the front from the app being filled, kept out of screen capture.
/// The arrows move in the list, Return picks, Tab goes to the buttons, Escape closes.
@MainActor
final class Picker: NSObject, NSSearchFieldDelegate, NSTableViewDataSource, NSTableViewDelegate, NSWindowDelegate {
    /// The login picked and whether to remember it for the app.
    var onPick: ((FfiFillCandidate, Bool) -> Void)?
    /// The search text, after a short pause in typing.
    var onSearch: ((String) -> Void)?
    var onAction: ((PickerAction) -> Void)?
    /// The answer about the web page of the app: offer its logins there, or not.
    var onAnswer: ((Bool) -> Void)?
    /// Closed without a pick (Escape, a click elsewhere).
    var onClose: (() -> Void)?

    private let panel: PickerPanel
    private let search = NSSearchField()
    private let table = NSTableView()
    private let scroll = NSScrollView()
    private let note = NSTextField(wrappingLabelWithString: "")
    private let message = NSTextField(wrappingLabelWithString: "")
    private let actionButton = PickerButton(title: "", target: nil, action: nil)
    private let question = NSTextField(wrappingLabelWithString: "")
    private let refuse = PickerButton(title: String(localized: "fill.picker.webApp.refuse"), target: nil, action: nil)
    private let allow = PickerButton(title: String(localized: "fill.picker.webApp.allow"), target: nil, action: nil)
    /// What stands between the search field and the list: the question, then the note.
    private let header = NSStackView()
    private let answers = NSStackView()
    /// Between the header and the list, gone with the header.
    private lazy var listGap = scroll.topAnchor.constraint(equalTo: header.bottomAnchor)
    private let spinner = NSProgressIndicator()
    private let remember = PickerButton(
        checkboxWithTitle: String(localized: "fill.picker.remember"), target: nil, action: nil)
    private var rows: [FfiFillCandidate] = []
    private var action: PickerAction?
    private var searchTask: Task<Void, Never>?
    private var spinnerTask: Task<Void, Never>?
    private var closing = false
    private static let size = CGSize(width: 360, height: 360)
    private static let inset: CGFloat = 12
    private static let gap: CGFloat = 8

    override init() {
        panel = PickerPanel(
            contentRect: CGRect(origin: .zero, size: Self.size), styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered, defer: true)
        super.init()
        panel.isFloatingPanel = true
        panel.level = .popUpMenu
        panel.hidesOnDeactivate = false
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.sharingType = .none
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
        panel.delegate = self
        panel.onCancel = { [weak self] in self?.dismiss() }
        panel.setAccessibilityLabel(String(localized: "fill.pill.choose"))
        build()
    }

    var isOpen: Bool { panel.isVisible }

    /// Opens near the field (`AXFrame`, top-left coordinates), or centred on the screen with the
    /// mouse. `query` starts a search.
    func open(near axFrame: CGRect?, query: String?) {
        closing = false
        setRemember(shown: false, on: false)
        search.stringValue = query ?? ""
        show(.loading)
        panel.setFrame(CGRect(origin: origin(near: axFrame), size: Self.size), display: true)
        // A non-activating panel: the keys come here, the app being filled stays in front.
        panel.makeKeyAndOrderFront(nil)
        panel.makeFirstResponder(search)
    }

    /// The "Remember" box: for an app target that is no browser. A hidden one is off.
    func setRemember(shown: Bool, on: Bool) {
        remember.isHidden = !shown
        remember.state = shown && on ? .on : .off
    }

    func show(_ state: PickerState) {
        spinnerTask?.cancel()
        spinner.stopAnimation(nil)
        spinner.isHidden = true
        action = nil
        var asks = false
        switch state {
        case .loading:
            rows = []
            setList(visible: false)
            message.isHidden = true
            actionButton.isHidden = true
            // A list that comes at once shows no spinner before it.
            spinnerTask = Task { [weak self] in
                try? await Task.sleep(for: .milliseconds(400))
                guard let self, !Task.isCancelled else { return }
                self.spinner.isHidden = false
                self.spinner.startAnimation(nil)
            }
        case .list(let candidates, let text, let host):
            rows = candidates
            setList(visible: true)
            // With nothing to list, the note is the message.
            message.isHidden = !candidates.isEmpty
            message.stringValue = text ?? String(localized: "fill.picker.noLogin")
            note.stringValue = text ?? ""
            note.isHidden = text == nil || candidates.isEmpty
            if let host {
                asks = true
                question.stringValue = String(localized: "fill.picker.webApp.question \(host)")
            }
            actionButton.isHidden = true
            table.reloadData()
            if !rows.isEmpty {
                table.selectRowIndexes([0], byExtendingSelection: false)
                table.scrollRowToVisible(0)
            }
        case .message(let text, let next):
            rows = []
            setList(visible: false)
            message.isHidden = false
            message.stringValue = text
            action = next
            actionButton.isHidden = next == nil
            actionButton.title = next.map(Self.title(of:)) ?? ""
        }
        if asks, question.isHidden { announce(question.stringValue) }
        question.isHidden = !asks
        answers.isHidden = !asks
        listGap.constant = asks || !note.isHidden ? Self.gap : 0
        // A button that went away gives the keys back to the search field.
        if panel.isVisible, (panel.firstResponder as? NSView)?.isHiddenOrHasHiddenAncestor == true {
            panel.makeFirstResponder(search)
        }
    }

    /// Puts `text` in the search field, as the query the list shows, without a new search.
    func setQuery(_ text: String) {
        searchTask?.cancel()
        search.stringValue = text
    }

    /// Closes without telling `onClose` (a pick, or the controller's own close).
    func close() {
        closing = true
        searchTask?.cancel()
        spinnerTask?.cancel()
        panel.orderOut(nil)
        rows = []
        table.reloadData()
    }

    private func dismiss() {
        guard !closing else { return }
        close()
        onClose?()
    }

    private func pick(row: Int) {
        guard rows.indices.contains(row) else { return }
        let candidate = rows[row]
        let keep = !remember.isHidden && remember.state == .on
        close()
        onPick?(candidate, keep)
    }

    // MARK: Layout

    private func build() {
        let content = FillStyle.surface(radius: FillStyle.cardRadius)

        search.placeholderString = String(localized: "common.search")
        search.delegate = self
        search.controlSize = .large
        search.setAccessibilityIdentifier("fill.picker.search")
        search.sendsSearchStringImmediately = true

        let column = NSTableColumn(identifier: .init("login"))
        table.addTableColumn(column)
        table.headerView = nil
        table.rowHeight = 44
        table.intercellSpacing = .zero
        table.style = .plain
        table.backgroundColor = .clear
        // The search field keeps the keys: the arrows and Return act on the list from there.
        table.refusesFirstResponder = true
        table.dataSource = self
        table.setAccessibilityIdentifier("fill.picker.list")
        table.delegate = self
        table.target = self
        // One click on a row is the explicit pick.
        table.action = #selector(rowChosen)
        table.setAccessibilityLabel(String(localized: "fill.picker.listLabel"))
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false

        question.font = .preferredFont(forTextStyle: .body)
        for (button, answer) in [(refuse, #selector(refused)), (allow, #selector(allowed))] {
            button.target = self
            button.action = answer
            button.bezelStyle = .push
            button.controlSize = .large
        }
        refuse.setAccessibilityIdentifier("fill.picker.webApp.refuse")
        allow.setAccessibilityIdentifier("fill.picker.webApp.allow")
        answers.setViews([refuse, allow], in: .trailing)
        answers.spacing = Self.gap
        note.font = .preferredFont(forTextStyle: .subheadline)
        note.textColor = .secondaryLabelColor
        header.orientation = .vertical
        header.alignment = .width
        note.setContentHuggingPriority(.init(1), for: .horizontal)
        question.setContentHuggingPriority(.init(1), for: .horizontal)
        header.spacing = Self.gap
        for view in [question, answers, note] {
            view.isHidden = true
            header.addArrangedSubview(view)
        }

        message.alignment = .center
        message.isHidden = true
        actionButton.target = self
        actionButton.action = #selector(actionChosen)
        actionButton.bezelStyle = .push
        actionButton.controlSize = .large
        actionButton.bezelColor = FillStyle.accent
        actionButton.keyEquivalent = "\r"
        actionButton.isHidden = true
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isHidden = true
        remember.isHidden = true

        let views: [NSView] = [search, header, scroll, message, actionButton, spinner, remember]
        for view in views {
            view.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(view)
        }
        // An empty stack has no height of its own.
        let closedHeader = header.heightAnchor.constraint(equalToConstant: 0)
        closedHeader.priority = .init(1)
        NSLayoutConstraint.activate([
            search.topAnchor.constraint(equalTo: content.topAnchor, constant: Self.inset),
            search.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: Self.inset),
            search.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -Self.inset),
            header.topAnchor.constraint(equalTo: search.bottomAnchor, constant: Self.gap),
            header.leadingAnchor.constraint(equalTo: search.leadingAnchor, constant: 4),
            header.trailingAnchor.constraint(equalTo: search.trailingAnchor, constant: -4),
            closedHeader,
            listGap,
            scroll.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: remember.topAnchor, constant: -Self.gap),
            message.centerYAnchor.constraint(equalTo: scroll.centerYAnchor, constant: -16),
            message.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 24),
            message.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -24),
            actionButton.topAnchor.constraint(equalTo: message.bottomAnchor, constant: 12),
            actionButton.centerXAnchor.constraint(equalTo: content.centerXAnchor),
            spinner.centerXAnchor.constraint(equalTo: scroll.centerXAnchor),
            spinner.centerYAnchor.constraint(equalTo: scroll.centerYAnchor),
            remember.leadingAnchor.constraint(equalTo: search.leadingAnchor, constant: 4),
            remember.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -Self.inset),
        ])
        panel.contentView = content
        panel.initialFirstResponder = search
        // The order of Tab.
        let stops: [NSView] = [search, refuse, allow, actionButton, remember]
        for (view, next) in zip(stops, stops.dropFirst() + [search]) { view.nextKeyView = next }
    }

    private func setList(visible: Bool) {
        scroll.isHidden = !visible
        if !visible { note.isHidden = true }
    }

    private func origin(near axFrame: CGRect?) -> CGPoint {
        let primaryHeight = NSScreen.screens.first?.frame.height ?? 0
        if let axFrame, axFrame != .zero {
            let field = ScreenGeometry.appKitRect(fromAX: axFrame, primaryScreenHeight: primaryHeight)
            let screen = NSScreen.screens.first { $0.frame.contains(CGPoint(x: field.midX, y: field.midY)) } ?? NSScreen.main
            let visible = screen?.visibleFrame ?? field
            // Below the field, right edges aligned; above it when there is no room below.
            var x = field.maxX - Self.size.width
            var y = field.minY - Self.size.height - Self.gap
            if y < visible.minY { y = field.maxY + Self.gap }
            x = min(max(x, visible.minX), visible.maxX - Self.size.width)
            y = min(max(y, visible.minY), visible.maxY - Self.size.height)
            return CGPoint(x: x, y: y)
        }
        let screen = NSScreen.screens.first { NSMouseInRect(NSEvent.mouseLocation, $0.frame, false) } ?? NSScreen.main
        let visible = screen?.visibleFrame ?? .zero
        return CGPoint(x: visible.midX - Self.size.width / 2, y: visible.midY - Self.size.height / 2)
    }

    private static func title(of action: PickerAction) -> String {
        switch action {
        case .openApp: String(localized: "fill.picker.openApp")
        case .unlock: String(localized: "common.unlock")
        case .copy: String(localized: "common.copy")
        }
    }

    // MARK: Actions

    @objc private func rowChosen() {
        guard table.clickedRow >= 0 else { return }
        pick(row: table.clickedRow)
    }

    @objc private func actionChosen() {
        guard let action else { return }
        onAction?(action)
    }

    @objc private func refused() { onAnswer?(false) }
    @objc private func allowed() { onAnswer?(true) }

    func controlTextDidChange(_ notification: Notification) {
        let text = search.stringValue
        searchTask?.cancel()
        searchTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(250))
            guard !Task.isCancelled else { return }
            self?.onSearch?(text)
        }
    }

    func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
        switch selector {
        case #selector(NSResponder.moveDown(_:)):
            moveSelection(by: 1)
            return true
        case #selector(NSResponder.moveUp(_:)):
            moveSelection(by: -1)
            return true
        case #selector(NSResponder.insertNewline(_:)):
            // The question about the app takes no Return from here: a key pressed by habit in the
            // search field approves nothing.
            if !rows.isEmpty, table.selectedRow >= 0 {
                pick(row: table.selectedRow)
            } else if let action {
                onAction?(action)
            }
            return true
        case #selector(NSResponder.cancelOperation(_:)):
            dismiss()
            return true
        default:
            return false
        }
    }

    private func moveSelection(by delta: Int) {
        guard !rows.isEmpty else { return }
        let row = min(max(table.selectedRow + delta, 0), rows.count - 1)
        guard row != table.selectedRow else { return }
        table.selectRowIndexes([row], byExtendingSelection: false)
        table.scrollRowToVisible(row)
        // VoiceOver stays on the search field: it hears where the arrows went.
        announce(LoginRow.spoken(rows[row]))
    }

    private func announce(_ text: String) {
        NSAccessibility.post(
            element: panel, notification: .announcementRequested,
            userInfo: [.announcement: text, .priority: NSAccessibilityPriorityLevel.high.rawValue])
    }

    func windowDidResignKey(_ notification: Notification) {
        dismiss()
    }

    // MARK: Table

    func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let id = NSUserInterfaceItemIdentifier("loginRow")
        let cell = (tableView.makeView(withIdentifier: id, owner: nil) as? LoginRow) ?? LoginRow(identifier: id)
        cell.configure(rows[row])
        return cell
    }

    func tableView(_ tableView: NSTableView, rowViewForRow row: Int) -> NSTableRowView? {
        LoginRowView()
    }
}

/// A borderless panel that takes the keyboard (the search field) without activating the helper.
private final class PickerPanel: NSPanel {
    var onCancel: (() -> Void)?
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) { onCancel?() }
}

/// A button Tab reaches whatever the system's keyboard navigation setting says, pressed by Space or
/// Return.
private final class PickerButton: NSButton {
    override var acceptsFirstResponder: Bool { isEnabled }
    override var canBecomeKeyView: Bool { isEnabled && !isHiddenOrHasHiddenAncestor }

    override func keyDown(with event: NSEvent) {
        if event.charactersIgnoringModifiers == "\r" || event.charactersIgnoringModifiers == "\u{3}" {
            performClick(nil)
        } else {
            super.keyDown(with: event)
        }
    }
}

/// The selection of the list: the accent, light, on a shape concentric with the panel.
private final class LoginRowView: NSTableRowView {
    override var isEmphasized: Bool {
        get { false }
        set {}
    }

    override func drawSelection(in dirtyRect: NSRect) {
        FillStyle.accentSoft.setFill()
        NSBezierPath(
            roundedRect: bounds.insetBy(dx: FillStyle.cardRadius - FillStyle.rowRadius, dy: 0),
            xRadius: FillStyle.rowRadius, yRadius: FillStyle.rowRadius
        ).fill()
    }
}

/// One login: its tile, its title over its username, and its vault at the end.
private final class LoginRow: NSTableCellView {
    private let tile = NSImageView()
    private let title = NSTextField(labelWithString: "")
    private let account = NSTextField(labelWithString: "")
    private let vault = NSTextField(labelWithString: "")
    private static let side: CGFloat = 28

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier
        title.font = .preferredFont(forTextStyle: .body)
        for label in [account, vault] {
            label.font = .preferredFont(forTextStyle: .subheadline)
            label.textColor = .secondaryLabelColor
        }
        account.lineBreakMode = .byTruncatingMiddle
        title.lineBreakMode = .byTruncatingTail
        vault.lineBreakMode = .byTruncatingTail
        vault.alignment = .right
        // The title gives way before the vault, which tells two like logins apart.
        title.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        account.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        vault.setContentHuggingPriority(.required, for: .horizontal)
        let texts = NSStackView(views: [title, account])
        texts.orientation = .vertical
        texts.alignment = .leading
        texts.spacing = 0
        tile.setAccessibilityElement(false)
        for view in [tile, texts, vault] {
            view.translatesAutoresizingMaskIntoConstraints = false
            addSubview(view)
        }
        NSLayoutConstraint.activate([
            tile.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            tile.centerYAnchor.constraint(equalTo: centerYAnchor),
            tile.widthAnchor.constraint(equalToConstant: Self.side),
            tile.heightAnchor.constraint(equalToConstant: Self.side),
            texts.leadingAnchor.constraint(equalTo: tile.trailingAnchor, constant: 8),
            texts.centerYAnchor.constraint(equalTo: centerYAnchor),
            texts.trailingAnchor.constraint(lessThanOrEqualTo: vault.leadingAnchor, constant: -12),
            vault.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            vault.centerYAnchor.constraint(equalTo: centerYAnchor),
            vault.widthAnchor.constraint(lessThanOrEqualToConstant: 104),
        ])
    }

    required init?(coder: NSCoder) { nil }

    func configure(_ login: FfiFillCandidate) {
        tile.image = FillStyle.tile(login, side: Self.side)
        title.stringValue = login.title
        let username = login.account ?? login.subtitle
        account.stringValue = username
        account.isHidden = username.isEmpty
        vault.stringValue = login.vaultName
        setAccessibilityLabel(Self.spoken(login))
        // A long name is cut on screen: the whole of it under the mouse.
        toolTip = Self.spoken(login)
    }

    /// The title first, then what tells two like logins apart.
    static func spoken(_ login: FfiFillCandidate) -> String {
        ListFormatter.localizedString(
            byJoining: [login.title, login.account ?? login.subtitle, login.vaultName].filter { !$0.isEmpty })
    }
}
