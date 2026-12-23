// Accessibility driver for the Mac app of a UX bench run.
//
//   mac-ax --app <path/OnePass.app> <command> [args]
//
//   dump                       JSON tree: role, identifier, label, value, frame, enabled
//   press <identifier>         AXPress on the element
//   type <identifier> <text>   focus the element, then set its value (keystrokes as fallback)
//   key <combo>                cmd+f, return, escape, shift+tab ...
//   wait <identifier> <secs>   exit 1 on timeout
//   shot <file.png>            window capture (screencapture -l<windowid>)
//
// Exit codes: 0 ok, 1 not found or timeout, 2 Accessibility permission missing, 64 usage.
import AppKit
import ApplicationServices
import Foundation

func fail(_ msg: String, _ code: Int32) -> Never {
    FileHandle.standardError.write(Data((msg + "\n").utf8))
    exit(code)
}

var args = Array(CommandLine.arguments.dropFirst())
var appPath: String?
if let i = args.firstIndex(of: "--app"), i + 1 < args.count {
    appPath = args[i + 1]
    args.removeSubrange(i...(i + 1))
}
guard let cmd = args.first, let appPath else {
    fail("usage: mac-ax --app <path> dump|press|type|key|wait|shot ...", 64)
}
let rest = Array(args.dropFirst())

guard AXIsProcessTrusted() else {
    fail("mac-ax: Accessibility permission missing. Grant it to the app running this process (Terminal, T3 Code or the shell host) in System Settings, Privacy and Security, Accessibility.", 2)
}

let appRoot = (URL(fileURLWithPath: appPath).resolvingSymlinksInPath().path as NSString).standardizingPath

func findApp() -> NSRunningApplication? {
    let apps = NSWorkspace.shared.runningApplications
    func path(_ a: NSRunningApplication) -> String? { a.bundleURL?.resolvingSymlinksInPath().path }
    // The main app (exact bundle path) wins; an embedded helper or extension is only a fallback.
    if let main = apps.first(where: { path($0) == appRoot }) { return main }
    return apps.first { path($0)?.hasPrefix(appRoot + "/") ?? false }
}

func attr(_ e: AXUIElement, _ name: String) -> AnyObject? {
    var v: CFTypeRef?
    return AXUIElementCopyAttributeValue(e, name as CFString, &v) == .success ? (v as AnyObject?) : nil
}

func children(_ e: AXUIElement) -> [AXUIElement] {
    (attr(e, kAXChildrenAttribute) as? [AXUIElement]) ?? []
}

func frame(_ e: AXUIElement) -> [String: Double]? {
    var p = CGPoint.zero, s = CGSize.zero
    guard let pv = attr(e, kAXPositionAttribute), let sv = attr(e, kAXSizeAttribute),
          CFGetTypeID(pv) == AXValueGetTypeID(), CFGetTypeID(sv) == AXValueGetTypeID(),
          AXValueGetValue(pv as! AXValue, .cgPoint, &p), AXValueGetValue(sv as! AXValue, .cgSize, &s)
    else { return nil }
    return ["x": Double(p.x), "y": Double(p.y), "w": Double(s.width), "h": Double(s.height)]
}

func scalar(_ v: AnyObject?) -> Any {
    if let s = v as? String { return s }
    if let n = v as? NSNumber { return n }
    return NSNull()
}

func nonEmpty(_ v: AnyObject?) -> AnyObject? {
    if let s = v as? String, s.isEmpty { return nil }
    return v
}

func node(_ e: AXUIElement, depth: Int = 0) -> [String: Any] {
    var d: [String: Any] = [
        "role": scalar(attr(e, kAXRoleAttribute)),
        "identifier": scalar(attr(e, "AXIdentifier" as String)),
        "label": scalar(nonEmpty(attr(e, kAXTitleAttribute)) ?? nonEmpty(attr(e, kAXDescriptionAttribute))),
        "value": scalar(attr(e, kAXValueAttribute)),
        "enabled": (attr(e, kAXEnabledAttribute) as? Bool) ?? true,
    ]
    d["frame"] = frame(e) ?? NSNull()
    d["children"] = depth < 60 ? children(e).map { node($0, depth: depth + 1) } : []
    return d
}

func find(_ e: AXUIElement, id: String, depth: Int = 0) -> AXUIElement? {
    if (attr(e, "AXIdentifier") as? String) == id { return e }
    if depth > 60 { return nil }
    for c in children(e) { if let f = find(c, id: id, depth: depth + 1) { return f } }
    return nil
}

func appElement() -> (NSRunningApplication, AXUIElement) {
    guard let app = findApp() else { fail("mac-ax: no running app under \(appRoot)", 1) }
    return (app, AXUIElementCreateApplication(app.processIdentifier))
}

func target(_ id: String) -> (NSRunningApplication, AXUIElement) {
    let (app, root) = appElement()
    guard let el = find(root, id: id) else { fail("mac-ax: identifier not found: \(id)", 1) }
    return (app, el)
}

let keyCodes: [String: CGKeyCode] = [
    "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9, "b": 11,
    "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19, "3": 20, "4": 21,
    "6": 22, "5": 23, "=": 24, "9": 25, "7": 26, "-": 27, "8": 28, "0": 29, "]": 30, "o": 31,
    "u": 32, "[": 33, "i": 34, "p": 35, "return": 36, "enter": 36, "l": 37, "j": 38, "'": 39,
    "k": 40, ";": 41, "\\": 42, ",": 43, "/": 44, "n": 45, "m": 46, ".": 47, "tab": 48,
    "space": 49, "`": 50, "delete": 51, "backspace": 51, "escape": 53, "esc": 53,
    "left": 123, "right": 124, "down": 125, "up": 126,
]

func post(_ code: CGKeyCode, _ flags: CGEventFlags, pid: pid_t) {
    for down in [true, false] {
        let ev = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: down)
        ev?.flags = flags
        ev?.postToPid(pid)
    }
}

func typeText(_ text: String, pid: pid_t) {
    for ch in text.unicodeScalars {
        let u = Array(String(ch).utf16)
        for down in [true, false] {
            let ev = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: down)
            ev?.keyboardSetUnicodeString(stringLength: u.count, unicodeString: u)
            ev?.postToPid(pid)
        }
    }
}

switch cmd {
case "dump":
    let (_, root) = appElement()
    let data = try JSONSerialization.data(withJSONObject: node(root), options: [.prettyPrinted, .sortedKeys])
    FileHandle.standardOutput.write(data)
    print("")

case "press":
    guard rest.count == 1 else { fail("usage: press <identifier>", 64) }
    let (app, el) = target(rest[0])
    app.activate()
    guard AXUIElementPerformAction(el, kAXPressAction as CFString) == .success else {
        fail("mac-ax: AXPress failed on \(rest[0])", 1)
    }

case "type":
    guard rest.count == 2 else { fail("usage: type <identifier> <text>", 64) }
    let (app, el) = target(rest[0])
    app.activate()
    AXUIElementSetAttributeValue(el, kAXFocusedAttribute as CFString, kCFBooleanTrue)
    if AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, rest[1] as CFString) != .success {
        usleep(200_000)
        typeText(rest[1], pid: app.processIdentifier)
    }

case "key":
    guard rest.count == 1 else { fail("usage: key <combo>", 64) }
    let (app, _) = appElement()
    app.activate()
    var flags: CGEventFlags = []
    var code: CGKeyCode?
    for part in rest[0].lowercased().split(separator: "+").map(String.init) {
        switch part {
        case "cmd", "command": flags.insert(.maskCommand)
        case "shift": flags.insert(.maskShift)
        case "alt", "opt", "option": flags.insert(.maskAlternate)
        case "ctrl", "control": flags.insert(.maskControl)
        default: code = keyCodes[part]
        }
    }
    guard let code else { fail("mac-ax: unknown key in \(rest[0])", 64) }
    usleep(150_000)
    post(code, flags, pid: app.processIdentifier)

case "wait":
    guard rest.count == 2, let secs = Double(rest[1]) else { fail("usage: wait <identifier> <timeout_s>", 64) }
    let deadline = Date().addingTimeInterval(secs)
    while Date() < deadline {
        if let app = findApp(), find(AXUIElementCreateApplication(app.processIdentifier), id: rest[0]) != nil { exit(0) }
        // NSWorkspace refreshes its process list only through the run loop: sleeping would
        // keep a stale list for an app launched after this process started.
        RunLoop.current.run(until: Date().addingTimeInterval(0.5))
    }
    fail("mac-ax: timeout waiting for \(rest[0])", 1)

case "shot":
    guard rest.count == 1 else { fail("usage: shot <file.png>", 64) }
    let (app, _) = appElement()
    app.activate()
    let list = (CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]]) ?? []
    let win = list.filter {
        ($0[kCGWindowOwnerPID as String] as? pid_t) == app.processIdentifier
            && ($0[kCGWindowLayer as String] as? Int) == 0
    }.max {
        func area(_ w: [String: Any]) -> Double {
            let b = w[kCGWindowBounds as String] as? [String: Double] ?? [:]
            return (b["Width"] ?? 0) * (b["Height"] ?? 0)
        }
        return area($0) < area($1)
    }
    guard let wid = win?[kCGWindowNumber as String] as? Int else { fail("mac-ax: no on-screen window", 1) }
    try? FileManager.default.removeItem(atPath: rest[0])
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    p.arguments = ["-x", "-o", "-l\(wid)", rest[0]]
    try p.run()
    p.waitUntilExit()
    guard p.terminationStatus == 0, FileManager.default.fileExists(atPath: rest[0]) else {
        fail("mac-ax: screencapture failed (Screen Recording permission?)", 1)
    }

default:
    fail("unknown command: \(cmd)", 64)
}
