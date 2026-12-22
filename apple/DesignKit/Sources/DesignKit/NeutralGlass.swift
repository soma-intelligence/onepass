import SwiftUI

extension View {
    /// The button beside the filled one: Liquid Glass without a fill, its title in `color` when it
    /// has one (a destructive action). On the Mac `.glass` fills itself with the window's tint once
    /// the window is active, so every glass button looked like the main one: the tint goes, and the
    /// colour is on the title.
    @ViewBuilder public func neutralGlass(_ color: Color? = nil) -> some View {
        #if os(macOS)
        if let color {
            buttonStyle(.glass).tint(nil).foregroundStyle(color)
        } else {
            buttonStyle(.glass).tint(nil)
        }
        #elseif os(visionOS) || os(watchOS)
        buttonStyle(.bordered).tint(color)
        #else
        if let color {
            buttonStyle(.glass).tint(color)
        } else {
            buttonStyle(.glass)
        }
        #endif
    }

    /// A main action, filled with the accent. `filled` false: the screen already has its filled
    /// button, this one is neutral glass.
    @ViewBuilder public func mainActionStyle(filled: Bool = true) -> some View {
        if filled {
            #if os(visionOS) || os(watchOS)
            buttonStyle(.borderedProminent).tint(Theme.accent)
            #else
            buttonStyle(.glassProminent).tint(Theme.accent)
            #endif
        } else {
            neutralGlass()
        }
    }
}
