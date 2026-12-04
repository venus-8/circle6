import SwiftUI

/// The text-size setting: one `@AppStorage` key, one range, one default (the macOS body size).
enum FontSetting {
    static let key = "circle6.fontSize"
    static let defaultSize = 13.0
    static let range = 11.0...24.0
}

/// Every font in the app derives from the setting here; views never name a size or a text style.
/// macOS does not scale `Text` with `dynamicTypeSize` and text styles ignore an environment font,
/// so sizes are explicit, as the macOS default sizes (body 13, callout 12, caption 10, title2 17)
/// times `base / 13`.
struct Theme: Equatable {
    let base: CGFloat

    init(base: Double) {
        self.base = CGFloat(min(max(base, FontSetting.range.lowerBound), FontSetting.range.upperBound))
    }

    private var scale: CGFloat { base / CGFloat(FontSetting.defaultSize) }

    var body: Font { .system(size: base) }
    var callout: Font { .system(size: 12 * scale) }
    var caption: Font { .system(size: 10 * scale) }
    var headline: Font { .system(size: base, weight: .bold) }
    var title: Font { .system(size: 17 * scale) }

    /// Segmented controls ignore fonts and follow the control size.
    var controlSize: ControlSize {
        switch base {
        case ..<12: return .small
        case ..<16: return .regular
        case ..<20: return .large
        default: return .extraLarge
        }
    }
}

extension EnvironmentValues {
    @Entry var theme = Theme(base: FontSetting.defaultSize)
}

private struct ThemedModifier: ViewModifier {
    @AppStorage(FontSetting.key) private var size = FontSetting.defaultSize

    func body(content: Content) -> some View {
        let theme = Theme(base: size)
        content
            .environment(\.theme, theme)
            .font(theme.body)
    }
}

extension View {
    /// Applies the persisted text size to this view and everything below it.
    func themed() -> some View { modifier(ThemedModifier()) }
}
