import AppKit
import Circle6Kit
import SwiftUI

/// Bottom-right version stamp, click-to-copy.
/// A plain `NSPasteboard` write: a version string is not a secret.
struct BuildLabel: View {
    let text: String
    @State private var copied = false
    @State private var resetTask: Task<Void, Never>?
    @Environment(\.theme) private var theme

    init(text: String = BuildInfo.current().shortLabel) {
        self.text = text
    }

    var body: some View {
        Button {
            let pasteboard = NSPasteboard.general
            pasteboard.clearContents()
            pasteboard.setString(text, forType: .string)
            copied = true
            resetTask?.cancel()
            resetTask = Task { @MainActor in
                try? await Task.sleep(for: .seconds(1.5))
                if !Task.isCancelled { copied = false }
            }
        } label: {
            // The real text is laid out hidden so the width does not jump on "Copied".
            Text(verbatim: text)
                .hidden()
                .overlay(alignment: .trailing) {
                    Text(verbatim: copied ? "Copied" : text)
                }
                .font(theme.caption.monospacedDigit())
                .lineLimit(1)
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
        .help("Click to copy")
        .onDisappear { resetTask?.cancel() }
        .accessibilityLabel(text)
        .accessibilityIdentifier("window.build")
    }
}
