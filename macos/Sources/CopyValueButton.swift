import AppKit
import SwiftUI

/// A value followed by a copy button (`doc.on.doc`). A click copies exactly `value`; the icon
/// is a `checkmark` for 1 s.
struct CopyValueButton: View {
    static let checkmarkSeconds = 1.0

    let value: String
    let accessibilityLabel: String
    @State private var copied = false
    @State private var generation = 0

    var body: some View {
        HStack(spacing: 6) {
            Text(verbatim: value)
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(value, forType: .string)
                generation += 1
                copied = true
                let current = generation
                Task {
                    try? await Task.sleep(for: .seconds(Self.checkmarkSeconds))
                    if generation == current { copied = false }
                }
            } label: {
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .foregroundStyle(copied ? Color.green : Color.secondary)
            }
            .buttonStyle(.plain)
            .help("Copy")
            .accessibilityLabel(accessibilityLabel)
        }
    }
}
