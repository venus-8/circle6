import Circle6Kit
import SwiftUI

struct ErrorView: View {
    let error: APIError
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(error.localizedDescription, systemImage: "exclamationmark.triangle")
                .foregroundStyle(.red)
                .textSelection(.enabled)
            if case .pinMismatch(let seen) = error {
                Text("Fingerprint the server presented:").font(theme.caption).foregroundStyle(.secondary)
                Text(seen).monospaced().textSelection(.enabled)
            }
        }
    }
}

/// Runs `work` now and then every `seconds` while the view is on screen; one run when nil.
/// `after: true` sleeps before the first run (the caller just did one).
@MainActor
func pollLoop(every seconds: Double?, after: Bool = false, _ work: @MainActor () async -> Void) async {
    var skip = after
    repeat {
        if !skip { await work() }
        skip = false
        guard let seconds else { return }
        try? await Task.sleep(for: .seconds(seconds))
    } while !Task.isCancelled
}

/// HH:mm:ss, 24-hour.
func clockText(_ date: Date) -> String {
    date.formatted(.verbatim(
        "\(hour: .twoDigits(clock: .twentyFourHour, hourCycle: .zeroBased)):\(minute: .twoDigits):\(second: .twoDigits)",
        locale: .current, timeZone: .current, calendar: .current))
}

/// Time only when `date` is today, else abbreviated date and 24-hour time ("Nov 14 10:28:48").
func sinceText(_ date: Date) -> String {
    if Calendar.current.isDateInToday(date) { return clockText(date) }
    return date.formatted(.dateTime.month(.abbreviated).day()) + " " + clockText(date)
}
