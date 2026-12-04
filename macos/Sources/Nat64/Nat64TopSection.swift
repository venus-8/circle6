import Circle6Kit
import SwiftUI

struct Nat64TopSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var minutes = Nat64TopQuery.defaultMinutes
    @State private var count = Nat64TopQuery.defaultCount
    @State private var response: Nat64TopResponse?
    @State private var refresh = Nat64RefreshModel()

    private var query: Nat64TopQuery { Nat64TopQuery(minutes: minutes, n: count) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Nat64SectionToolbar(refresh: refresh, action: { Task { await load(query, manual: true) } }) {
                Stepper(value: $minutes, in: Nat64TopQuery.minutesRange) {
                    Text(verbatim: "Window: \(minutes) min")
                }
                Stepper(value: $count, in: Nat64TopQuery.countRange) {
                    Text(verbatim: "Entries: \(count)")
                }
            }
            if refresh.metricsOff {
                MetricsOffView()
            } else if let response {
                HStack(alignment: .top, spacing: 12) {
                    ForEach(response.tops) { Nat64TopColumn(list: $0) }
                }
            } else if !refresh.failed {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer()
            }
        }
        .task(id: Nat64TopPollID(minutes: query.minutes, n: query.n, poll: pollSeconds)) {
            var changed = true
            await pollLoop(every: pollSeconds) {
                await load(query, manual: changed)
                changed = false
            }
        }
    }

    private func load(_ query: Nat64TopQuery, manual: Bool = false) async {
        await refresh.perform(manual: manual) { response = try await client.nat64Top(query) }
    }
}

private struct Nat64TopPollID: Equatable {
    var minutes: Int
    var n: Int
    var poll: Double?
}

private struct Nat64TopColumn: View {
    let list: Nat64TopList
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(list.name).font(theme.headline)
            List {
                ForEach(list.items) { item in
                    HStack {
                        Text(item.key).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                        Spacer()
                        Text(verbatim: list.countText(item.count)).monospacedDigit().foregroundStyle(.secondary)
                    }
                }
                HStack {
                    Text("other").foregroundStyle(.secondary)
                    Spacer()
                    Text(verbatim: list.countText(list.otherDisplayed)).monospacedDigit().foregroundStyle(.secondary)
                }
                HStack {
                    Text("total").fontWeight(.medium)
                    Spacer()
                    Text(verbatim: list.countText(list.total)).monospacedDigit().fontWeight(.medium)
                }
            }
            .font(theme.body)
        }
        .frame(maxWidth: .infinity)
    }
}
