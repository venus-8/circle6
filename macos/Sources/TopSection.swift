import Circle6Kit
import SwiftUI

struct TopSection: View {
    let client: APIClient
    let pollSeconds: Double?
    @State private var minutes = TopQuery.defaultMinutes
    @State private var count = TopQuery.defaultCount
    @State private var response: TopResponse?
    @State private var refresh = RefreshModel()

    private var query: TopQuery { TopQuery(minutes: minutes, n: count) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionToolbar(refresh: refresh, action: { Task { await load(query, manual: true) } }) {
                Stepper(value: $minutes, in: TopQuery.minutesRange) {
                    Text(verbatim: "Window: \(minutes) min")
                }
                Stepper(value: $count, in: TopQuery.countRange) {
                    Text(verbatim: "Entries: \(count)")
                }
            }
            if refresh.metricsOff {
                MetricsOffView()
            } else if let response {
                HStack(alignment: .top, spacing: 12) {
                    ForEach(response.tops) { TopColumn(list: $0) }
                }
            } else if !refresh.failed {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer()
            }
        }
        .task(id: TopPollID(minutes: query.minutes, n: query.n, poll: pollSeconds)) {
            var changed = true
            await pollLoop(every: pollSeconds) {
                await load(query, manual: changed)
                changed = false
            }
        }
    }

    private func load(_ query: TopQuery, manual: Bool = false) async {
        await refresh.perform(manual: manual) { response = try await client.top(query) }
    }
}

private struct TopPollID: Equatable {
    var minutes: Int
    var n: Int
    var poll: Double?
}

private struct TopColumn: View {
    let list: TopList
    @Environment(\.theme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(list.name).font(theme.headline)
            List {
                ForEach(list.items) { item in
                    HStack {
                        Text(item.key).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                        Spacer()
                        Text(verbatim: String(item.count)).monospacedDigit().foregroundStyle(.secondary)
                    }
                }
                HStack {
                    Text("other").foregroundStyle(.secondary)
                    Spacer()
                    Text(verbatim: String(list.otherDisplayed)).monospacedDigit().foregroundStyle(.secondary)
                }
                HStack {
                    Text("total").fontWeight(.medium)
                    Spacer()
                    Text(verbatim: String(list.total)).monospacedDigit().fontWeight(.medium)
                }
            }
            .font(theme.body)
        }
        .frame(maxWidth: .infinity)
    }
}
