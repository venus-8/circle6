import SwiftUI

@main
struct Circle6App: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup("Circle6") {
            ContentView(model: model)
                .themed()
                .frame(minWidth: 820, minHeight: 520)
        }
        Settings {
            SettingsView()
        }
    }
}
