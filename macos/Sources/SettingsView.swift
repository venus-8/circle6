import SwiftUI

struct SettingsView: View {
    @AppStorage(FontSetting.key) private var size = FontSetting.defaultSize

    var body: some View {
        Form {
            LabeledContent("Text size") {
                HStack {
                    Slider(value: $size, in: FontSetting.range, step: 1)
                        .frame(width: 220)
                    Text(verbatim: "\(Int(size)) pt").monospacedDigit().frame(width: 44, alignment: .trailing)
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 440)
        .fixedSize(horizontal: false, vertical: true)
    }
}
