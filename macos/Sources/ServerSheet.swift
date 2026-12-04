import Circle6Kit
import SwiftUI

struct ServerSheet: View {
    let model: AppModel
    let mode: SheetMode
    @Environment(\.dismiss) private var dismiss
    @Environment(\.theme) private var theme
    @State private var name = ""
    @State private var url = ""
    @State private var pin = ""
    @State private var token = ""
    @State private var errorText: String?

    private var editingID: String? {
        if case .edit(let entry) = mode { return entry.id }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(editingID == nil ? "Add Server" : "Edit Server").font(theme.title)
            Form {
                TextField("Name", text: $name)
                TextField("URL", text: $url, prompt: Text(verbatim: "https://[2001:db8::1]:8443"))
                TextField("Certificate SHA-256", text: $pin, prompt: Text("64 hex digits, colons allowed"))
                SecureField("Token", text: $token,
                            prompt: Text(editingID == nil ? "JWT from --issue-token" : "Unchanged unless typed"))
            }
            if let errorText {
                Label(errorText, systemImage: "exclamationmark.triangle").foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") { save() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding()
        .frame(width: 460 * theme.base / CGFloat(FontSetting.defaultSize))
        .onAppear {
            if case .edit(let entry) = mode {
                name = entry.name
                url = entry.baseURL
                pin = entry.pinSHA256
            }
        }
    }

    private func save() {
        let draft = ServerDraft(name: name, urlString: url, pin: pin)
        do {
            if let id = editingID {
                try model.update(id, draft: draft, newToken: token)
            } else {
                try model.add(draft, token: token)
            }
            dismiss()
        } catch {
            errorText = error.localizedDescription
        }
    }
}
