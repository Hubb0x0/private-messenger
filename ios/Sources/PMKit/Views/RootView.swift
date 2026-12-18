// SPDX-License-Identifier: AGPL-3.0-only
#if canImport(SwiftUI) && os(iOS)
import PmFFI
import SwiftUI
import UIKit

/// Racine de l'interface : écran courant, bandeaux, et cache de confidentialité (sélecteur
/// d'applications, enregistrement ou recopie de l'écran).
public struct RootView: View {
    @Bindable var model: AppModel
    @Environment(\.scenePhase) private var phase
    @State private var captured = UIScreen.main.isCaptured

    public init(model: AppModel) { self.model = model }

    public var body: some View {
        ZStack {
            NavigationStack {
                VStack(spacing: 0) {
                    if model.busy { ProgressView().padding(4) }
                    if let e = model.error { Banner(text: e, error: true) { model.dismissNotice() } }
                    if let n = model.notice { Banner(text: n, error: false) { model.dismissNotice() } }
                    screen
                }
            }
            if phase != .active || captured {
                PrivacyCover()
            }
        }
        .onChange(of: phase) { _, new in
            switch new {
            case .background: model.onBackground()
            case .active: model.onForeground()
            default: break
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            captured = UIScreen.main.isCaptured
        }
        .simultaneousGesture(TapGesture().onEnded { model.touch() })
        .task {
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 15_000_000_000)
                model.checkIdle()
            }
        }
    }

    @ViewBuilder private var screen: some View {
        switch model.screen {
        case .onboarding: OnboardingView(model: model)
        case .unlock: UnlockView(model: model)
        case .contacts: ContactsView(model: model)
        case let .invite(link): InviteView(model: model, link: link)
        case .accept: AcceptView(model: model)
        case let .conversation(contact): ConversationView(model: model, contact: contact)
        case let .safety(contact): SafetyView(model: model, contact: contact)
        case .settings: SettingsView(model: model)
        case .wake: WakeView(model: model)
        }
    }
}

/// Couvre l'écran quand l'application n'est pas active (aperçu du sélecteur) ou est filmée.
struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color(uiColor: .systemBackground).ignoresSafeArea()
            Image(systemName: "lock.fill").font(.largeTitle)
        }
    }
}

struct Banner: View {
    let text: String
    let error: Bool
    let dismiss: () -> Void

    var body: some View {
        Text(text)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(error ? Color.red.opacity(0.2) : Color.blue.opacity(0.15))
            .onTapGesture(perform: dismiss)
    }
}

/// Champ sans correction ni majuscule automatique (le clavier système n'apprend pas ces saisies ; les
/// claviers tiers sont refusés par l'application).
struct PlainField: View {
    let title: String
    @Binding var text: String
    var multiLine = false

    var body: some View {
        TextField(title, text: $text, axis: multiLine ? .vertical : .horizontal)
            .autocorrectionDisabled(true)
            .textInputAutocapitalization(.never)
            .textContentType(.none)
            .lineLimit(multiLine ? 5 : 1)
            .textFieldStyle(.roundedBorder)
    }
}

/// Convertit le contenu d'un champ en octets et vide le champ (les chaînes Swift ne s'effacent pas).
func take(_ text: inout String) -> Data {
    let data = Data(text.utf8)
    text = ""
    return data
}
#endif
