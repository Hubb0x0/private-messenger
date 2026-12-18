// SPDX-License-Identifier: AGPL-3.0-only
#if canImport(SwiftUI) && os(iOS)
import PmFFI
import SwiftUI

struct OnboardingView: View {
    let model: AppModel
    @State private var pass = ""
    @State private var confirm = ""
    @State private var relay = ""

    var body: some View {
        Form {
            Section {
                Text("Aucun numéro, aucun e-mail : votre identité est créée sur cet appareil. "
                    + "La phrase de passe ne peut pas être récupérée si vous l'oubliez.")
            }
            Section("Phrase de passe (12 caractères au moins)") {
                SecureField("Phrase de passe", text: $pass)
                SecureField("Confirmation", text: $confirm)
            }
            Section("Relais (adresse .onion:port)") { PlainField(title: "Relais", text: $relay) }
            Button("Créer mon identité") {
                let p = take(&pass)
                let c = take(&confirm)
                let r = relay
                Task { await model.createAccount(passphrase: p, confirm: c, relay: r) }
            }
            .disabled(model.busy)
        }
        .navigationTitle("Messagerie privée")
    }
}

struct UnlockView: View {
    let model: AppModel
    @State private var pass = ""

    var body: some View {
        Form {
            SecureField("Phrase de passe", text: $pass)
            Button("Déverrouiller") {
                let p = take(&pass)
                Task { await model.unlock(passphrase: p) }
            }
            .disabled(model.busy)
        }
        .navigationTitle("Verrouillée")
    }
}

struct SettingsView: View {
    let model: AppModel
    @State private var relay = ""

    var body: some View {
        Form {
            Section("Relais des nouvelles invitations") {
                PlainField(title: "Adresse .onion:port", text: $relay)
                Button("Enregistrer le relais") { Task { await model.setRelay(relay) } }
            }
            Section("Verrouillage après passage en arrière-plan") {
                Picker("Délai", selection: Binding(
                    get: { model.settings.lockSecs },
                    set: { v in Task { await model.setLockSecs(v) } })
                ) {
                    ForEach(AppModel.lockChoices, id: \.self) { Text($0 == 0 ? "Immédiat" : duration(UInt64($0))).tag($0) }
                }
                Text("L'application se verrouille aussi après 5 minutes sans interaction.").font(.footnote)
            }
            Section("Expiration des contacts inactifs") {
                Picker("Durée", selection: Binding(
                    get: { model.settings.inactivityDays ?? 0 },
                    set: { v in Task { await model.setInactivityLimit(v == 0 ? nil : v) } })
                ) {
                    ForEach([UInt32(0), 30, 90, 180, 365], id: \.self) { Text($0 == 0 ? "Désactivée" : "\($0) jours").tag($0) }
                }
            }
            Section("Expiration de l'identité (files non relevées)") {
                Picker("Durée", selection: Binding(
                    get: { model.settings.queueExpiry },
                    set: { v in Task { await model.setQueueExpiry(v) } })
                ) {
                    Text("Limite du relais").tag(QueueExpiry.relay)
                    Text("7 jours").tag(QueueExpiry.week)
                    Text("30 jours").tag(QueueExpiry.month)
                }
            }
            Section {
                Toggle("Bruit de trafic", isOn: Binding(
                    get: { model.settings.noise },
                    set: { v in Task { await model.setNoise(v) } }))
                Text("Messages factices à intervalles aléatoires : masque l'activité réelle, consomme plus de batterie.")
                    .font(.footnote)
            }
            Section {
                Text("Notifications : pas encore disponibles sur iOS (décision en attente sur les notifications "
                    + "« aveugles »). Groupes et export de sauvegarde : pas encore dans l'application.")
                    .font(.footnote)
            }
        }
        .navigationTitle("Réglages")
        .toolbar { ToolbarItem(placement: .topBarLeading) { Button("Retour") { Task { await model.back() } } } }
        .onAppear { relay = model.settings.relay }
    }
}
#endif
