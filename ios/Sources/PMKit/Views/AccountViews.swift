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
            Section("Réveils (notifications)") {
                Text(model.settings.wake ? "Activés (relais de réveil : \(model.settings.wakeRelay))."
                     : model.settings.wakePending ? "Inscription en cours." : "Désactivés (par défaut).")
                    .font(.footnote)
                Button("Réveils : explication et réglage") { Task { await model.show(.wake) } }
            }
            Section {
                Text("Groupes et export de sauvegarde : pas encore dans l'application.")
                    .font(.footnote)
            }
        }
        .navigationTitle("Réglages")
        .toolbar { ToolbarItem(placement: .topBarLeading) { Button("Retour") { Task { await model.back() } } } }
        .onAppear { relay = model.settings.relay }
    }
}

/// Texte de l'écran d'activation des réveils : ce qu'ils révèlent et ce qu'ils ne révèlent pas.
let wakeExplanation = """
Sans réveils, l'application ne relève vos messages que lorsqu'elle est ouverte : iOS la suspend en \
arrière-plan.

Avec les réveils, un contact qui vous écrit demande, par Tor et sans s'identifier, à un relais de réveil \
(distinct de votre relais de messages) de réveiller votre téléphone par le service de notifications \
d'Apple. L'application relève alors ses messages par Tor, comme d'habitude, et affiche « Nouveau \
message » s'il y en a.

Ce que cela révèle : Apple et l'opérateur du relais de réveil savent que ce téléphone utilise \
l'application et à quels moments il est réveillé (à un délai aléatoire près, réveils proches regroupés). \
S'ils s'entendent avec l'opérateur de votre relais de messages, ils peuvent rapprocher l'heure d'un \
message déposé et celle d'un réveil. Le relais de réveil iOS doit être celui de l'éditeur de cette \
version de l'application (Apple n'accepte les notifications que de lui).

Ce que cela ne révèle pas : ni le contenu, ni l'expéditeur, ni la conversation, ni le nombre de \
messages. Le réveil ne contient rien : il ne fait que déclencher une relève normale.

Limites : iOS décide seul de la fréquence des réveils ; rien n'est relevé si l'application a été \
verrouillée ou fermée, ni tant que le téléphone est verrouillé (le coffre est alors illisible). Les \
messages de groupe ne réveillent pas. Un ancien contact peut encore vous réveiller (dans la limite du \
relais) jusqu'à ce que vous désactiviez puis réactiviez les réveils (nouvelle adresse).
"""

struct WakeView: View {
    let model: AppModel
    @State private var relay = ""
    @State private var cover: CoverWakes = .off

    var body: some View {
        Form {
            Section { Text(wakeExplanation).font(.footnote) }
            if model.settings.wake || model.settings.wakePending {
                Section {
                    Text(model.settings.wake ? "Réveils activés." : "Inscription en cours…")
                    Button("Désactiver les réveils", role: .destructive) { Task { await model.disableWake() } }
                }
            } else {
                Section("Relais de réveil") {
                    PlainField(title: "Adresse .onion:port", text: $relay)
                }
                Section("Réveils factices") {
                    Picker("Fréquence", selection: $cover) {
                        Text("Aucun").tag(CoverWakes.off)
                        Text("Environ 6 par jour").tag(CoverWakes.low)
                        Text("Environ 24 par jour").tag(CoverWakes.high)
                    }
                }
                Section {
                    Button("J'ai compris, activer les réveils") {
                        Task { await model.enableWake(relay: relay, cover: cover) }
                    }
                }
            }
        }
        .navigationTitle("Réveils")
        .toolbar { ToolbarItem(placement: .topBarLeading) { Button("Retour") { Task { await model.back() } } } }
        .onAppear {
            relay = model.settings.wakeRelay
            cover = model.settings.wakeCover
        }
    }
}
#endif
