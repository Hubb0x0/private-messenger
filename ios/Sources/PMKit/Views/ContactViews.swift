// SPDX-License-Identifier: AGPL-3.0-only
#if canImport(SwiftUI) && os(iOS)
import CoreImage
import CoreImage.CIFilterBuiltins
import PmFFI
import SwiftUI
import UIKit

struct ContactsView: View {
    let model: AppModel

    var body: some View {
        List {
            if SecurityPatch.tooOld(osVersion: ProcessInfo.processInfo.operatingSystemVersion) {
                Text("Le système n'est plus à jour : installez la dernière version d'iOS.")
                    .foregroundStyle(.red)
            }
            Text(model.online == nil ? "Tor : démarrage…" : model.online == true ? "Tor : connecté" : "Tor : hors ligne")
                .font(.footnote)
            HStack {
                Button("Inviter") { Task { await model.invite() } }.buttonStyle(.borderedProminent)
                Button("Accepter une invitation") { Task { await model.show(.accept) } }.buttonStyle(.bordered)
            }
            if model.pending > 0 { Text("Invitations en attente de réponse : \(model.pending)") }
            ForEach(model.contacts, id: \.id) { contact in
                Button { Task { await model.show(.conversation(contact.id)) } } label: {
                    VStack(alignment: .leading) {
                        Text(contact.name).bold()
                        Text(states(contact)).font(.caption)
                            .foregroundStyle(contact.identityChanged ? .red : .secondary)
                    }
                }
            }
        }
        .navigationTitle("Contacts")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) { Button("Relever") { Task { await model.pollOnce() } } }
            ToolbarItem(placement: .topBarTrailing) {
                Menu("Plus") {
                    Button("Réglages") { Task { await model.show(.settings) } }
                    Button("Verrouiller") { model.lock() }
                }
            }
        }
    }

    private func states(_ c: ContactView) -> String {
        var s: [String] = []
        if !c.connected { s.append("en attente") }
        s.append(c.identityChanged ? "⚠ clé changée" : c.verified ? "vérifié" : "non vérifié")
        if c.ephemeralSecs > 0 { s.append("éphémère \(duration(UInt64(c.ephemeralSecs)))") }
        return s.joined(separator: " · ")
    }
}

struct InviteView: View {
    let model: AppModel
    let link: String

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Text("Faites scanner ce QR code en personne, ou transmettez le lien par un canal de confiance. "
                    + "Il ne sert qu'une fois et expire dans 7 jours.")
                QRImage(data: Data(link.utf8))
                Text(link).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                Button("Copier le lien") {
                    // Presse-papiers local uniquement, effacé après 2 minutes.
                    UIPasteboard.general.setItems([["public.utf8-plain-text": link]], options: [
                        .localOnly: true, .expirationDate: Date().addingTimeInterval(120),
                    ])
                }
            }
            .padding()
        }
        .navigationTitle("Invitation")
        .toolbar { ToolbarItem(placement: .topBarLeading) { Button("Retour") { Task { await model.back() } } } }
    }
}

struct AcceptView: View {
    let model: AppModel
    @State private var name = ""
    @State private var link = ""
    @State private var scanning = false

    var body: some View {
        Form {
            PlainField(title: "Nom du contact (sur cet appareil seulement)", text: $name)
            PlainField(title: "Lien d'invitation", text: $link)
            if scanning {
                QRScanner { data in
                    link = String(decoding: data, as: UTF8.self)
                    scanning = false
                }
                .frame(height: 300)
            } else {
                Button("Scanner le QR code") { scanning = true }
            }
            Button("Accepter") { Task { await model.accept(link: link, name: name) } }.disabled(model.busy)
        }
        .navigationTitle("Accepter une invitation")
        .toolbar { ToolbarItem(placement: .topBarLeading) { Button("Retour") { Task { await model.back() } } } }
    }
}

struct SafetyView: View {
    let model: AppModel
    let contact: String
    @State private var scanning = false

    var body: some View {
        let c = model.contacts.first { $0.id == contact }
        ScrollView {
            VStack(spacing: 16) {
                Text("Comparez ces chiffres avec ceux affichés chez \(c?.name ?? "le contact"), "
                    + "en personne ou par un autre canal, ou scannez son QR code.")
                if let n = model.safety {
                    Text(groups(n.digits)).font(.system(.title3, design: .monospaced))
                    QRImage(data: n.qr)
                }
                Text(c?.identityChanged == true ? "⚠ La clé a changé depuis la dernière vérification."
                    : c?.verified == true ? "Vérifié." : "Non vérifié.")
                if scanning {
                    QRScanner { data in
                        scanning = false
                        Task { await model.verifyScanned(contact, scanned: data) }
                    }
                    .frame(height: 300)
                } else {
                    Button("Scanner le QR du contact") { scanning = true }
                }
                if c?.identityChanged == true {
                    Button("J'ai vérifié : accepter la nouvelle clé") {
                        Task { await model.acceptIdentityChange(contact) }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding()
        }
        .navigationTitle("Numéro de sécurité")
        .toolbar { ToolbarItem(placement: .topBarLeading) { Button("Retour") { Task { await model.back() } } } }
    }

    private func groups(_ digits: String) -> String {
        let chars = Array(digits)
        let blocks = stride(from: 0, to: chars.count, by: 5).map { String(chars[$0..<min($0 + 5, chars.count)]) }
        return stride(from: 0, to: blocks.count, by: 4)
            .map { blocks[$0..<min($0 + 4, blocks.count)].joined(separator: " ") }
            .joined(separator: "\n")
    }
}

/// QR code généré localement (Core Image).
struct QRImage: View {
    let data: Data

    var body: some View {
        if let image = render() {
            Image(uiImage: image).interpolation(.none).resizable().scaledToFit().frame(maxWidth: 280)
        }
    }

    private func render() -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 10, y: 10)),
              let cg = CIContext().createCGImage(output, from: output.extent)
        else { return nil }
        return UIImage(cgImage: cg)
    }
}
#endif
