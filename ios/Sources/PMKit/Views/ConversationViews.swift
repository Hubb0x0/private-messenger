// SPDX-License-Identifier: AGPL-3.0-only
#if canImport(SwiftUI) && os(iOS)
import ImageIO
import PmFFI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct ConversationView: View {
    let model: AppModel
    let contact: String
    @State private var text = ""
    @State private var editing: String?
    @State private var renaming = false
    @State private var newName = ""
    @State private var deleting = false
    @State private var importing = false

    var body: some View {
        let c = model.contacts.first { $0.id == contact }
        VStack(spacing: 0) {
            if c?.identityChanged == true {
                Button("La clé de ce contact a changé. Les envois sont bloqués : comparez le numéro de sécurité.") {
                    Task { await model.show(.safety(contact)) }
                }
                .foregroundStyle(.red).padding(8)
            } else if c?.connected == false {
                Text("En attente de la réponse du contact.").padding(8)
            }
            ScrollViewReader { proxy in
                List(model.history, id: \.id) { m in
                    MessageRow(message: m)
                        .contextMenu {
                            if m.outgoing {
                                if case let .text(t) = m.content {
                                    Button("Modifier") { editing = m.id; text = t }
                                }
                                Button("Supprimer pour tous", role: .destructive) {
                                    Task { await model.deleteForEveryone(contact, target: m.id) }
                                }
                            }
                        }
                        .id(m.id)
                }
                .listStyle(.plain)
                .onChange(of: model.history.count) { _, _ in
                    if let last = model.history.last { proxy.scrollTo(last.id) }
                }
            }
            if editing != nil {
                HStack {
                    Text("Modification d'un message")
                    Spacer()
                    Button("Annuler") { editing = nil; text = "" }
                }
                .padding(.horizontal)
            }
            HStack {
                PlainField(title: "Message", text: $text, multiLine: true)
                Button("Envoyer") {
                    let t = text
                    text = ""
                    let target = editing
                    editing = nil
                    Task {
                        if let target { await model.edit(contact, target: target, text: t) } else { await model.send(contact, text: t) }
                    }
                }
                .disabled(model.busy)
            }
            .padding(8)
        }
        .navigationTitle(c?.name ?? "Conversation")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) { Button("Retour") { Task { await model.back() } } }
            ToolbarItem(placement: .topBarTrailing) {
                Menu("Plus") {
                    Button("Sécurité") { Task { await model.show(.safety(contact)) } }
                    Menu("Messages éphémères") {
                        ForEach([UInt32(0), 300, 3_600, 86_400, 604_800, 2_419_200], id: \.self) { s in
                            Button(s == 0 ? "Désactivés" : duration(UInt64(s))) {
                                Task { await model.setEphemeral(contact, seconds: s) }
                            }
                        }
                    }
                    Button("Joindre un fichier") { importing = true }
                    Button("Renommer") { newName = c?.name ?? ""; renaming = true }
                    Button("Repousser l'expiration") { Task { await model.postponeExpiry(contact) } }
                    Button("Supprimer le contact", role: .destructive) { deleting = true }
                }
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
            guard case let .success(url) = result else { return }
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return }
            let mime = UTType(filenameExtension: url.pathExtension)?.preferredMIMEType ?? "application/octet-stream"
            Task { await model.sendAttachment(contact, mime: mime, name: url.lastPathComponent, data: data) }
        }
        .alert("Renommer", isPresented: $renaming) {
            TextField("Nom", text: $newName).autocorrectionDisabled(true)
            Button("Enregistrer") { Task { await model.rename(contact, to: newName) } }
            Button("Annuler", role: .cancel) {}
        }
        .confirmationDialog("Supprimer le contact ?", isPresented: $deleting) {
            Button("Supprimer (conversation, clés et files)", role: .destructive) {
                Task { await model.deleteContact(contact) }
            }
        }
    }
}

struct MessageRow: View {
    let message: MessageView

    var body: some View {
        HStack {
            if message.outgoing { Spacer() }
            VStack(alignment: .leading, spacing: 4) {
                content
                Text(time(message.at) + (message.expiresAt.map { " · s'efface à " + time($0) } ?? ""))
                    .font(.caption2).foregroundStyle(.secondary)
            }
            .padding(10)
            .background(message.outgoing ? Color.accentColor.opacity(0.2) : Color.secondary.opacity(0.15))
            .clipShape(RoundedRectangle(cornerRadius: 12))
            if !message.outgoing { Spacer() }
        }
    }

    @ViewBuilder private var content: some View {
        switch message.content {
        case let .text(text): Text(text)
        case let .ephemeralTimer(seconds):
            Text(seconds == 0 ? "Messages éphémères désactivés" : "Messages éphémères : \(duration(UInt64(seconds)))")
                .font(.footnote)
        case let .attachment(kind, mime, name, data):
            if kind == .image, let image = Images.decodeBounded(data) {
                Image(uiImage: image).resizable().scaledToFit().frame(maxWidth: 220)
            } else {
                Text("📎 \(name ?? mime) (\(data.count / 1024 + 1) Kio)")
            }
            ShareLink(item: AttachmentFile(data: data, name: name ?? "piece-jointe"),
                      preview: SharePreview(name ?? "pièce jointe")) { Text("Enregistrer") }
        }
    }
}

/// Pièce jointe exportée à la demande de l'utilisateur (feuille de partage du système).
struct AttachmentFile: Transferable {
    let data: Data
    let name: String

    static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .data) { $0.data }
            .suggestedFileName { $0.name }
    }
}

/// Décodage borné des images reçues (bombes de décompression), comme sur Android.
enum Images {
    static let maxSide: CGFloat = 2048
    static let maxDeclaredSide = 16_384

    static func decodeBounded(_ data: Data) -> UIImage? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let w = props[kCGImagePropertyPixelWidth] as? Int, let h = props[kCGImagePropertyPixelHeight] as? Int,
              w > 0, h > 0, max(w, h) <= maxDeclaredSide
        else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: maxSide,
            kCGImageSourceCreateThumbnailWithTransform: true,
        ]
        guard let cg = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else { return nil }
        return UIImage(cgImage: cg)
    }
}

private let timeFormat: DateFormatter = {
    let f = DateFormatter()
    f.dateFormat = "dd/MM HH:mm"
    return f
}()

func time(_ secs: UInt64) -> String { timeFormat.string(from: Date(timeIntervalSince1970: TimeInterval(secs))) }
#endif
