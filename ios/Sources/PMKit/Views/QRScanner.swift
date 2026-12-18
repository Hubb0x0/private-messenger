// SPDX-License-Identifier: AGPL-3.0-only
#if canImport(SwiftUI) && os(iOS)
import AVFoundation
import SwiftUI
import UIKit

/// Lecteur de QR (AVFoundation, décodage local, aucune image conservée). `onResult` est appelé une fois.
struct QRScanner: UIViewControllerRepresentable {
    let onResult: (Data) -> Void

    func makeUIViewController(context: Context) -> ScannerController {
        let c = ScannerController()
        c.onResult = onResult
        return c
    }

    func updateUIViewController(_ controller: ScannerController, context: Context) {}
}

final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onResult: ((Data) -> Void)?
    private let session = AVCaptureSession()
    private var done = false

    override func viewDidLoad() {
        super.viewDidLoad()
        AVCaptureDevice.requestAccess(for: .video) { granted in
            guard granted else { return }
            DispatchQueue.main.async { self.configure() }
        }
    }

    private func configure() {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input)
        else { return }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.frame = view.bounds
        preview.videoGravity = .resizeAspectFill
        view.layer.addSublayer(preview)
        DispatchQueue.global(qos: .userInitiated).async { self.session.startRunning() }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        session.stopRunning()
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
                        from connection: AVCaptureConnection) {
        guard !done, let code = objects.first as? AVMetadataMachineReadableCodeObject,
              let text = code.stringValue
        else { return }
        done = true
        session.stopRunning()
        // Octets du QR en mode binaire relus caractère par caractère (ISO-8859-1), comme sur Android.
        onResult?(text.data(using: .isoLatin1) ?? Data(text.utf8))
    }
}
#endif
