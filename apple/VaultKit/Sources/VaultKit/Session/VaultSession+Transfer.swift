import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation
import OnePassCore

/// Wireless transfer to a device outside the Apple ecosystem (OP-18, spec
/// `docs/superpowers/specs/2026-12-04-wireless-transfer-design.md`).
///
/// The core packs the chosen items into frame links (encrypted, the key in the URL fragment). Each
/// link is shown as one QR code; the receiving phone or computer opens it in a browser, which
/// decrypts it locally. The QR code is the secret: show it full screen, only on request, briefly.
extension VaultSession {
    /// The frame links for `itemIDs`, in order. One QR code each.
    public func transferFrames(itemIDs: [String]) async throws -> [String] {
        try await read { try $0.transferFrames(itemIds: itemIDs) }
    }
}

/// Renders a transfer link as a QR code.
public enum TransferQRCode {
    /// A QR code of `link` (correction level M), `scale` pixels per module; `nil` if Core Image fails.
    public static func image(for link: String, scale: CGFloat = 8) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(link.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        else { return nil }
        return CIContext(options: [.useSoftwareRenderer: false]).createCGImage(output, from: output.extent)
    }
}
