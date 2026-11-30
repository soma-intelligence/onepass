#if canImport(Vision)
    import CoreGraphics
    import Foundation
    import ImageIO
    @preconcurrency import Vision

    /// Reads a card out of an image (a screenshot of a bank app's virtual card, a photo) with
    /// Vision's text recognition, on the device only: the image never leaves it, nothing is logged.
    public enum CardImageReader {
        public enum Failure: Error, Equatable {
            /// The data is no image Image I/O can decode.
            case unreadableImage
            /// Text was read, but no Luhn-valid card number was in it.
            case noCard
        }

        /// The card in `data` (PNG, JPEG, HEIC).
        public static func read(imageData data: Data) async throws -> ScannedCard {
            guard let source = CGImageSourceCreateWithData(data as CFData, nil),
                let image = CGImageSourceCreateImageAtIndex(source, 0, nil)
            else { throw Failure.unreadableImage }
            return try await read(image: image)
        }

        public static func read(image: CGImage) async throws -> ScannedCard {
            let lines = try await recognizeLines(in: image)
            guard let card = CardTextParser.parse(lines: lines) else { throw Failure.noCard }
            return card
        }

        /// Recognized lines, top to bottom then left to right. Language correction is off: it
        /// "fixes" digit groups into words.
        static func recognizeLines(in image: CGImage) async throws -> [String] {
            try await withCheckedThrowingContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    do {
                        continuation.resume(returning: try recognizeLinesNow(in: image))
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        }

        /// Synchronous: `perform` returns once the request has its results.
        private static func recognizeLinesNow(in image: CGImage) throws -> [String] {
            let request = VNRecognizeTextRequest()
            request.recognitionLevel = .accurate
            request.usesLanguageCorrection = false
            request.recognitionLanguages = ["fr-FR", "en-US"]
            try VNImageRequestHandler(cgImage: image, options: [:]).perform([request])
            // Vision's origin is bottom left: higher y is higher on the image.
            let sorted = (request.results ?? []).sorted { a, b in
                let dy = a.boundingBox.midY - b.boundingBox.midY
                if abs(dy) > 0.01 { return dy > 0 }
                return a.boundingBox.minX < b.boundingBox.minX
            }
            return sorted.compactMap { $0.topCandidates(1).first?.string }
        }
    }
#endif
