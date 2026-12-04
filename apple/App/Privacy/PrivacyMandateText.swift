import CryptoKit
import Foundation

/// The mandate of the managed service (`mandate_v1`, legal research section 5), in French or
/// English. The exact text shown is what the person signs: its SHA-256 goes in the signature and
/// the service checks it against the sealed copy.
enum PrivacyMandateText {
    static let version = "mandate_v1"
    static let agent = "Soma Labs, Inc."
    static let revocationContact = "privacy@somalabs.me"
    static let retention = "30"

    static func render(
        french: Bool, fullName: String, place: String, email: String, targets: [String], starts: String, ends: String
    ) -> String {
        let list = targets.joined(separator: ", ")
        if french {
            return """
                MANDAT D'EXERCICE DES DROITS SUR LES DONNÉES PERSONNELLES

                Je soussigné(e) \(fullName), demeurant \(place), adresse e-mail \(email) (le mandant), donne mandat à \(agent), éditeur de l'application Cléon (le mandataire), pour exercer en mon nom, auprès des organismes que je sélectionne dans l'application (\(list)) :
                - mes droits d'effacement (art. 17 RGPD), d'opposition à la prospection et au profilage (art. 21 RGPD), d'information des destinataires (art. 19), et, en Californie, mes droits de suppression et de refus de vente ou de partage (CCPA/CPRA) ;
                - l'envoi des relances et le suivi des réponses.
                Le mandat ne couvre pas l'accès à mes données (art. 15), la signature de contrats, ni aucun acte étranger à ces droits.

                Durée : du \(starts) au \(ends) (maximum 12 mois, renouvelable expressément). Je peux le révoquer à tout moment dans l'application ou par e-mail à \(revocationContact) ; la révocation prend effet à réception.

                Le mandataire s'engage à : n'utiliser mes données que pour exécuter ce mandat, vérifier mon identité et prévenir la fraude ; ne pas les vendre, partager ni les réutiliser ; ne transmettre aux organismes que les identifiants nécessaires ; ne pas collecter de pièce d'identité sauf si un organisme l'exige et que je l'accepte ; sécuriser les données et les supprimer \(retention) jours après la fin du mandat. Les organismes peuvent me contacter directement pour confirmer ce mandat à \(email). Le mandataire ne peut pas annuler une demande sans mon instruction expresse.

                Fait le \(starts), signature électronique : \(fullName)
                """
        }
        return """
            AUTHORIZATION TO EXERCISE PRIVACY RIGHTS (LIMITED MANDATE)

            I, \(fullName), residing in \(place), email \(email) (the principal), authorize \(agent), maker of the Cléon app (the agent), to act on my behalf with the organizations I select in the app (\(list)) to:
            - exercise my rights of erasure (GDPR Art. 17), objection to direct marketing and profiling (Art. 21), notification of recipients (Art. 19), and, where I am a California resident, my rights to delete and to opt out of sale or sharing under the CCPA/CPRA;
            - send follow-ups and track responses.
            This does not cover access requests (Art. 15), signing contracts, or any act unrelated to these rights. It is not a general power of attorney.

            Term: from \(starts) to \(ends) (maximum 12 months, renewable only by my express consent). I may revoke it at any time in the app or by email to \(revocationContact); revocation takes effect on receipt.

            The agent will: use my information only to fulfil this authorization, verify it and prevent fraud; not sell, share or reuse it; send organizations only the identifiers needed; not collect an ID document unless an organization requires one and I agree; keep it secure and delete it \(retention) days after the mandate ends. Organizations may contact me directly at \(email) to confirm this authorization. The agent may not cancel a request without my express instruction.

            Signed electronically on \(starts): \(fullName)
            """
    }

    static func sha256(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}
