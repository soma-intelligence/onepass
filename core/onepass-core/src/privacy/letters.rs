//! The letters of the local assistant (mode A, spec 6.1): GDPR and CCPA requests the person
//! sends from their own mail app, and the follow-ups after the legal deadline. Texts come from
//! the legal research of the privacy suite; the ground is fixed (consent withdrawn and
//! objection to marketing), no identity document is attached or asked. A letter with a
//! placeholder left is refused.

use time::{Date, Month};

use super::emails::normalize;
use crate::error::ValidationError;
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Template {
    GdprFr,
    GdprEn,
    CcpaEn,
    CcpaFr,
    FollowupGdprFr,
    FollowupGdprEn,
    FollowupCcpaEn,
}

impl Template {
    pub fn id(self) -> &'static str {
        match self {
            Template::GdprFr => "gdpr_fr",
            Template::GdprEn => "gdpr_en",
            Template::CcpaEn => "ccpa_en",
            Template::CcpaFr => "ccpa_fr",
            Template::FollowupGdprFr => "followup_gdpr_fr",
            Template::FollowupGdprEn => "followup_gdpr_en",
            Template::FollowupCcpaEn => "followup_ccpa_en",
        }
    }

    pub fn from_id(s: &str) -> Option<Template> {
        [
            Template::GdprFr,
            Template::GdprEn,
            Template::CcpaEn,
            Template::CcpaFr,
            Template::FollowupGdprFr,
            Template::FollowupGdprEn,
            Template::FollowupCcpaEn,
        ]
        .into_iter()
        .find(|t| t.id() == s)
    }

    fn french(self) -> bool {
        matches!(
            self,
            Template::GdprFr | Template::CcpaFr | Template::FollowupGdprFr
        )
    }

    fn followup(self) -> bool {
        matches!(
            self,
            Template::FollowupGdprFr | Template::FollowupGdprEn | Template::FollowupCcpaEn
        )
    }

    /// The follow-up of a first letter.
    pub fn followup_of(self) -> Template {
        match self {
            Template::GdprFr | Template::FollowupGdprFr => Template::FollowupGdprFr,
            Template::GdprEn | Template::FollowupGdprEn => Template::FollowupGdprEn,
            Template::CcpaEn | Template::CcpaFr | Template::FollowupCcpaEn => {
                Template::FollowupCcpaEn
            }
        }
    }
}

/// What the person fills in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LetterInput {
    pub full_name: String,
    /// The address the organisation knows the person by.
    pub email: String,
    /// Other identifiers the organisation holds (customer number, phone...), may be empty.
    pub identifiers: Vec<String>,
    /// A postal address or other contact line, may be empty (the email is used then).
    pub contact: String,
    /// The letter's date.
    pub date: Date,
    /// Supervisory authority named in GDPR letters ("CNIL" when empty).
    pub authority: String,
    /// The first letter's date, for a follow-up.
    pub first_sent: Option<Date>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Letter {
    pub subject: String,
    pub body: String,
}

const GDPR_FR: &str = "Objet : Demande d'effacement (art. 17 RGPD) et opposition (art. 21 RGPD) concernant mes données personnelles

Bonjour,

Je suis {full_name}. Je vous écris au sujet des données personnelles que vous traitez à mon sujet, notamment liées à l'adresse {email}.

1. Effacement. En application de l'article 17 du RGPD, je vous demande d'effacer l'ensemble des données personnelles me concernant : je retire mon consentement (art. 17.1.b) et je m'oppose au traitement (art. 17.1.c).
2. Opposition. En application de l'article 21 du RGPD, je m'oppose au traitement de mes données à des fins de prospection, y compris le profilage lié à cette prospection (art. 21.2 et 21.3), ainsi qu'à tout traitement fondé sur votre intérêt légitime (art. 21.1).
3. Information des destinataires. Conformément à l'article 19, merci d'informer les destinataires auxquels vous avez communiqué mes données de cette demande, et de m'indiquer lesquels.
4. Confirmation. Merci de me confirmer par écrit l'effacement, les éventuelles données que vous devez conserver (avec la base légale et la durée) et l'inscription de mes coordonnées sur votre liste d'opposition afin d'éviter toute nouvelle sollicitation.

Pour vous aider à m'identifier, voici les informations dont vous disposez déjà : {identifiers}. Je ne joins pas de pièce d'identité ; si vous avez un doute raisonnable sur mon identité, merci de m'indiquer précisément quelle information complémentaire est nécessaire (art. 12.6).

Je vous remercie de répondre dans un délai d'un mois à compter de la réception de ce message (art. 12.3). Si vous deviez prolonger ce délai, merci de m'en informer dans ce même délai en en indiquant les raisons. À défaut de réponse satisfaisante, je pourrai saisir la {authority}.

Cordialement,
{full_name}
{contact}
Date : {date}
";

const GDPR_EN: &str = "Subject: Erasure request (GDPR Art. 17) and objection (GDPR Art. 21)

Hello,

I am {full_name}. I am writing about the personal data you process about me, in particular linked to {email}.

1. Erasure. Under Article 17 GDPR, please erase all personal data you hold about me: I withdraw my consent (Art. 17(1)(b)) and I object to the processing (Art. 17(1)(c)).
2. Objection. Under Article 21 GDPR, I object to processing of my data for direct marketing, including profiling related to it (Art. 21(2)-(3)), and to any processing based on legitimate interests (Art. 21(1)).
3. Recipients. Under Article 19, please notify the recipients to whom you disclosed my data of this request and tell me who they are.
4. Confirmation. Please confirm in writing that the data has been erased, identify any data you must retain (with the legal basis and retention period), and confirm my details are on your suppression list so I am not contacted again.

To help you find me, here is information you already hold: {identifiers}. I am not attaching an ID document. If you have reasonable doubts about my identity, please tell me exactly what additional information is needed (Art. 12(6)).

Please reply within one month of receipt (Art. 12(3)). If you need to extend, please notify me within that month with your reasons. If I do not receive a satisfactory answer, I may contact my supervisory authority ({authority}).

Kind regards,
{full_name}
{contact}
Date: {date}
";

const CCPA_EN: &str = "Subject: California privacy request: delete my personal information and opt out of sale/sharing

Hello,

I am a California resident. Under the California Consumer Privacy Act (Civ. Code 1798.105 and 1798.120):

1. Please delete the personal information you have collected about me, and notify your service providers, contractors and any third parties to whom you sold or shared it to do the same (1798.105(c)).
2. Please opt me out of the sale and sharing of my personal information, including for cross-context behavioral advertising, and honor this for any identifier linked to me.

Identifiers you may hold: name {full_name}; email {email}; {identifiers}.

I understand you may need to verify my identity for the deletion request, using information you already hold. For the opt-out request, verification is not required (11 CCR 7060). Please tell me if you need anything specific.

Please confirm within 15 business days for the opt-out and within 45 days for the deletion (extendable once, with notice), and tell me if any data is retained under an exception.

Thank you,
{full_name}
{contact}
Date: {date}
";

const CCPA_FR: &str = "Objet : Demande CCPA : suppression de mes données et refus de vente ou de partage

Bonjour,

Je suis résident de Californie. En application du California Consumer Privacy Act (Civ. Code 1798.105 et 1798.120) :
1. Merci de supprimer les informations personnelles que vous détenez sur moi et d'en informer vos prestataires et les tiers auxquels elles ont été vendues ou partagées.
2. Merci de m'exclure de la vente et du partage de mes informations personnelles, y compris pour la publicité comportementale inter-contextes.

Identifiants : {full_name}, {email}, {identifiers}.

La vérification d'identité n'est pas exigée pour le refus de vente ou de partage (11 CCR 7060) ; pour la suppression, utilisez les informations que vous détenez déjà et dites-moi ce qui manque. Merci de confirmer sous 15 jours ouvrés (refus) et 45 jours (suppression, prolongeable une fois avec notification), en précisant toute donnée conservée au titre d'une exception.

Cordialement,
{full_name}
{contact}
Date : {date}
";

const FOLLOWUP_GDPR_FR: &str = "Objet : Relance : demande d'effacement et d'opposition du {first_sent}

Bonjour,

Le {first_sent}, je vous ai adressé une demande d'effacement (art. 17 RGPD) et d'opposition (art. 21 RGPD) concernant mes données personnelles, liées à l'adresse {email}. Le délai d'un mois prévu à l'article 12.3 du RGPD est écoulé et je n'ai reçu ni réponse ni information sur une prolongation motivée.

Merci de traiter cette demande sans délai et de me confirmer par écrit l'effacement, ou les données conservées avec leur base légale et leur durée. Informations dont vous disposez déjà : {identifiers}.

À défaut de réponse, je saisirai la {authority}.

Cordialement,
{full_name}
{contact}
Date : {date}
";

const FOLLOWUP_GDPR_EN: &str = "Subject: Follow-up: erasure and objection request of {first_sent}

Hello,

On {first_sent} I sent you a request for erasure (GDPR Art. 17) and objection (GDPR Art. 21) about my personal data, linked to {email}. The one-month period of Article 12(3) GDPR has passed and I have received neither an answer nor notice of a reasoned extension.

Please process the request without further delay and confirm in writing that the data has been erased, or what is retained with its legal basis and retention period. Information you already hold: {identifiers}.

If I receive no answer, I will contact my supervisory authority ({authority}).

Kind regards,
{full_name}
{contact}
Date: {date}
";

const FOLLOWUP_CCPA_EN: &str = "Subject: Follow-up: CCPA deletion and opt-out request of {first_sent}

Hello,

On {first_sent} I asked you, as a California resident, to delete my personal information (Civ. Code 1798.105) and to opt me out of its sale and sharing (1798.120), for the identifiers {email}; {identifiers}. The response period has passed and I have not received an answer or a notice of extension.

Please process both requests now, confirm in writing what was done, and tell me if any data is retained under an exception.

Thank you,
{full_name}
{contact}
Date: {date}
";

fn invalid(field: &str, reason: &'static str) -> Error {
    Error::Validation(ValidationError {
        field: field.to_owned(),
        reason,
    })
}

const MONTHS_FR: [&str; 12] = [
    "janvier",
    "février",
    "mars",
    "avril",
    "mai",
    "juin",
    "juillet",
    "août",
    "septembre",
    "octobre",
    "novembre",
    "décembre",
];

/// "4 décembre 2026" or "4 December 2026".
pub fn format_date(d: Date, french: bool) -> String {
    let m = d.month() as usize - 1;
    let month = if french {
        MONTHS_FR[m].to_owned()
    } else {
        format!("{}", Month::try_from(m as u8 + 1).unwrap_or(Month::January))
    };
    format!("{} {} {}", d.day(), month, d.year())
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect::<String>()
        .replace(['{', '}'], "")
        .trim()
        .to_owned()
}

/// Renders `template` for `input`. Refused (`Validation`): an empty name, an address that is
/// not one, a follow-up without the first letter's date. Braces typed by the person are
/// dropped, so nothing they type can look like a placeholder.
pub fn render(template: Template, input: &LetterInput) -> Result<Letter> {
    let name = clean(&input.full_name);
    if name.is_empty() || name.chars().count() > 200 {
        return Err(invalid("full_name", "is required"));
    }
    let email = normalize(&input.email).ok_or_else(|| invalid("email", "is not an address"))?;
    let french = template.french();
    let first_sent = match (template.followup(), input.first_sent) {
        (true, Some(d)) => format_date(d, french),
        (true, None) => return Err(invalid("first_sent", "is required")),
        (false, _) => String::new(),
    };
    let mut ids: Vec<String> = input
        .identifiers
        .iter()
        .map(|s| clean(s))
        .filter(|s| !s.is_empty())
        .collect();
    if !matches!(
        template,
        Template::CcpaEn | Template::CcpaFr | Template::FollowupCcpaEn
    ) {
        ids.insert(0, email.clone());
    }
    let identifiers = if ids.is_empty() {
        if french { "aucun autre" } else { "none other" }.to_owned()
    } else {
        ids.join(", ")
    };
    let contact = match clean(&input.contact) {
        c if c.is_empty() => email.clone(),
        c => c,
    };
    let authority = match clean(&input.authority) {
        a if a.is_empty() => "CNIL".to_owned(),
        a => a,
    };
    let text = match template {
        Template::GdprFr => GDPR_FR,
        Template::GdprEn => GDPR_EN,
        Template::CcpaEn => CCPA_EN,
        Template::CcpaFr => CCPA_FR,
        Template::FollowupGdprFr => FOLLOWUP_GDPR_FR,
        Template::FollowupGdprEn => FOLLOWUP_GDPR_EN,
        Template::FollowupCcpaEn => FOLLOWUP_CCPA_EN,
    }
    .replace("{full_name}", &name)
    .replace("{email}", &email)
    .replace("{identifiers}", &identifiers)
    .replace("{contact}", &contact)
    .replace("{authority}", &authority)
    .replace("{first_sent}", &first_sent)
    .replace("{date}", &format_date(input.date, french));
    if text.contains('{') || text.contains('}') {
        return Err(Error::InvalidFormat("letter placeholder left"));
    }
    let (first, rest) = text.split_once("\n\n").unwrap_or((&text, ""));
    let subject = first
        .strip_prefix("Objet : ")
        .or_else(|| first.strip_prefix("Subject: "))
        .unwrap_or(first)
        .to_owned();
    Ok(Letter {
        subject,
        body: rest.trim_end().to_owned() + "\n",
    })
}

fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.replace("\r\n", "\n").replace('\n', "\r\n").bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A `mailto:` URL with the recipient, subject and body percent-encoded (RFC 6068), line
/// breaks as CRLF. `None` when `to` is not an address.
pub fn mailto(to: &str, letter: &Letter) -> Option<String> {
    let to = normalize(to)?;
    let (local, domain) = to.split_once('@')?;
    Some(format!(
        "mailto:{}@{}?subject={}&body={}",
        encode(local),
        domain,
        encode(&letter.subject),
        encode(&letter.body)
    ))
}
