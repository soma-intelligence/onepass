// Texts the privacy function sends: the ownership code, and the agent's letters (mode B,
// sent by Soma Labs as mandataire / authorized agent, spec 7.3). From the legal research
// templates; no em dash, no identity document, the mandate attached as a text file.

export interface Profile {
  full_name: string;
  email: string;
  identifiers: string[];
  city: string;
  region: string;
  country: string;
  residency: "eu" | "uk" | "ca" | "us";
  mandate_text: string;
}

export interface AgentContext {
  postal: string;
  replyTo: string;
  mandateDate: string;
  mandateEnd: string;
  signatureFingerprint: string;
}

export interface Letter {
  subject: string;
  text: string;
  attachment: { filename: string; content: string };
}

export function codeMail(code: string): { subject: string; text: string } {
  return {
    subject: `Cléon: ${code} is your verification code`,
    text: `Your Cléon verification code is ${code}.

Enter it in the app within 10 minutes to confirm this address is yours. Cléon will then check it against Have I Been Pwned for you.

If you did not ask for it, ignore this message: nothing happens without the code.

Ton code de vérification Cléon est ${code}. Saisis-le dans l'app dans les 10 minutes.

Soma Labs, Inc. (Cléon)
`,
  };
}

function clean(s: unknown, max = 200): string {
  // control characters are what this strips.
  // deno-lint-ignore no-control-regex
  return typeof s === "string" ? s.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max) : "";
}

/** The profile of an opened blob, or null when it is not one. */
export function parseProfile(json: string): Profile | null {
  let v: Record<string, unknown>;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!v || typeof v !== "object") return null;
  const residency = v.residency;
  if (residency !== "eu" && residency !== "uk" && residency !== "ca" && residency !== "us") return null;
  const p: Profile = {
    full_name: clean(v.full_name),
    email: clean(v.email, 254).toLowerCase(),
    identifiers: Array.isArray(v.identifiers) ? v.identifiers.map((x) => clean(x)).filter((x) => x).slice(0, 10) : [],
    city: clean(v.city),
    region: clean(v.region),
    country: clean(v.country),
    residency,
    mandate_text: typeof v.mandate_text === "string" ? v.mandate_text.slice(0, 20_000) : "",
  };
  if (!p.full_name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(p.email) || !p.mandate_text) return null;
  return p;
}

function ids(p: Profile): string {
  return [`email ${p.email}`, ...p.identifiers].join("; ");
}

function attachment(p: Profile, c: AgentContext): { filename: string; content: string } {
  return {
    filename: "mandate.txt",
    content: `${p.mandate_text}

Signed electronically in the Cléon app on ${c.mandateDate} (Ed25519 signature, key fingerprint ${c.signatureFingerprint}). Valid until ${c.mandateEnd}.
`,
  };
}

/** The first letter to a broker. */
export function agentLetter(
  law: string,
  language: "en" | "fr",
  p: Profile,
  c: AgentContext,
): Letter {
  if (law === "gdpr" && language === "fr") {
    return {
      subject: `Demande d'effacement (art. 17) et d'opposition (art. 21 RGPD) au nom de ${p.full_name} (mandat joint)`,
      text: `Bonjour,

Soma Labs, Inc., ${c.postal}, agit en qualité de mandataire de ${p.full_name} (le mandant), en vertu du mandat joint daté du ${c.mandateDate}, valable jusqu'au ${c.mandateEnd}. Ce mandat a pour seul objet l'exercice, auprès de vous, des droits d'effacement (art. 17), d'opposition (art. 21) et d'information des destinataires (art. 19) du RGPD, conformément à la recommandation de la CNIL sur l'exercice des droits par un mandat (délibération n° 2021-070).

Au nom du mandant, nous vous demandons :
1. d'effacer l'ensemble des données personnelles le concernant ;
2. de cesser tout traitement à des fins de prospection, y compris le profilage associé (art. 21.2 et 21.3), et tout traitement fondé sur l'intérêt légitime (art. 21.1) ;
3. d'informer les destinataires de ces données (art. 19) ;
4. de confirmer par écrit l'exécution, ou les données conservées avec leur base légale et leur durée.

Éléments d'identification du mandant : ${
        ids(p)
      }. Aucune pièce d'identité n'est jointe : une vérification proportionnée suffit, et une copie de pièce d'identité n'est demandée qu'en cas de doute raisonnable. Si un doute subsiste, merci d'indiquer l'élément précis nécessaire. Vous pouvez aussi contacter directement le mandant à ${p.email} pour confirmer son mandat.

Merci de répondre à ${c.replyTo} dans le délai d'un mois (art. 12.3), avec l'indication de toute prolongation motivée. Ce mandat n'autorise aucune autre utilisation des données par le mandataire.

Cordialement,
L'agent de confidentialité Cléon, pour Soma Labs, Inc., mandataire de ${p.full_name}
Pièce jointe : mandat signé du ${c.mandateDate}
`,
      attachment: attachment(p, c),
    };
  }
  if (law === "gdpr") {
    return {
      subject: `Erasure (Art. 17) and objection (Art. 21 GDPR) request on behalf of ${p.full_name} (mandate attached)`,
      text: `Hello,

Soma Labs, Inc., ${c.postal}, acts as the authorised representative (mandataire) of ${p.full_name} (the data subject) under the attached mandate dated ${c.mandateDate}, valid until ${c.mandateEnd}. Its sole purpose is to exercise, with you, the rights of erasure (Art. 17), objection (Art. 21) and notification of recipients (Art. 19) under the GDPR.

On the data subject's behalf we ask you to:
1. erase all personal data relating to them;
2. stop processing for direct marketing, including related profiling (Art. 21(2)-(3)), and any processing based on legitimate interests (Art. 21(1));
3. notify the recipients of this data (Art. 19);
4. confirm in writing what was done, or what is retained with its legal basis and retention period.

Identifiers of the data subject: ${
        ids(p)
      }. No ID document is attached: proportionate verification applies, and an ID copy may be requested only where there is reasonable doubt (Art. 12(6)). If doubt remains, please specify the exact element needed. You may also contact the data subject at ${p.email} to confirm the mandate.

Please reply to ${c.replyTo} within one month (Art. 12(3)), including any reasoned extension. The mandate allows no other use of this data by the agent.

Kind regards,
The Cléon privacy agent, for Soma Labs, Inc., mandataire of ${p.full_name}
Attachment: signed mandate dated ${c.mandateDate}
`,
      attachment: attachment(p, c),
    };
  }
  return {
    subject: `CCPA request by authorized agent for ${p.full_name}: delete and opt out of sale/sharing`,
    text: `Hello,

Soma Labs, Inc. (Cléon), ${c.postal}, is the authorized agent of ${p.full_name}, under the signed written permission attached (dated ${c.mandateDate}), as contemplated by 11 CCR 7063. We submit these requests on their behalf:

1. Delete their personal information (Civ. Code 1798.105) and notify service providers, contractors and third parties to whom it was sold or shared.
2. Opt them out of sale and sharing of personal information (1798.120, 1798.135). Verification is not required for this request (11 CCR 7060).

Identifiers: name ${p.full_name}; ${ids(p)}.

If you require verification for the deletion request, you may confirm directly with the consumer at ${p.email}. Please do not require a power of attorney (11 CCR 7063). We use the consumer's information only to fulfil this request, verify it and prevent fraud, and we keep it secure.

Please reply to ${c.replyTo}: opt-out within 15 business days, deletion within 45 days (extendable once with notice), stating any retained data and the exception relied on.

Thank you,
The Cléon privacy agent, for Soma Labs, Inc., authorized agent of ${p.full_name}
Attachment: signed permission dated ${c.mandateDate}
`,
    attachment: attachment(p, c),
  };
}

/** A follow-up after the deadline passed. */
export function agentFollowUp(
  law: string,
  language: "en" | "fr",
  p: Profile,
  c: AgentContext,
  firstSent: string,
): Letter {
  if (law === "gdpr" && language === "fr") {
    return {
      subject: `Relance : demande d'effacement et d'opposition du ${firstSent} au nom de ${p.full_name}`,
      text: `Bonjour,

Le ${firstSent}, Soma Labs, Inc., mandataire de ${p.full_name}, vous a adressé une demande d'effacement (art. 17 RGPD) et d'opposition (art. 21 RGPD), mandat joint. Le délai d'un mois de l'article 12.3 est écoulé sans réponse ni information sur une prolongation motivée.

Merci de traiter cette demande sans délai et de répondre à ${c.replyTo}. Identifiants : ${ids(p)}.

Cordialement,
L'agent de confidentialité Cléon, pour Soma Labs, Inc., mandataire de ${p.full_name}
`,
      attachment: attachment(p, c),
    };
  }
  const gdpr = law === "gdpr";
  return {
    subject: `Follow-up: ${
      gdpr ? "GDPR erasure and objection" : "CCPA deletion and opt-out"
    } request of ${firstSent} for ${p.full_name}`,
    text: `Hello,

On ${firstSent}, Soma Labs, Inc., ${gdpr ? "mandataire" : "authorized agent"} of ${p.full_name}, sent you a ${
      gdpr
        ? "request for erasure (GDPR Art. 17) and objection (Art. 21)"
        : "request to delete personal information (Civ. Code 1798.105) and to opt out of its sale and sharing (1798.120)"
    }, with the signed ${
      gdpr ? "mandate" : "permission"
    } attached again here. The response period has passed and we have received no answer or notice of extension.

Please process the request now and reply to ${c.replyTo}. Identifiers: ${ids(p)}.

Thank you,
The Cléon privacy agent, for Soma Labs, Inc.
`,
    attachment: attachment(p, c),
  };
}

/** `months` calendar months later, clamped to the month's last day (UTC). */
export function addMonths(d: Date, months: number): Date {
  const y = d.getUTCFullYear();
  const m = d.getUTCMonth() + months;
  const last = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
  return new Date(Date.UTC(y, m, Math.min(d.getUTCDate(), last), d.getUTCHours(), d.getUTCMinutes()));
}

/** When to follow up after a send: the reply deadline of the law (spec 6.2). */
export function nextFollowUp(law: string, from: Date): Date {
  switch (law) {
    case "gdpr":
      return addMonths(from, 1);
    case "iowa":
      return new Date(from.getTime() + 90 * 86_400_000);
    default:
      return new Date(from.getTime() + 45 * 86_400_000);
  }
}
