# Remove your data from data brokers with Cleon

Data brokers collect and sell personal information. The privacy laws of the EU (GDPR) and of California and other US states (CCPA and state laws) let you ask them to delete it and to stop selling it. The Privacy page (Watchtower > Privacy, Cleon Pro) helps you do that in two ways.

## Mode A: you send the letters yourself

1. Pick where you live. Cleon lists the brokers that apply, from a catalog bundled with the app.
2. Pick a broker. When it has a web form, Cleon opens it first: forms are often the fastest channel.
3. Otherwise Cleon writes a deletion letter (GDPR article 17 and 21, or CCPA deletion and opt-out) with your name, the address you choose and any identifiers you add. You read it, then Mail opens with it ready to send. Cleon never sends mail in this mode and never reads your mailbox.
4. Tap "I sent it". Cleon tracks the request and reminds you at the legal deadlines: one month (up to three) under GDPR, 15 business days for a CCPA opt-out, 45 days for a CCPA deletion, 90 days at most. When a deadline passes, Cleon writes a follow-up letter.

The tracking lives in your vault, end-to-end encrypted and synced like any item. The name, addresses and letters you type never leave the device except in the email you send yourself.

California residents can also use DROP, the state's one-stop deletion request for registered brokers. Cleon links to it.

## Mode B: Soma does it for you

When the managed service is turned on (it is off until a legal review is done), you can sign a mandate that lets Soma Labs act as your authorized agent:

- You read the whole mandate, the list of brokers it covers and the data it sends, then type your full name to sign. The mandate lasts one year and needs a verified email address (see [email breach check](email-breach-check.md)).
- Your profile (name, email, city, region, country, identifiers you add) is sealed on the device to the service's public key before it is sent. The server can open it, because it must write the letters, but it is stored and backed up only in sealed form.
- Soma sends one letter per broker that accepts email, from a Soma address, and follows up at the deadlines. Brokers that only take web forms or postal mail stay with you, in mode A.
- You can revoke the mandate at any time. Revocation stops every pending send at once. The sealed profile is deleted 30 days later, time to answer brokers who replied. An audit trail of request ids, kinds and times (no personal data) is kept 3 years.

## Where the broker list comes from

The catalog is built from the California data broker registry, a public record (587 brokers), plus 6 brokers whose facts were read on their own privacy pages. The registry's contact email is the one the broker declared, not always a confirmed deletion channel, so Cleon shows the opt-out page first when there is one. Community lists under a non-commercial licence, and rows that could not be checked again, are never included (see `data/brokers/README.md`). The catalog ships inside the app and is verified with a hybrid ML-DSA-87 + Ed25519 signature (both halves must verify) before use. Cleon never asks a broker's site anything on its own: the list is a local file.

## Related

- [Check your email addresses against public breaches](email-breach-check.md)
- [README](../../README.md)
