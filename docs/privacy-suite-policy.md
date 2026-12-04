# Cleon privacy suite: text for the published privacy policy

This is the text to add to the Cleon privacy policy published at https://somalabs.me/onepass/privacy (repository Soma_Landing_Page) before the privacy suite ships. It describes only what the privacy suite adds. Legal review is pending, mainly for the managed service (mode B).

## Email breach check

When you ask Cleon to check an email address against public data breaches, Cleon sends that address, and only that one, to the Soma Labs privacy server. We email a 6-digit code to the address to confirm you own it. Then we ask Have I Been Pwned (Troy Hunt, Australia) whether the address appears in public breaches and return the answer to your app.

- What we keep: a keyed hash of the address, an encrypted copy of it (so we can check it again), the names of the breaches found and the time of the last check, and your app's public key. We do not keep the address in clear and we never write it to our logs.
- Why: to provide the check you asked for (performance of a contract, GDPR art. 6(1)(b)).
- How long: until you remove the address in the app, or delete your account. Verification codes expire after 10 minutes. Network addresses used for rate limits are stored as keyed hashes for at most 2 days.
- Who receives it: Have I Been Pwned receives the address at each check. Our mail provider receives the address to deliver the code.

## Data broker removal you send yourself (mode A)

Letters to data brokers are written on your device and sent by you, from your own mail app. Cleon does not send them and does not read your mailbox. The list of your requests is stored in your vault, end-to-end encrypted. Soma Labs cannot read it.

## Managed data broker removal (mode B)

If you sign a mandate, Soma Labs acts as your authorized agent and sends deletion and opt-out requests to data brokers on your behalf.

- What we receive: your full name, a verified email address, your city, region and country, and any other identifiers you choose to add. This profile is encrypted on your device to our service key; we store it only in encrypted form and open it in memory to write each letter.
- What brokers receive: the letter, your name, the identifiers needed to find your record and the mandate (with its signature fingerprint). Brokers may contact you at the verified address to confirm the mandate.
- We also keep: the signed mandate, its text version and hash, its dates, your app version and a keyed hash of your network address, as evidence of your signature; and the status of each request.
- Why: to perform the mandate you gave us (GDPR art. 6(1)(b)) and to keep evidence of it (art. 6(1)(c) and (f)).
- How long: the encrypted profile is deleted 30 days after the mandate is revoked or ends. Request records without personal data (request id, kind, time) are kept 3 years as an audit trail.
- You can revoke the mandate in the app at any time. Pending requests stop at once.

## Over-sharing view

The over-sharing view lists which kinds of personal data (for example your postal address or passport number, never the values) Cleon filled into which sites through the browser extension. This record stays on your device, encrypted under your account key. It is never synced and never sent to Soma Labs. Turning off "Learn from my choices" erases it, and Travel Mode records nothing.

## Data broker catalog

The list of data brokers ships inside the app and is built from the California data broker registry, a public record. Cleon does not contact brokers' sites to build it.

## Your rights

You can access, correct or delete the data described here, and object to its processing, by writing to the privacy contact of Soma Labs (address to fill in: the policy page gives it). You can also complain to your data protection authority (in France, the CNIL).
