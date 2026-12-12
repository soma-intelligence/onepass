# How Cleon checks your email addresses against public breaches

The Privacy page (Watchtower > Privacy, Cleon Pro) can tell you which public data breaches an email address of your vault appeared in. The data comes from [Have I Been Pwned](https://haveibeenpwned.com) (HIBP), asked through a Soma server so the HIBP API key never ships in the app.

This check is separate from the leaked password check of Watchtower, which sends only 5 characters of a password hash and never an address (see [How Cleon checks for breached and weak passwords](breached-password-check.md)).

## What leaves the device, and when

- Cleon lists the addresses it finds in your vault (the email field of logins and identities, usernames that are addresses, Hide My Email relays). That list stays on the device.
- Nothing is sent until you pick one address and tap Verify. Then only that address goes to the Soma privacy server, in a request signed with a key derived from your account key.
- The server emails a 6-digit code to the address. The code proves you own it: Cleon never checks an address you cannot read mail for. Codes expire after 10 minutes and allow 5 attempts.
- Once verified, the server asks HIBP about that address and returns the list of breaches. Results are cached on the server for 24 hours.

## What the server keeps

- The address as a keyed hash (HMAC-SHA256) for lookup, plus a copy encrypted with AES-256-GCM, needed to ask HIBP again. Never in clear.
- The names of the breaches found and the time of the last check, so a new breach can be shown as new.
- Your client's public key. No account name, no vault data.
- Server logs hold a route label, the status, the latency and a request id. Never the address.
- Limits: 5 addresses per account, 10 lookups a day, 5 codes an hour per account and per network address (stored as a keyed hash).

"Forget this address" on the result screen deletes the address and its cached result from the server.

## What you see

Each breach shows its name, date, the kinds of data exposed and a severity: high when passwords leaked, medium for other credentials or financial data, low for spam lists and fabricated breaches. When the breached site matches a login in your vault, Cleon points to that item and suggests changing its password. The wording is neutral: the address "appeared in" a breach.

HIBP does not return sensitive breaches through its API. To see those, sign in on haveibeenpwned.com directly.

Data from Have I Been Pwned, licensed under CC BY 4.0.

## Self-hosted servers

The privacy function is optional. A server without an HIBP key answers `hibp: false` on `/v1/config`, and the app shows "not available on this server".

## Related

- [How Cleon checks for breached and weak passwords](breached-password-check.md)
- [Remove your data from data brokers](data-broker-removal.md)
- [README](../../README.md)
