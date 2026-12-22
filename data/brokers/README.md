# Data broker catalog

`brokers.json` is the source of the Cleon broker pack, the list of data brokers the privacy
suite can write to (spec `docs/superpowers/specs/2026-12-04-privacy-suite-design.md`, section 5).

## Provenance

- 587 records from the California data broker registry
  (https://cppa.ca.gov/data_broker_registry/registry.csv), a public record. The contact email
  there is the registrant's declared contact (`email_note`), not a confirmed deletion channel:
  the app shows the opt-out page first and says so when it offers the email.
- 6 records whose facts were read on the broker's own privacy page (`verification` =
  `vendor_page_read_<date>`, or `partial` when only part was confirmed), with that page in
  `source_urls`. 593 records in all.

Never added here:

- records from the Big Ass Data Broker Opt-Out List (CC BY-NC-SA) or any other list under a
  non-commercial licence; the builder refuses a row with `source_license`;
- records of `verification` `community_list_not_rechecked`;
- defunct brokers (a row with `status`);
- Optery, Privacy Rights Clearinghouse or eraser data (no licence to ship).

## Updating

```sh
python3 -I scripts/broker_pack.py import --research RESEARCH.json --out data/brokers/brokers.json
python3 -I scripts/broker_pack.py build --source data/brokers/brokers.json --version YYYYMMDDNN \
    --out build/broker-pack --bundle apple/PrivacyPack/cleon-brokers.json
python3 -I scripts/test_broker_pack.py
```

A signed pack for download needs its own hybrid key (never the site pack, icon pack or Sparkle
key), made with `pack_sign keygen`, then `pack_sign sign --kind broker` with that key in
`PACK_SIGNING_KEY` (see `core/onepass-core/examples/pack_sign.rs`). Until that key exists the app
uses only the bundled pack. Quarterly: re-read the registry, check every `optout_url`, rebuild.
