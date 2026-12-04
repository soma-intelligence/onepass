#!/usr/bin/env python3
"""Cleon broker pack: the data brokers the privacy suite can write to, and how to reach them.

    broker_pack.py import --research FILE --out FILE
        Reads a research dataset (a JSON list of broker records, untrusted data) and writes the
        committed source (data/brokers/brokers.json): only rows that may ship. Drops every row
        with `source_license` (BADBOOL, CC BY-NC-SA), with `verification` of
        `community_list_not_rechecked`, or with a `status` (defunct, merged).
    broker_pack.py build --source FILE --version N --out DIR [--bundle FILE]
        Writes DIR/cleon-brokers-<N>.json (the pack) and DIR/broker-pack-manifest.json
        (format, version, date, file, size, SHA-256, count). With --bundle, also copies the
        pack to FILE (apple/PrivacyPack/cleon-brokers.json). A source row that may not ship
        fails the build; a row that breaks a format rule is left out and listed.
    broker_pack.py sign --manifest FILE
        Writes FILE.sig: the Ed25519 signature (base64) of the manifest's exact bytes, then a
        newline, with the key in BROKER_PACK_ED_PRIVATE_KEY (a 32-byte seed, base64). Its own
        key: never the site pack, icon pack or Sparkle key.
    broker_pack.py verify --manifest FILE --pack FILE --public-key B64
        Checks the signature, the pack's size, hash and version, and every broker.
    broker_pack.py public-key
        Prints the public key of BROKER_PACK_ED_PRIVATE_KEY.

Pack format 1: compact JSON, sorted keys, at most 4 MiB and 5,000 brokers. The rules match
core/onepass-core/src/privacy/brokers.rs, which checks them again at load.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import appcast  # noqa: E402

FORMAT = 1
MAX_PACK_BYTES = 4 * 1024 * 1024
MAX_BROKERS = 5000
MAX_URL_BYTES = 2048
MAX_NAME_CHARS = 200

REGIONS = ("US", "EU", "UK")
CATEGORIES = ("people_search", "marketing", "risk", "other")
METHODS = ("email", "web_form", "email_and_form", "mail")
ID = re.compile(r"[a-z0-9-]{1,80}")
LABEL = re.compile(r"[a-z0-9-]{1,63}")
EMAIL = re.compile(r"[^@\s\"<>()\[\],;:\\]{1,64}@[a-z0-9.-]+\.[a-z0-9-]+")
NOT_SHIPPABLE_VERIFICATION = "community_list_not_rechecked"
REGISTRY_NOTE = "registry primary contact"

# The fields of a committed source row, as `import` keeps them.
SOURCE_FIELDS = (
    "id", "name", "domain", "regions", "category", "optout_method", "optout_email", "optout_url",
    "requires_id_document", "captcha_known", "legal_basis", "registries", "drop_covered",
    "ca_broker_id", "verification", "email_note", "source_urls", "postal",
)


class BrokerPackError(Exception):
    pass


def shippable_problem(row):
    """Why a source row may not ship, or None."""
    if not isinstance(row, dict):
        return "not an object"
    if row.get("source_license"):
        return "carries source_license (non-commercial source)"
    if row.get("verification") == NOT_SHIPPABLE_VERIFICATION:
        return "verification is community_list_not_rechecked"
    if row.get("status"):
        return f"status {row.get('status')}"
    for url in row.get("source_urls") or []:
        if "Big-Ass-Data-Broker" in str(url) or "badbool" in str(url).lower():
            return "cites a non-commercial source"
    return None


def import_rows(rows):
    """The rows of a research dataset that may ship, with only the source fields."""
    if not isinstance(rows, list):
        raise BrokerPackError("the research dataset is not a list")
    kept, dropped = [], []
    for row in rows:
        reason = shippable_problem(row)
        if reason:
            dropped.append({"id": str(row.get("id") if isinstance(row, dict) else ""), "reason": reason})
            continue
        kept.append({k: row[k] for k in SOURCE_FIELDS if k in row})
    kept.sort(key=lambda r: str(r.get("id")))
    return kept, dropped


def _domain_ok(d):
    labels = d.split(".")
    return (len(d) <= 253 and len(labels) >= 2 and all(LABEL.fullmatch(lb) for lb in labels)
            and not any(lb.startswith("-") or lb.endswith("-") for lb in labels))


def _url_ok(u):
    return (isinstance(u, str) and u.startswith("https://") and len(u) > len("https://")
            and len(u.encode()) <= MAX_URL_BYTES and all(0x21 <= ord(c) <= 0x7e for c in u))


def _text_ok(s):
    return (isinstance(s, str) and s.strip() != "" and len(s) <= MAX_NAME_CHARS
            and not any(ord(c) < 0x20 or ord(c) == 0x7f for c in s))


def _email(v):
    if not isinstance(v, str):
        return None
    e = v.strip().lower()
    return e if len(e) <= 254 and EMAIL.fullmatch(e) else None


def pack_broker(row):
    """A pack entry of a source row, or (None, reason)."""
    reason = shippable_problem(row)
    if reason:
        raise BrokerPackError(f"{row.get('id') if isinstance(row, dict) else row}: may not ship: {reason}")
    bid = row.get("id")
    if not isinstance(bid, str) or not ID.fullmatch(bid):
        return None, "bad id"
    if not _text_ok(row.get("name")):
        return None, "bad name"
    domain = row.get("domain")
    if domain is not None:
        domain = str(domain).strip().lower()
        if not _domain_ok(domain):
            return None, "bad domain"
    raw_regions = row.get("regions")
    if not isinstance(raw_regions, list) or not raw_regions or any(r not in REGIONS for r in raw_regions):
        return None, "bad regions"
    regions = sorted(set(raw_regions), key=REGIONS.index)
    category = row.get("category")
    if category not in CATEGORIES:
        return None, "bad category"
    email = _email(row.get("optout_email"))
    url = row.get("optout_url") if _url_ok(row.get("optout_url")) else None
    method = row.get("optout_method")
    if method == "email_and_form":
        method = "email_and_form" if email and url else ("email" if email else ("web_form" if url else None))
    elif method == "email":
        method = "email" if email else ("web_form" if url else None)
    elif method == "web_form":
        method = "web_form" if url else ("email" if email else None)
    elif method == "mail":
        method = "mail"
    else:
        method = "email_and_form" if email and url else ("email" if email else ("web_form" if url else None))
    if method is None:
        return None, "no way to reach the broker"
    laws = [str(x) for x in (row.get("legal_basis") or []) if isinstance(x, str)]
    sources = [u for u in (row.get("source_urls") or []) if _url_ok(u)]
    note = row.get("email_note") or ""
    entry = {
        "id": bid,
        "name": row["name"].strip(),
        "domain": domain,
        "regions": regions,
        "category": category,
        "method": method,
        "email": email,
        "url": url,
        "laws": laws,
        "drop": row.get("drop_covered") is True,
        "email_is_registry_contact": email is not None and REGISTRY_NOTE in note,
        "requires_id": row.get("requires_id_document") is True,
        "captcha": row.get("captcha_known") is True,
        "sources": sources,
    }
    return entry, None


def build_pack(rows, version):
    if not isinstance(rows, list):
        raise BrokerPackError("the source is not a list")
    if not isinstance(version, int) or version <= 0:
        raise BrokerPackError("the version must be a positive integer")
    brokers, skipped, seen = [], [], set()
    for row in rows:
        entry, reason = pack_broker(row)
        if entry is None:
            skipped.append({"id": str(row.get("id")), "reason": reason})
            continue
        if entry["id"] in seen:
            skipped.append({"id": entry["id"], "reason": "duplicate id"})
            continue
        seen.add(entry["id"])
        brokers.append(entry)
    brokers.sort(key=lambda b: b["id"])
    if len(brokers) > MAX_BROKERS:
        raise BrokerPackError(f"{len(brokers)} brokers, at most {MAX_BROKERS}")
    return {"format": FORMAT, "version": version, "brokers": brokers}, skipped


def pack_bytes(pack):
    data = json.dumps(pack, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(data) > MAX_PACK_BYTES:
        raise BrokerPackError(f"the pack is {len(data)} bytes, at most {MAX_PACK_BYTES}")
    return data


def check_pack(data):
    """Parses pack bytes and re-checks every broker; returns the pack."""
    if len(data) > MAX_PACK_BYTES:
        raise BrokerPackError("the pack is too large")
    try:
        pack = json.loads(data)
    except ValueError:
        raise BrokerPackError("the pack is not JSON") from None
    if not isinstance(pack, dict) or pack.get("format") != FORMAT or not isinstance(pack.get("brokers"), list):
        raise BrokerPackError("the pack is not format 1")
    if not isinstance(pack.get("version"), int):
        raise BrokerPackError("the pack has no version")
    if len(pack["brokers"]) > MAX_BROKERS:
        raise BrokerPackError("the pack has too many brokers")
    text = data.decode("utf-8")
    if "source_license" in text or "Big-Ass-Data-Broker" in text:
        raise BrokerPackError("the pack carries a non-commercial source")
    for b in pack["brokers"]:
        if not isinstance(b, dict) or not ID.fullmatch(str(b.get("id"))) or not _text_ok(b.get("name")):
            raise BrokerPackError(f"bad broker: {b.get('id') if isinstance(b, dict) else b}")
        if b.get("method") not in METHODS or b.get("category") not in CATEGORIES:
            raise BrokerPackError(f"{b['id']}: bad method or category")
        if b.get("url") is not None and not _url_ok(b["url"]):
            raise BrokerPackError(f"{b['id']}: bad url")
        if b.get("email") is not None and _email(b["email"]) != b["email"]:
            raise BrokerPackError(f"{b['id']}: bad email")
        if b.get("email") is None and b.get("url") is None and b["method"] != "mail":
            raise BrokerPackError(f"{b['id']}: no way to reach the broker")
    return pack


def build(args):
    rows = json.loads(Path(args.source).read_text())
    pack, skipped = build_pack(rows, args.version)
    data = pack_bytes(pack)
    check_pack(data)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    name = f"cleon-brokers-{args.version}.json"
    (out / name).write_bytes(data)
    manifest = {
        "format": FORMAT,
        "version": args.version,
        "created": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
        "pack": {"file": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
        "brokers": len(pack["brokers"]),
    }
    (out / "broker-pack-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    if args.bundle:
        Path(args.bundle).parent.mkdir(parents=True, exist_ok=True)
        Path(args.bundle).write_bytes(data)
    print(f"{len(pack['brokers'])} brokers, {len(skipped)} skipped, {len(data)} bytes -> {out / name}")
    for s in skipped:
        print(f"  skipped {s['id']}: {s['reason']}")
    return 0


def seed_from_environment():
    value = os.environ.get("BROKER_PACK_ED_PRIVATE_KEY")
    if not value:
        raise BrokerPackError("BROKER_PACK_ED_PRIVATE_KEY is not set")
    try:
        return appcast.load_seed(value)
    except appcast.AppcastError as error:
        raise BrokerPackError(str(error)) from None


def verify_files(manifest_path, pack_path, public_b64):
    manifest_bytes = Path(manifest_path).read_bytes()
    signature = base64.b64decode(Path(str(manifest_path) + ".sig").read_text().strip(), validate=True)
    public = base64.b64decode(public_b64, validate=True)
    if not appcast.verify(public, manifest_bytes, signature):
        raise BrokerPackError("the manifest signature does not verify")
    manifest = json.loads(manifest_bytes)
    data = Path(pack_path).read_bytes()
    if len(data) != manifest["pack"]["size"] or hashlib.sha256(data).hexdigest() != manifest["pack"]["sha256"]:
        raise BrokerPackError("the pack does not match the manifest")
    pack = check_pack(data)
    if pack.get("version") != manifest["version"]:
        raise BrokerPackError("the pack's version is not the manifest's")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    i = sub.add_parser("import")
    i.add_argument("--research", required=True)
    i.add_argument("--out", required=True)
    b = sub.add_parser("build")
    b.add_argument("--source", required=True)
    b.add_argument("--version", required=True, type=int)
    b.add_argument("--out", required=True)
    b.add_argument("--bundle")
    s = sub.add_parser("sign")
    s.add_argument("--manifest", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--manifest", required=True)
    v.add_argument("--pack", required=True)
    v.add_argument("--public-key", required=True)
    sub.add_parser("public-key")
    args = parser.parse_args(argv)
    try:
        if args.command == "import":
            kept, dropped = import_rows(json.loads(Path(args.research).read_text()))
            Path(args.out).write_text(json.dumps(kept, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
            print(f"{len(kept)} rows kept, {len(dropped)} dropped -> {args.out}")
            return 0
        if args.command == "build":
            return build(args)
        if args.command == "sign":
            signature = appcast.sign(seed_from_environment(), Path(args.manifest).read_bytes())
            Path(args.manifest + ".sig").write_text(base64.b64encode(signature).decode() + "\n")
            return 0
        if args.command == "verify":
            manifest = verify_files(args.manifest, args.pack, args.public_key)
            print(f"ok: version {manifest['version']}, {manifest['brokers']} brokers")
            return 0
        if args.command == "public-key":
            print(base64.b64encode(appcast.public_key(seed_from_environment())).decode())
            return 0
    except (BrokerPackError, appcast.AppcastError, OSError, ValueError, KeyError) as error:
        print(f"broker_pack: {error}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
