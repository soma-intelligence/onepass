#!/usr/bin/env python3
"""Tests of scripts/broker_pack.py.

Run: python3 -I scripts/test_broker_pack.py   (the signing test needs OpenSSL 3 or later on
PATH, or OPENSSL=/path/to/openssl). Signing uses the RFC 8032 test key, never a real one.
"""

import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import appcast  # noqa: E402
import broker_pack  # noqa: E402

# RFC 8032, section 7.1, TEST 1.
RFC_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")


def has_openssl():
    try:
        appcast.openssl()
        return True
    except appcast.AppcastError:
        return False


def row(**over):
    r = {
        "id": "acme-com",
        "name": "Acme Data Inc.",
        "domain": "acme.com",
        "regions": ["US"],
        "category": "marketing",
        "optout_method": "email_and_form",
        "optout_email": "Privacy@Acme.com",
        "optout_url": "https://acme.com/optout",
        "requires_id_document": None,
        "captcha_known": None,
        "legal_basis": ["CCPA", "DELETE_ACT"],
        "registries": ["CA"],
        "drop_covered": True,
        "verification": "ca_registry_self_reported",
        "email_note": "registry primary contact, not a confirmed deletion channel",
        "source_urls": ["https://cppa.ca.gov/data_broker_registry/registry.csv"],
    }
    r.update(over)
    return r


class ImportTests(unittest.TestCase):
    def test_drops_non_commercial_and_unchecked_and_defunct_rows(self):
        rows = [
            row(id="keep"),
            row(id="badbool", source_license="CC BY-NC-SA (BADBOOL)"),
            row(id="community", verification="community_list_not_rechecked"),
            row(id="gone", status="defunct_2024-09-30"),
            row(id="cites", source_urls=["https://github.com/yaelwrites/Big-Ass-Data-Broker-Opt-Out-List"]),
        ]
        kept, dropped = broker_pack.import_rows(rows)
        self.assertEqual([r["id"] for r in kept], ["keep"])
        self.assertEqual(sorted(d["id"] for d in dropped), ["badbool", "cites", "community", "gone"])

    def test_keeps_only_source_fields(self):
        kept, _ = broker_pack.import_rows([row(has_public_search=True, aliases=["x"])])
        self.assertNotIn("has_public_search", kept[0])
        self.assertNotIn("aliases", kept[0])


class BuildTests(unittest.TestCase):
    def test_maps_fields(self):
        pack, skipped = broker_pack.build_pack([row()], 2026120401)
        self.assertEqual(skipped, [])
        b = pack["brokers"][0]
        self.assertEqual(b["email"], "privacy@acme.com")
        self.assertEqual(b["url"], "https://acme.com/optout")
        self.assertEqual(b["method"], "email_and_form")
        self.assertEqual(b["laws"], ["CCPA", "DELETE_ACT"])
        self.assertTrue(b["drop"])
        self.assertTrue(b["email_is_registry_contact"])
        self.assertFalse(b["requires_id"])
        self.assertFalse(b["captcha"])
        self.assertEqual(b["sources"], ["https://cppa.ca.gov/data_broker_registry/registry.csv"])

    def test_refuses_a_row_that_may_not_ship(self):
        with self.assertRaises(broker_pack.BrokerPackError):
            broker_pack.build_pack([row(source_license="CC BY-NC-SA")], 1)
        with self.assertRaises(broker_pack.BrokerPackError):
            broker_pack.build_pack([row(verification="community_list_not_rechecked")], 1)

    def test_http_url_is_dropped_and_method_follows(self):
        pack, _ = broker_pack.build_pack([row(optout_url="http://acme.com/optout")], 1)
        b = pack["brokers"][0]
        self.assertIsNone(b["url"])
        self.assertEqual(b["method"], "email")

    def test_row_without_contact_is_skipped(self):
        pack, skipped = broker_pack.build_pack([row(optout_email=None, optout_url=None, optout_method=None)], 1)
        self.assertEqual(pack["brokers"], [])
        self.assertEqual(skipped[0]["reason"], "no way to reach the broker")

    def test_mail_only_broker_is_kept(self):
        pack, _ = broker_pack.build_pack([row(optout_method="mail", optout_email=None, optout_url=None)], 1)
        self.assertEqual(pack["brokers"][0]["method"], "mail")

    def test_bad_id_region_and_duplicate_are_skipped(self):
        pack, skipped = broker_pack.build_pack(
            [row(id="Bad Id"), row(id="eu-only", regions=["FR"]), row(), row()], 1)
        self.assertEqual([b["id"] for b in pack["brokers"]], ["acme-com"])
        self.assertEqual(sorted(s["reason"] for s in skipped), ["bad id", "bad regions", "duplicate id"])

    def test_vendor_email_is_not_registry_contact(self):
        pack, _ = broker_pack.build_pack([row(email_note=None)], 1)
        self.assertFalse(pack["brokers"][0]["email_is_registry_contact"])

    def test_pack_bytes_are_compact_sorted_and_checked(self):
        pack, _ = broker_pack.build_pack([row(id="b-co"), row(id="a-co")], 7)
        data = broker_pack.pack_bytes(pack)
        self.assertTrue(data.startswith(b'{"brokers":[{"captcha"'))
        self.assertEqual([b["id"] for b in broker_pack.check_pack(data)["brokers"]], ["a-co", "b-co"])

    def test_check_pack_refuses_a_non_commercial_marker(self):
        pack, _ = broker_pack.build_pack([row()], 1)
        pack["brokers"][0]["name"] = "Big-Ass-Data-Broker copy"
        with self.assertRaises(broker_pack.BrokerPackError):
            broker_pack.check_pack(broker_pack.pack_bytes(pack))


class CommittedSourceTests(unittest.TestCase):
    def test_committed_source_ships_only_allowed_rows(self):
        path = ROOT / "data" / "brokers" / "brokers.json"
        rows = json.loads(path.read_text())
        for r in rows:
            self.assertIsNone(broker_pack.shippable_problem(r), r.get("id"))
        pack, _ = broker_pack.build_pack(rows, 1)
        self.assertGreater(len(pack["brokers"]), 500)

    def test_bundled_pack_matches_the_source(self):
        bundled = ROOT / "apple" / "PrivacyPack" / "cleon-brokers.json"
        pack = broker_pack.check_pack(bundled.read_bytes())
        rows = json.loads((ROOT / "data" / "brokers" / "brokers.json").read_text())
        rebuilt, _ = broker_pack.build_pack(rows, pack["version"])
        self.assertEqual(broker_pack.pack_bytes(rebuilt), bundled.read_bytes())


@unittest.skipUnless(has_openssl(), "OpenSSL 3 is not available")
class SigningTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.source = self.dir / "source.json"
        self.source.write_text(json.dumps([row(), row(id="other-com", domain="other.com")]))
        self.env = dict(os.environ)
        os.environ["BROKER_PACK_ED_PRIVATE_KEY"] = base64.b64encode(RFC_SEED).decode()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.env)
        shutil.rmtree(self.dir)

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = broker_pack.main(list(args))
        return code, out.getvalue()

    def test_build_sign_verify(self):
        out = self.dir / "out"
        bundle = self.dir / "bundle" / "cleon-brokers.json"
        code, _ = self.run_cli("build", "--source", str(self.source), "--version", "2026120401",
                               "--out", str(out), "--bundle", str(bundle))
        self.assertEqual(code, 0)
        pack = out / "cleon-brokers-2026120401.json"
        manifest = out / "broker-pack-manifest.json"
        self.assertEqual(bundle.read_bytes(), pack.read_bytes())
        m = json.loads(manifest.read_text())
        self.assertEqual(m["pack"]["sha256"], hashlib.sha256(pack.read_bytes()).hexdigest())
        self.assertEqual(m["brokers"], 2)
        self.assertEqual(self.run_cli("sign", "--manifest", str(manifest))[0], 0)
        public = base64.b64encode(RFC_PUBLIC).decode()
        code, text = self.run_cli("verify", "--manifest", str(manifest), "--pack", str(pack), "--public-key", public)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.run_cli("public-key")[1].strip(), public)
        pack.write_bytes(pack.read_bytes().replace(b"Acme", b"Acmf"))
        code, _ = self.run_cli("verify", "--manifest", str(manifest), "--pack", str(pack), "--public-key", public)
        self.assertEqual(code, 1)

    def test_sign_needs_the_key(self):
        del os.environ["BROKER_PACK_ED_PRIVATE_KEY"]
        manifest = self.dir / "m.json"
        manifest.write_text("{}")
        self.assertEqual(self.run_cli("sign", "--manifest", str(manifest))[0], 1)


if __name__ == "__main__":
    unittest.main()
