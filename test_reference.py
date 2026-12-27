"""Unit tests verifying the reference policy fixture and ZeroExposureRelay contract."""
import copy
from itertools import permutations, product
import json
from pathlib import Path
import unittest

from relay_api import InMemoryVaultStore, Rejected, ZeroExposureRelay

HERE = Path(__file__).resolve().parent
POLICY_FILE = HERE / "examples" / "policy.example.json"

AGENT_NODES = ("tag:muse", "tag:worker", "tag:vault-relay")
PERSONAL = ("owner-pc", "iphone", "nas")
ROLES = (*AGENT_NODES, *PERSONAL)
OWNER = "owner@example.com"
IDENTITY = {
    "owner-pc": OWNER,
    "iphone": OWNER,
    "tag:muse": "tag:muse",
    "tag:worker": "tag:worker",
    "tag:vault-relay": "tag:vault-relay",
}
PORTS = ("tcp:22", "tcp:443", "tcp:445", "tcp:3389", "udp:443")
MATRIX = frozenset(
    (a, b, p)
    for a, b in permutations(ROLES, 2)
    for p in PORTS
    if a in AGENT_NODES or b in AGENT_NODES
)
EXPECTED_GRANTS = frozenset(
    {
        ("tag:muse", "tag:worker", "tcp:22"),
        ("tag:muse", "tag:vault-relay", "tcp:443"),
        ("owner-pc", "tag:worker", "tcp:22"),
        ("owner-pc", "tag:vault-relay", "tcp:443"),
    }
)


def unique_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out


class PolicyExampleTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(
            POLICY_FILE.read_text(encoding="utf-8"), object_pairs_hook=unique_keys
        )

    def test_acls_empty_and_rfc5737_hosts_only(self):
        self.assertEqual(self.doc["acls"], [])
        self.assertEqual(
            self.doc["hosts"],
            {"owner-pc": "192.0.2.10", "iphone": "192.0.2.20", "nas": "192.0.2.40"},
        )

    def test_grants_match_least_privilege_and_120_test_assertions(self):
        allowed = set()
        for g in self.doc["grants"]:
            for edge in product(g["src"], g["dst"], g["ip"]):
                allowed.add(edge)
        self.assertEqual(allowed, EXPECTED_GRANTS)

        tested = {}
        for block in self.doc["tests"]:
            for outcome in ("accept", "deny"):
                for target in block.get(outcome, []):
                    dst, _, port = target.rpartition(":")
                    edge = (block["src"], dst, f"{block['proto']}:{port}")
                    self.assertIn(edge, MATRIX)
                    self.assertNotIn(edge, tested)
                    tested[edge] = outcome == "accept"
        self.assertEqual(len(tested), 120)
        self.assertEqual(tested, {e: e in EXPECTED_GRANTS for e in MATRIX})

    def test_ssh_uses_user_or_tag_in_src_not_host_alias(self):
        hosts_and_ips = set(self.doc["hosts"]) | set(self.doc["hosts"].values())
        for rule in self.doc["ssh"]:
            for src in rule["src"]:
                self.assertNotIn(src, hosts_and_ips)
        # owner-pc gets TCP 22 + owner SSH; iphone shares owner@example.com but is blocked at TCP 22
        ssh_allowed = {
            (s, d, u)
            for r in self.doc["ssh"]
            for s, d, u in product(r["src"], r["dst"], r["users"])
        }
        pc_login = ("owner-pc", "tag:worker", "tcp:22") in EXPECTED_GRANTS and (
            IDENTITY["owner-pc"],
            "tag:worker",
            "owner",
        ) in ssh_allowed
        phone_login = ("iphone", "tag:worker", "tcp:22") in EXPECTED_GRANTS and (
            IDENTITY["iphone"],
            "tag:worker",
            "owner",
        ) in ssh_allowed
        self.assertTrue(pc_login)
        self.assertFalse(phone_login)

    def test_ssh_tests_cover_all_six_identity_and_user_assertions(self):
        ssh_allowed = {
            (s, d, u)
            for r in self.doc["ssh"]
            for s, d, u in product(r["src"], r["dst"], r["users"])
        }
        tested_ssh = {}
        for entry in self.doc["sshTests"]:
            principal = IDENTITY.get(entry["src"], entry["src"])
            self.assertEqual(entry["dst"], ["tag:worker"])
            for outcome in ("accept", "deny"):
                for login in entry.get(outcome, []):
                    key = (principal, "tag:worker", login)
                    self.assertNotIn(key, tested_ssh)
                    tested_ssh[key] = outcome == "accept"
        expected_space = set(
            product(("tag:muse", OWNER), ("tag:worker",), ("builder", "owner", "root"))
        )
        self.assertEqual(set(tested_ssh), expected_space)
        self.assertEqual(tested_ssh, {k: k in ssh_allowed for k in expected_space})


class ZeroExposureRelayTests(unittest.TestCase):
    def test_server_generates_secret_in_store_without_exposing_it_in_response(self):
        store = InMemoryVaultStore()
        api = ZeroExposureRelay(store=store, allow_rotate=False)
        req = {"action": "create", "item": "staging-login", "request_id": "req-001"}
        res = api.handle("tag:muse", req)
        self.assertEqual(
            res,
            {"item": "staging-login", "item_id": "op_ai_staging_login", "version": 1},
        )
        stored_id, stored_ver, stored_secret = store._records["staging-login"]
        self.assertEqual((stored_id, stored_ver), ("op_ai_staging_login", 1))
        self.assertGreaterEqual(len(stored_secret), 32)
        self.assertNotIn(stored_secret, json.dumps(res))

    def test_exists_returns_two_fields_before_and_after_create(self):
        api = ZeroExposureRelay(allow_rotate=False)
        self.assertEqual(
            api.handle("tag:muse", {"action": "exists", "item": "staging-login"}),
            {"item": "staging-login", "exists": False},
        )
        api.handle(
            "tag:muse",
            {"action": "create", "item": "staging-login", "request_id": "req-001"},
        )
        self.assertEqual(
            api.handle("tag:muse", {"action": "exists", "item": "staging-login"}),
            {"item": "staging-login", "exists": True},
        )

    def test_idempotent_retry_does_not_regenerate_or_clobber_secret(self):
        store = InMemoryVaultStore()
        api = ZeroExposureRelay(store=store, allow_rotate=False)
        req = {"action": "create", "item": "staging-login", "request_id": "req-001"}
        res1 = api.handle("tag:muse", req)
        _, _, secret_before = store._records["staging-login"]
        res2 = api.handle("tag:muse", copy.deepcopy(req))
        _, _, secret_after = store._records["staging-login"]
        self.assertEqual(res1, res2)
        self.assertEqual(secret_before, secret_after)

    def test_read_is_unconditionally_rejected(self):
        api = ZeroExposureRelay(allow_rotate=True)
        api.handle(
            "tag:muse",
            {"action": "create", "item": "staging-login", "request_id": "req-001"},
        )
        with self.assertRaises(Rejected):
            api.handle("tag:muse", {"action": "read", "item": "staging-login"})

    def test_create_only_blocks_rotate_while_allow_rotate_updates_version_and_secret(self):
        strict = ZeroExposureRelay(allow_rotate=False)
        strict.handle(
            "tag:muse", {"action": "create", "item": "sandbox-api", "request_id": "r1"}
        )
        with self.assertRaises(Rejected):
            strict.handle(
                "tag:muse",
                {"action": "rotate", "item": "sandbox-api", "request_id": "r2"},
            )

        store = InMemoryVaultStore()
        rotatable = ZeroExposureRelay(store=store, allow_rotate=True)
        rotatable.handle(
            "tag:muse", {"action": "create", "item": "sandbox-api", "request_id": "r1"}
        )
        _, _, first_secret = store._records["sandbox-api"]
        res2 = rotatable.handle(
            "tag:muse", {"action": "rotate", "item": "sandbox-api", "request_id": "r2"}
        )
        _, _, second_secret = store._records["sandbox-api"]
        self.assertEqual(res2["version"], 2)
        self.assertNotEqual(first_secret, second_secret)
        self.assertNotIn(second_secret, json.dumps(res2))

    def test_request_id_reuse_and_forbidden_client_fields_rejected(self):
        api = ZeroExposureRelay(allow_rotate=True)
        api.handle(
            "tag:muse", {"action": "create", "item": "staging-login", "request_id": "id1"}
        )
        with self.assertRaises(Rejected):
            api.handle(
                "tag:muse",
                {"action": "rotate", "item": "staging-login", "request_id": "id1"},
            )
        for bad_field in ("password", "secret", "token", "value", "caller", "client"):
            with self.assertRaises(Rejected):
                api.handle(
                    "tag:muse",
                    {
                        "action": "create",
                        "item": "sandbox-api",
                        "request_id": "id2",
                        bad_field: "injected",
                    },
                )
        with self.assertRaises(Rejected):
            api.handle("untrusted-peer", {"action": "exists", "item": "staging-login"})


if __name__ == "__main__":
    unittest.main()
