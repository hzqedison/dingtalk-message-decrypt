"""Core offline tests for NativeDecryptor identity and envelope rules."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from _native_decryptor_fixtures import FIXTURE_CIPHER, Provider, Runner, inner
from message_pipeline import resolve_batch
from native_decryptor import NativeDecryptor


class NativeDecryptorTests(unittest.TestCase):
    cipher = FIXTURE_CIPHER

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.provider = Provider()
        self.runner = Runner()
        self.resolver = NativeDecryptor(
            self.root / "tmpdec",
            self.runner,
            lambda: self.provider,
        )

    def tearDown(self):
        self.resolver.close()
        self.tmp.cleanup()

    def call(self, row=None):
        return self.resolver.resolve(row or {}, "cid1", "msg1", self.cipher)

    def test_key_failure_is_distinct_from_body_failure_without_exception_text(self):
        with patch.object(
            self.provider,
            "get_key_for_enterprise",
            side_effect=ValueError("secret fixture"),
        ):
            result = self.call({"oid": 7})
        self.assertEqual(result["failure_stage"], "key_lookup_or_unwrap")
        self.assertEqual(self.resolver.calls, 1)
        self.assertNotIn("secret fixture", json.dumps(result))

        with patch(
            "native_decryptor.decrypt_envelope",
            side_effect=ValueError("secret fixture"),
        ):
            result = self.call({"oid": 7})
        self.assertEqual(result["failure_stage"], "body_decryption_or_validation")
        self.assertNotIn("secret fixture", json.dumps(result))

    def test_invalid_envelope_never_selects_key_and_stage_survives_pipeline(self):
        self.runner.envelope = "not an envelope"
        source = self.root / "invalid-envelope.json"
        source.write_text(
            json.dumps(
                [
                    {
                        "conversationId": "cid1",
                        "messageId": "m",
                        "content": self.cipher,
                        "oid": 7,
                    }
                ]
            ),
            encoding="utf-8",
        )
        out = self.root / "invalid-output"
        resolve_batch([source], out, server="off", local_decryptor=self.resolver)
        row = json.loads((out / "unresolved.jsonl").read_text(encoding="utf-8").strip())
        self.assertEqual(row["local_failure_stage"], "envelope_validation")
        self.assertEqual(self.provider.selections, [])

    def test_group_metadata_and_decrypt_are_cached_at_correct_scopes(self):
        for _ in range(2):
            result = self.call()
            self.assertEqual(result["text"], "fixture decrypted body")
            self.assertEqual(result["identity_source"], "group_conversation_info_corp_id")
        self.assertEqual(self.resolver.metadata_calls, 1)
        self.assertEqual(self.resolver.calls, 2)
        self.assertEqual(self.provider.selections, [("dingGroup", 1, 1)] * 2)

    def test_message_oid_precedes_conversation_and_never_uses_current_account(self):
        result = self.call({"extension": {"oid": "7", "safety_priority": "0"}})
        self.assertEqual(result["enterprise"], "dingMessage")
        self.assertEqual(self.resolver.metadata_calls, 0)

    def test_top_level_oid_supported_and_conflict_rejected(self):
        self.assertEqual(self.call({"oid": 7})["enterprise"], "dingMessage")
        self.assertEqual(
            self.call({"oid": 8, "extension": {"oid": "7"}})["reason"],
            "conflicting_message_org_ids",
        )

    def test_explicit_corp_selects_enterprise_without_conversation_lookup(self):
        for row in (
            {"corpId": "dingExplicit"},
            {"extension": {"corpId": "dingExplicit"}},
        ):
            result = self.call(row)
            self.assertEqual(result["text"], "fixture decrypted body")
            self.assertEqual(result["enterprise"], "dingExplicit")
            self.assertEqual(result["identity_source"], "message_explicit_corp_id")
        self.assertEqual(self.resolver.metadata_calls, 0)
        self.assertEqual(self.provider.selections, [("dingExplicit", 1, 1)] * 2)

    def test_oid_and_explicit_corp_conflict_never_selects_key(self):
        for row in (
            {"oid": 7, "corpId": "dingOther"},
            {"extension": {"oid": "7", "corpId": "dingOther"}},
            {"oid": 7, "extension": {"corpId": "dingOther"}},
        ):
            self.assertEqual(
                self.call(row)["reason"],
                "message_org_enterprise_conflict",
            )
        self.assertEqual(self.resolver.metadata_calls, 0)
        self.assertEqual(self.resolver.calls, 0)
        self.assertEqual(self.provider.selections, [])

    def test_matching_oid_and_corp_retains_oid_identity_source(self):
        result = self.call({"oid": 7, "corpId": "dingMessage"})
        self.assertEqual(result["enterprise"], "dingMessage")
        self.assertEqual(result["identity_source"], "message_oid_to_client_enterprise")
        self.assertEqual(self.resolver.metadata_calls, 0)

    def test_conflicting_or_invalid_explicit_corp_never_selects_key(self):
        for row in (
            {"corpId": "dingOne", "extension": {"corpId": "dingTwo"}},
            {"corpId": None},
            {"corpId": ""},
            {"corpId": True},
        ):
            self.assertEqual(
                self.call(row)["reason"],
                "invalid_or_conflicting_message_enterprises",
            )
        self.assertEqual(self.provider.selections, [])

    def test_invalid_or_unknown_message_oid_does_not_downgrade_to_group(self):
        for oid in ("0", "-1", "not-number", "8", True):
            self.assertEqual(self.call({"extension": {"oid": oid}})["status"], "unresolved")
        self.assertEqual(self.resolver.calls, 0)
        self.assertEqual(self.resolver.metadata_calls, 0)

    def test_mismatched_cid_or_direct_without_oid_never_reads_key(self):
        for runner in (Runner(cid="another-cid"), Runner(single=True)):
            resolver = NativeDecryptor(
                self.root / "other",
                runner,
                lambda: self.provider,
            )
            self.assertEqual(
                resolver.resolve({}, "cid1", "m", self.cipher)["status"],
                "unresolved",
            )
            self.assertEqual(resolver.calls, 0)
        self.assertEqual(self.provider.selections, [])

    def test_wrong_layer_intermediate_and_missing_version_are_not_plaintext(self):
        self.assertEqual(
            self.call({"extension": {"safety_priority": "1"}})["status"],
            "unresolved",
        )
        self.runner.envelope = "1_1_abcdef"
        self.assertEqual(self.call()["status"], "unresolved")
        self.runner.envelope = inner(version=9)
        self.assertEqual(self.call()["status"], "unresolved")

    def test_limit_and_close(self):
        self.resolver.limit = 1
        self.call()
        self.assertEqual(self.call()["reason"], "local_decrypt_limit")
        self.resolver.close()
        self.assertTrue(self.provider.closed)


if __name__ == "__main__":
    unittest.main()
