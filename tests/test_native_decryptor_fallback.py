"""Fallback, caching, and conversation identity tests for NativeDecryptor."""
import json
from pathlib import Path
import tempfile
import unittest

from _native_decryptor_fixtures import (
    FIXTURE_CIPHER,
    ConversationProvider,
    Provider,
    Runner,
)
from message_pipeline import Cache, resolve_batch
from native_decryptor import NativeDecryptor


class NativeDecryptorFallbackTests(unittest.TestCase):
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

    def test_policy_disabled_pipeline_uses_local_and_persists_only_plaintext(self):
        source = self.root / "source.json"
        out = self.root / "output"
        out.mkdir()
        rows = [
            {"conversationId": "cid1", "messageId": "m1", "content": self.cipher},
            {"conversationId": "cid1", "messageId": "m2", "content": self.cipher},
        ]
        source.write_text(json.dumps(rows), encoding="utf-8")

        cache = Cache(out / "resolution_cache.sqlite3", "fixture")
        cache.set_disabled("CRYPTO_DISABLED")
        cache.close()

        report = resolve_batch(
            [source],
            out,
            scope="fixture",
            runner=self.runner,
            local_decryptor=self.resolver,
        )
        self.assertEqual(report["counts"]["body_decrypted_local"], 2)
        self.assertEqual(report["local_crypto"]["safechat_calls"], 1)
        self.assertEqual(report["decrypt_calls"], 0)
        self.assertEqual(report["server_stop_reason"], "CRYPTO_DISABLED")

        second = resolve_batch([source], out, scope="fixture", server="off")
        self.assertEqual(second["counts"]["body_decrypted_local_cache"], 2)
        self.assertEqual(second["decrypt_calls"], 0)

        replay = [
            json.loads(line)
            for line in (out / "messages.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertTrue(
            all(
                row["source_resolution_status"] == "decrypted_local"
                and row["enterprise"] == "dingGroup"
                and row["key_version"] == 1
                and row["identity_source"] == "group_conversation_info_corp_id"
                for row in replay
            )
        )

    def test_conflicting_message_oid_variants_do_not_resolve(self):
        source = self.root / "conflict.json"
        source.write_text(
            json.dumps(
                [
                    {
                        "messageId": "m",
                        "conversationId": "cid1",
                        "content": self.cipher,
                        "extension": {"oid": oid},
                    }
                    for oid in ("7", "8")
                ]
            ),
            encoding="utf-8",
        )
        report = resolve_batch(
            [source],
            self.root / "conflict",
            server="off",
            local_decryptor=self.resolver,
        )
        self.assertEqual(report["counts"]["conflicting_messages"], 1)
        self.assertEqual(self.resolver.calls, 0)

    def test_identity_evidence_survives_contextual_cache(self):
        result = self.call({"oid": 7})
        evidence = {
            "conversation_id": "cid1",
            "org_id": 7,
            "source": "fixture_typed_metadata",
            "observed_at": "2026-10-18T00:00:00Z",
            "history_enterprise_stability_verified": False,
        }
        result["identity_evidence"] = evidence
        cache = Cache(self.root / "evidence.sqlite3", "fixture")
        try:
            cache.put_result("cid1", self.cipher, {"oid": "7"}, result)
            replay = cache.get_result("cid1", self.cipher, {"oid": "7"})
            self.assertEqual(replay["identity_evidence"], evidence)
        finally:
            cache.close()

    def test_native_conversation_consensus_selects_exact_org_and_preserves_evidence(self):
        self.runner.single = True
        identity = {
            "api_conversation_id": "cid1",
            "org_id": 7,
            "identity_source": "native_conversation_candidate_consensus",
            "historical_identity_proven": False,
            "evidence": {
                "same_object_double_read": True,
                "scan_completed": True,
            },
        }
        native = ConversationProvider({"cid1": identity})
        self.resolver.conversation_provider_factory = lambda: native
        for _ in range(2):
            result = self.call()
            self.assertEqual(result["enterprise"], "dingMessage")
            self.assertEqual(
                result["identity_source"],
                "native_conversation_candidate_consensus",
            )
            self.assertEqual(result["identity_evidence"]["native_evidence"], identity)
            self.assertFalse(
                result["identity_evidence"]["history_enterprise_stability_verified"]
            )
            self.assertFalse(
                result["identity_evidence"]["native_service_cache_selection_verified"]
            )
        self.assertEqual(self.resolver.metadata_calls, 1)
        self.assertEqual(native.calls, ["cid1"])
        self.assertEqual(self.provider.selections, [("dingMessage", 1, 1)] * 2)
        self.assertEqual(
            self.resolver.summary()["native_conversation_provider"],
            native.summary,
        )
        self.resolver.close()
        self.assertTrue(native.closed)

    def test_native_missing_candidate_does_not_select_key_or_repeat_lookup(self):
        self.runner.single = True
        native = ConversationProvider({})
        self.resolver.conversation_provider_factory = lambda: native
        for _ in range(3):
            self.assertEqual(self.call()["status"], "unresolved")
        self.assertEqual(native.calls, ["cid1"])
        self.assertEqual(self.resolver.metadata_calls, 1)
        self.assertEqual(self.resolver.calls, 0)
        self.assertEqual(self.provider.selections, [])

    def test_native_provider_initialization_failure_does_not_repeat_for_each_body_or_cid(self):
        for failure in (OSError, RuntimeError):
            with self.subTest(failure=failure):
                attempts = []

                def factory():
                    attempts.append(1)
                    raise failure("fixture failed initialization")

                runner = Runner(single=True)
                resolver = NativeDecryptor(
                    self.root / failure.__name__,
                    runner,
                    lambda: self.provider,
                    conversation_provider_factory=factory,
                )
                try:
                    for cid in ("cid1", "cid1", "cid2"):
                        runner.cid = cid
                        self.assertEqual(
                            resolver.resolve({}, cid, "m", self.cipher)["status"],
                            "unresolved",
                        )
                    self.assertEqual(len(attempts), 1)
                    self.assertEqual(resolver.metadata_calls, 2)
                    self.assertEqual(resolver.calls, 0)
                    self.assertEqual(
                        resolver.conversation_provider_error,
                        "native_conversation_provider_unavailable",
                    )
                finally:
                    resolver.close()
        self.assertEqual(self.provider.selections, [])

    def test_metadata_transport_failure_is_negative_cached_for_cid(self):
        calls = []

        def runner(command, **kwargs):
            if "conversation-info" in command:
                calls.append(command)
                raise OSError("fixture metadata failure")
            return self.runner(command, **kwargs)

        self.resolver.runner = runner
        for _ in range(3):
            self.assertEqual(self.call()["status"], "unresolved")
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            self.resolver.conversation_errors["cid1"],
            "conversation_metadata_unavailable",
        )
        self.assertEqual(self.provider.selections, [])

    def test_one_missing_org_mapping_does_not_disable_other_conversation(self):
        self.runner.single = True
        native = ConversationProvider(
            {
                "cid1": {"api_conversation_id": "cid1", "org_id": 8},
                "cid2": {"api_conversation_id": "cid2", "org_id": 7},
            }
        )
        self.resolver.conversation_provider_factory = lambda: native
        self.assertEqual(self.call()["status"], "unresolved")
        self.assertIsNone(self.resolver.conversation_provider_error)
        self.runner.cid = "cid2"
        result = self.resolver.resolve({}, "cid2", "m", self.cipher)
        self.assertEqual(result["status"], "decrypted_local")
        self.assertEqual(result["enterprise"], "dingMessage")
        self.assertEqual(self.provider.selections, [("dingMessage", 1, 1)])
        self.assertEqual(native.calls, ["cid1", "cid2"])


if __name__ == "__main__":
    unittest.main()
