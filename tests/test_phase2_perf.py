import base64
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import batch_cli
import dws_fetch
import message_pipeline
from native_decryptor import NativeDecryptor
from read_policy import ReadPolicyStore, CONFIDENTIAL_GROUP_DENIAL


class _ThreadTrackingProvider:
    dll_sha256 = "fixture-build"
    key = bytes(range(16))

    def __init__(self):
        self.main_thread = threading.get_ident()
        self.threads = set()
        self.selections = []

    def resolve_enterprise(self, org):
        self.threads.add(threading.get_ident())
        return "dingMessage"

    def get_key_for_enterprise(self, corp, version, kind):
        self.threads.add(threading.get_ident())
        self.selections.append((corp, version, kind))
        return self.key

    def close(self):
        pass


def _make_inner(text="concurrent decrypted plaintext", version=1):
    from Crypto.Cipher import AES

    value = text.encode("utf-8")
    pad = 16 - len(value) % 16
    iv = bytes(range(16, 32))
    encrypted = AES.new(_ThreadTrackingProvider.key, AES.MODE_CBC, iv=iv).encrypt(value + bytes([pad]) * pad)
    return f"1_{version}_" + (iv + encrypted).hex()


class Phase2PerformanceTests(unittest.TestCase):
    def test_concurrent_fetch_with_workers_and_policy_store_is_thread_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy_path = root / "policy.sqlite3"
            with ReadPolicyStore(policy_path, "acct-1") as store:
                store.remember("c_denied", CONFIDENTIAL_GROUP_DENIAL)

            cids = ["c1", "c2", "c3", "c4", "c_denied"]
            calls = []
            lock = threading.Lock()

            def runner(cmd, timeout=120, cwd=None):
                with lock:
                    calls.append(cmd)
                cid = cmd[cmd.index("--conversation-id") + 1]
                return 0, json.dumps({
                    "messages": [{
                        "messageId": f"m_{cid}",
                        "conversationId": cid,
                        "createTime": "2026-12-12 10:00:00",
                        "text": f"msg from {cid}",
                    }],
                    "hasMore": False,
                }), ""

            with ReadPolicyStore(policy_path, "acct-1") as store:
                snap_path, report = dws_fetch.fetch_snapshot(
                    root / "fetch",
                    "2026-12-12 00:00:00",
                    "2026-12-12 23:59:59",
                    conversation_ids=cids,
                    runner=runner,
                    policy_store=store,
                    workers=4,
                )

            self.assertEqual(report["policy_cached_skips"], 1)
            self.assertEqual(report["message_count"], 4)
            snap = json.loads(snap_path.read_text(encoding="utf-8"))
            self.assertEqual(len(snap["messages"]), 4)
            self.assertEqual(len(calls), 4)

    def test_shared_cache_db_reuses_decrypted_results_across_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shared_db = root / "shared" / "resolution_cache.sqlite3"
            snap1 = root / "snap1.json"
            cipher = base64.b64encode(b"cipher-shared").decode() + "||2||1||128"
            snap1.write_text(json.dumps({
                "messages": [{
                    "conversationId": "cid_grp",
                    "messageId": "m1",
                    "createTime": "2026-12-12 09:00:00",
                    "text": "[加密消息，无法解码]",
                    "content": cipher,
                    "extension": {"oid": "7"},
                }]
            }), encoding="utf-8")

            provider = _ThreadTrackingProvider()
            inner = _make_inner("shared cached hello")

            def runner(cmd, timeout=None, cwd=None):
                if cmd == ["dws", "version"]:
                    return 0, "dws v1.0.64", ""
                if "decrypt" in cmd:
                    fname = cmd[cmd.index("--file") + 1]
                    assert Path(cwd, fname).is_file()
                    return 0, json.dumps({"ok": True, "plaintext": inner}), ""
                raise AssertionError(cmd)

            dec1 = NativeDecryptor(root / "tmp1", runner, lambda: provider, decrypt_workers=1)
            try:
                c1 = message_pipeline.Cache(shared_db, "acct-1")
                c1.set_disabled("CRYPTO_DISABLED")
                c1.close()
                rep1 = message_pipeline.resolve_batch(
                    [snap1], root / "out1", scope="acct-1", server="auto",
                    local_decryptor=dec1, cache_db=shared_db,
                )
            finally:
                dec1.close()
            self.assertEqual(rep1["counts"]["body_decrypted_local"], 1)

            # Second output directory reuses shared_db with zero runner or provider calls!
            def fail_runner(*_a, **_kw):
                raise AssertionError("Should hit shared cache without calling dws")

            rep2 = message_pipeline.resolve_batch(
                [snap1], root / "out2", scope="acct-1", server="off",
                runner=fail_runner, local_decryptor=None, cache_db=shared_db,
            )
            self.assertEqual(rep2["counts"]["body_decrypted_local_cache"], 1)
            msg_row = json.loads((root / "out2" / "messages.jsonl").read_text(encoding="utf-8").strip())
            self.assertTrue(msg_row["cache_hit"])
            self.assertEqual(msg_row["text"], "shared cached hello")

    def test_two_stage_decrypt_workers_runs_provider_strictly_on_main_thread(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shared_db = root / "shared.sqlite3"
            snap = root / "snap.json"
            rows = []
            ciphers = {}
            for idx in range(6):
                c = base64.b64encode(f"cipher-{idx}".encode()).decode() + "||2||1||128"
                ciphers[c] = _make_inner(f"body-{idx}")
                rows.append({
                    "conversationId": f"cid_{idx % 2}",
                    "messageId": f"m_{idx}",
                    "createTime": f"2026-12-12 10:0{idx}:00",
                    "text": "[加密消息，无法解码]",
                    "content": c,
                })
            snap.write_text(json.dumps({"messages": rows}), encoding="utf-8")

            provider = _ThreadTrackingProvider()
            safechat_files = []
            call_lock = threading.Lock()

            def runner(cmd, timeout=None, cwd=None):
                if cmd == ["dws", "version"]:
                    return 0, "dws v1.0.64", ""
                if "conversation-info" in cmd:
                    cid = cmd[cmd.index("--conversation-id") + 1]
                    return 0, json.dumps({
                        "success": True,
                        "result": {"conversationInfo": {"openConversationId": cid, "singleChat": False, "corpId": "dingGroup"}},
                    }), ""
                if "decrypt" in cmd:
                    fname = cmd[cmd.index("--file") + 1]
                    content = Path(cwd, fname).read_text(encoding="utf-8")
                    with call_lock:
                        safechat_files.append(fname)
                    return 0, json.dumps({"ok": True, "plaintext": ciphers[content]}), ""
                raise AssertionError(cmd)

            c_init = message_pipeline.Cache(shared_db, "acct-1")
            c_init.set_disabled("CRYPTO_DISABLED")
            c_init.close()

            dec = NativeDecryptor(root / "tmpdec", runner, lambda: provider, decrypt_workers=4)
            try:
                rep = message_pipeline.resolve_batch(
                    [snap], root / "out", scope="acct-1", server="auto",
                    local_decryptor=dec, cache_db=shared_db,
                )
            finally:
                dec.close()

            self.assertEqual(rep["counts"]["body_decrypted_local"], 6)
            self.assertEqual(len(safechat_files), 6)
            self.assertEqual(len(set(safechat_files)), 6)
            # Provider key calls happened strictly on main thread!
            self.assertEqual(provider.threads, {provider.main_thread})
            # Temporary cipher files were cleaned up
            self.assertEqual(list((root / "tmpdec").glob("cipher-*.txt")), [])

    def test_cli_rejects_cache_db_with_default_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snap = root / "snap.json"
            snap.write_text('{"messages": []}', encoding="utf-8")
            rc = batch_cli.main([
                "--input", str(snap),
                "--out", str(root / "out"),
                "--cache-db", str(root / "shared.sqlite3"),
            ])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
