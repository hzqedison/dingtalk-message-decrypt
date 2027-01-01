import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from Crypto.Cipher import AES

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from ding_codec import decrypt_binary_envelope, parse_binary_envelope
from file_decrypt import (
    FileDecryptError,
    decrypt_file,
    detect_file_format,
    discover_safety_files,
    main as file_decrypt_main,
)


def _pkcs7_pad(data: bytes) -> bytes:
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len]) * pad_len


def _make_ding_binary(plaintext: bytes, key: bytes, *, crypto_type: int, version: int, iv: bytes) -> bytes:
    header = struct.pack(">II", crypto_type, version)
    ct = AES.new(key, AES.MODE_CBC, iv=iv).encrypt(_pkcs7_pad(plaintext))
    return header + iv + ct


class _FakeProvider:
    def __init__(self, expected_corp: str, expected_version: int, expected_type: int, key: bytes):
        self.expected_corp = expected_corp
        self.expected_version = expected_version
        self.expected_type = expected_type
        self.key = key

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def get_key_for_enterprise(self, corp_id: str, version: int, crypto_type: int) -> bytes:
        assert corp_id == self.expected_corp
        assert version == self.expected_version
        assert crypto_type == self.expected_type
        return self.key


class FileDecryptTests(unittest.TestCase):
    def test_parse_and_decrypt_binary_envelope_aes128_and_aes256(self):
        pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
        iv = b"0123456789abcdef"

        key128 = b"A" * 16
        blob128 = _make_ding_binary(pdf, key128, crypto_type=1, version=3, iv=iv)
        env128 = parse_binary_envelope(blob128)
        self.assertEqual((env128.crypto_type, env128.key_version, env128.iv), (1, 3, iv))
        self.assertEqual(decrypt_binary_envelope(blob128, key128, expected_version=3), pdf)

        key256 = b"B" * 32
        blob256 = _make_ding_binary(pdf, key256, crypto_type=2, version=7, iv=iv)
        self.assertEqual(decrypt_binary_envelope(blob256, key256, expected_version=7), pdf)

        with self.assertRaises(ValueError):
            decrypt_binary_envelope(blob128, key128, expected_version=99)
        with self.assertRaises(ValueError):
            decrypt_binary_envelope(blob128, key256, expected_version=3)
        with self.assertRaises(ValueError):
            parse_binary_envelope(blob128[:39])
        with self.assertRaises(ValueError):
            decrypt_binary_envelope(blob128[:-1] + bytes([blob128[-1] ^ 0xFF]), key128, expected_version=3)

    def test_detect_file_format_expanded_signatures(self):
        self.assertEqual(detect_file_format(b"", 0), "empty")
        self.assertEqual(detect_file_format(b"%PDF-1.7\n", 100), "pdf")
        self.assertEqual(detect_file_format(b"\xf6\xf1\x01\x00\x02\x0080", 128), "safechat_encrypted")
        self.assertEqual(detect_file_format(b"Rar!\x1a\x07\x01\x00", 512), "rar")
        self.assertEqual(detect_file_format(b"\x1f\x8b\x08\x00", 256), "gzip")
        self.assertEqual(detect_file_format(b"7z\xbc\xaf\x27\x1c\x00\x04", 256), "7z")
        self.assertEqual(detect_file_format(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00", 512), "ole2_office")
        self.assertEqual(detect_file_format(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00", 1024), "mp4")
        yaml_bytes = ("key: 测试值\nlines: " + "a" * 5000).encode("utf-8")
        self.assertEqual(detect_file_format(yaml_bytes[:4096], len(yaml_bytes)), "utf8_text")
        blob = _make_ding_binary(b"%PDF-1.4\n%%EOF", b"K" * 16, crypto_type=1, version=1, iv=b"I" * 16)
        self.assertEqual(detect_file_format(blob[:16], len(blob)), "ding_binary_candidate")

    def test_decrypt_file_two_layer_unicode_paths_and_overwrite_guard(self):
        corp = "dingTestCorp001"
        key = b"Z" * 16
        iv = b"1234567890abcdef"
        pdf = b"%PDF-1.4\nHello Sixfast\n%%EOF"
        inner = _make_ding_binary(pdf, key, crypto_type=1, version=2, iv=iv)
        outer = b"\xf6\xf1\x01\x00\x02\x0080" + inner

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "中文目录"
            root.mkdir()
            src = root / "测试附件.pdf.enc.bin"
            src.write_bytes(outer)
            out = root / "测试附件.pdf"

            report = decrypt_file(
                src,
                out,
                corp,
                safechat_decrypt_fn=lambda c, payload: payload[8:] if c == corp else b"",
                key_provider_factory=lambda: _FakeProvider(corp, 2, 1, key),
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["status"], "decrypted")
            self.assertEqual(report["layers"], ["safechat", "ding_binary"])
            self.assertEqual(report["crypto_type"], 1)
            self.assertEqual(report["key_version"], 2)
            self.assertEqual(report["detected_format"], "pdf")
            self.assertIsNone(report["integrity_warning"])
            self.assertEqual(out.read_bytes(), pdf)

            with self.assertRaises(FileDecryptError) as ctx:
                decrypt_file(
                    src,
                    out,
                    corp,
                    safechat_decrypt_fn=lambda _c, payload: payload[8:],
                    key_provider_factory=lambda: _FakeProvider(corp, 2, 1, key),
                )
            self.assertEqual(ctx.exception.code, "output_exists")

    def test_decrypt_file_single_layer_and_pdf_eof_warning_and_size_limit(self):
        corp = "dingTestCorp002"
        truncated_pdf = b"%PDF-1.4\nTruncated"
        outer = b"\xf6\xf1\x01\x00" + truncated_pdf

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "single.bin"
            src.write_bytes(outer)
            out = root / "single.pdf"
            report = decrypt_file(
                src,
                out,
                corp,
                safechat_decrypt_fn=lambda _c, payload: payload[4:],
            )
            self.assertEqual(report["layers"], ["safechat"])
            self.assertEqual(report["detected_format"], "pdf")
            self.assertEqual(report["integrity_warning"], "pdf_missing_eof")

            with self.assertRaises(FileDecryptError) as ctx:
                decrypt_file(src, root / "too_big.pdf", corp, max_bytes=4)
            self.assertEqual(ctx.exception.code, "input_too_large")

    def test_bad_padding_fails_closed_with_no_output_and_cli_error_json(self):
        corp = "dingTestCorp003"
        key = b"K" * 16
        wrong_key = b"W" * 16
        iv = b"1234567890abcdef"
        inner = _make_ding_binary(b"%PDF-1.4\n%%EOF", key, crypto_type=1, version=1, iv=iv)
        outer = b"\xf6\xf1\x01\x00" + inner

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "enc.bin"
            src.write_bytes(outer)
            out = root / "should_not_exist.pdf"

            with self.assertRaises(FileDecryptError) as ctx:
                decrypt_file(
                    src,
                    out,
                    corp,
                    safechat_decrypt_fn=lambda _c, payload: payload[4:],
                    key_provider_factory=lambda: _FakeProvider(corp, 1, 1, wrong_key),
                )
            self.assertEqual(ctx.exception.code, "ding_decrypt_failed")
            self.assertFalse(out.exists())

            from io import StringIO
            from contextlib import redirect_stdout
            buf = StringIO()
            with redirect_stdout(buf):
                rc = file_decrypt_main(["--input", str(src), "--output", str(out), "--corp-id", "badcorp"])
            self.assertEqual(rc, 1)
            err = json.loads(buf.getvalue())
            self.assertFalse(err["ok"])
            self.assertEqual(err["error_code"], "invalid_corp_id")
            self.assertEqual(err["stage"], "input")

    def test_discover_safety_files_handles_zero_one_and_multiple_profiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            appdata = Path(tmp)
            with self.assertRaises(FileDecryptError) as ctx0:
                discover_safety_files(appdata_dir=appdata)
            self.assertEqual(ctx0.exception.code, "dingtalk_roaming_not_found")

            dt = appdata / "DingTalk"
            s1 = dt / "1001_v2" / "SafetyFiles"
            s1.mkdir(parents=True)
            with self.assertRaises(FileDecryptError) as ctx_empty:
                discover_safety_files(appdata_dir=appdata)
            self.assertEqual(ctx_empty.exception.code, "safechat_safety_files_not_found")

            (s1 / "ahkey_256.store").write_bytes(b"k1")
            found_dir, found_uid = discover_safety_files(appdata_dir=appdata)
            self.assertEqual((found_dir, found_uid), (s1, "1001"))

            s2 = dt / "2002_v2" / "SafetyFiles"
            s2.mkdir(parents=True)
            (s2 / "ahkey_256.store").write_bytes(b"k2")
            with self.assertRaises(FileDecryptError) as ctx_ambig:
                discover_safety_files(appdata_dir=appdata)
            self.assertEqual(ctx_ambig.exception.code, "ambiguous_safechat_safety_files")

            found_dir2, found_uid2 = discover_safety_files(appdata_dir=appdata, my_id="2002")
            self.assertEqual((found_dir2, found_uid2), (s2, "2002"))

    def test_discover_safety_files_supports_v3_prefers_highest_version_and_ignores_tmp(self):
        with tempfile.TemporaryDirectory() as tmp:
            appdata = Path(tmp)
            dt = appdata / "DingTalk"
            s_v2 = dt / "2f819ecb97750dc81379_v2" / "SafetyFiles"
            s_v3 = dt / "2f819ecb97750dc81379_v3" / "SafetyFiles"
            s_tmp = dt / "2f819ecb97750dc81379_v3_tmp" / "SafetyFiles"
            for p in (s_v2, s_v3, s_tmp):
                p.mkdir(parents=True)
                (p / "ahkey_256.store").write_bytes(b"k")

            found_dir, found_uid = discover_safety_files(appdata_dir=appdata)
            self.assertEqual((found_dir, found_uid), (s_v3, "2f819ecb97750dc81379"))

            explicit_dir, explicit_uid = discover_safety_files(safety_dir=s_v3)
            self.assertEqual((explicit_dir, explicit_uid), (s_v3, "2f819ecb97750dc81379"))


if __name__ == "__main__":
    unittest.main()
