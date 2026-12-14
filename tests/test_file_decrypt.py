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
from file_decrypt import decrypt_file, detect_file_format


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

    def test_detect_file_format(self):
        self.assertEqual(detect_file_format(b"", 0), "empty")
        self.assertEqual(detect_file_format(b"%PDF-1.7\n", 100), "pdf")
        self.assertEqual(detect_file_format(b"\xf6\xf1\x01\x00\x02\x0080", 128), "safechat_encrypted")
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
            self.assertEqual(out.read_bytes(), pdf)

            with self.assertRaises(FileExistsError):
                decrypt_file(
                    src,
                    out,
                    corp,
                    safechat_decrypt_fn=lambda _c, payload: payload[8:],
                    key_provider_factory=lambda: _FakeProvider(corp, 2, 1, key),
                )

    def test_decrypt_file_single_layer_safechat_and_plaintext_passthrough(self):
        corp = "dingTestCorp002"
        pdf = b"%PDF-1.4\nSingle layer\n%%EOF"
        outer = b"\xf6\xf1\x01\x00" + pdf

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
            self.assertEqual(out.read_bytes(), pdf)

            plain_out = root / "copy.pdf"
            plain_report = decrypt_file(out, plain_out, corp)
            self.assertEqual(plain_report["status"], "already_plaintext")
            self.assertEqual(plain_report["layers"], [])
            self.assertEqual(plain_out.read_bytes(), pdf)


if __name__ == "__main__":
    unittest.main()
