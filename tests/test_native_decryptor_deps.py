"""Dependency check tests for NativeDecryptor."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from _native_decryptor_fixtures import FIXTURE_CIPHER, Runner
from native_decryptor import NativeDecryptor


class NativeDecryptorDependencyTests(unittest.TestCase):
    cipher = FIXTURE_CIPHER

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.runner = Runner()

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_dependencies_stop_before_client_or_network_and_identify_interpreter(self):
        for missing, package in (("Crypto.Cipher.AES", "pycryptodome"), ("pefile", "pefile")):
            with self.subTest(missing=missing):
                resolver = NativeDecryptor(
                    self.root / missing,
                    self.runner,
                    lambda: self.fail("Provider accessed"),
                )

                def importer(name):
                    if name == missing:
                        raise ModuleNotFoundError("secret fixture must not be serialized")
                    return object()

                with patch(
                    "native_decryptor.importlib.import_module",
                    side_effect=importer,
                ) as imports:
                    for _ in range(2):
                        result = resolver.resolve({}, "cid1", "m", self.cipher)
                        self.assertEqual(result["reason"], "local_dependency_unavailable")
                    self.assertEqual(imports.call_count, 2)

                report = resolver.summary()
                self.assertEqual(report["python_executable"], sys.executable)
                self.assertEqual(
                    report["dependencies"][missing]["install_command"],
                    [sys.executable, "-m", "pip", "install", package],
                )
                self.assertEqual(report["safechat_calls"], 0)
                self.assertIsNone(report["key_provider"])
                self.assertNotIn("secret fixture", json.dumps(report))
                self.assertEqual(self.runner.calls, [])


if __name__ == "__main__":
    unittest.main()
