"""Shared offline test fixtures for native_decryptor test suites."""
import json
from pathlib import Path
import sys

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

FIXTURE_CIPHER = "Y2lwaGVyIGZpeHR1cmU=||2||1||128"


class Provider:
    dll_sha256 = "fixture-build"
    key = bytes(range(16))

    def __init__(self):
        self.selections = []
        self.closed = False

    def resolve_enterprise(self, org):
        if org != 7:
            raise ValueError("Unknown organization")
        return "dingMessage"

    def get_key_for_enterprise(self, corp, version, kind):
        self.selections.append((corp, version, kind))
        if version != 1 or kind != 1:
            raise ValueError("Missing version")
        return self.key

    def close(self):
        self.closed = True


def inner(text="fixture decrypted body", version=1):
    from Crypto.Cipher import AES

    value = text.encode("utf-8")
    padding = 16 - len(value) % 16
    iv = bytes(range(16, 32))
    cipher_engine = AES.new(Provider.key, AES.MODE_CBC, iv=iv)
    encrypted = cipher_engine.encrypt(value + bytes([padding]) * padding)
    return f"1_{version}_" + (iv + encrypted).hex()


class Runner:
    def __init__(self, cid="cid1", single=False, envelope=None):
        self.cid = cid
        self.single = single
        self.envelope = envelope if envelope is not None else inner()
        self.calls = []

    def __call__(self, command, timeout=None, cwd=None):
        self.calls.append(command)
        if command == ["dws", "version"]:
            return 0, "dws v1.0.64", ""
        if "conversation-info" in command:
            payload = {
                "success": True,
                "result": {
                    "conversationInfo": {
                        "openConversationId": self.cid,
                        "singleChat": self.single,
                        "corpId": "dingGroup",
                    }
                },
            }
            return 0, json.dumps(payload), ""
        if "decrypt" in command:
            assert command[command.index("--layer") + 1] == "safechat"
            filename = command[command.index("--file") + 1]
            assert not Path(filename).is_absolute()
            assert Path(cwd, filename).is_file()
            return 0, json.dumps({"ok": True, "plaintext": self.envelope}), ""
        raise AssertionError(command)


class ConversationProvider:
    def __init__(self, identities):
        self.identities = identities
        self.calls = []
        self.summary = {"scan_completed": True, "elapsed_seconds": 0.01}
        self.closed = False

    def resolve(self, cid):
        self.calls.append(cid)
        return self.identities.get(cid)

    def close(self):
        self.closed = True
