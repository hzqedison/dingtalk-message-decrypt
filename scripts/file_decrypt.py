"""Local two-layer file decryptor for DingTalk encrypted attachments (SafeChat + DING)."""

from __future__ import annotations

import argparse
from contextlib import nullcontext
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

from ding_codec import decrypt_binary_envelope, parse_binary_envelope

SAFECHAT_MAGIC = b"\xf6\xf1"
CORP_RE = re.compile(r"^ding[0-9a-zA-Z]+$")
PLAINTEXT_FORMATS = frozenset({"pdf", "png", "jpeg", "gif", "webp", "zip_office"})


def detect_file_format(head: bytes, size: int) -> str:
    """Identify plaintext media formats, SafeChat container (f6 f1), or binary DING envelope."""
    if size == 0:
        return "empty"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head.startswith(b"PK\x03\x04"):
        return "zip_office"
    if head.startswith(SAFECHAT_MAGIC):
        return "safechat_encrypted"
    if size >= 40 and (size - 8) % 16 == 0 and len(head) >= 8:
        crypto_type, key_version = struct.unpack_from(">II", head, 0)
        if crypto_type in (1, 2) and 1 <= key_version <= 0x7FFFFFFF:
            return "ding_binary_candidate"
    return "unknown"


def discover_safechat_dll(client_target: dict | None = None) -> Path:
    """Locate safechat.dll alongside the running Windows DingTalk client."""
    if client_target is None:
        from client_bridge import discover_client
        client_target, error = discover_client()
        if error:
            raise RuntimeError(error)
    candidates = []
    if client_target.get("dll"):
        candidates.append(Path(client_target["dll"]).parent / "safechat.dll")
    if client_target.get("exe"):
        candidates.append(Path(client_target["exe"]).parent / "safechat.dll")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("safechat_dll_not_found")


def discover_safety_files(
    safety_dir: str | Path | None = None,
    my_id: str | None = None,
) -> tuple[Path, str]:
    """Locate the DingTalk local SafeChat SafetyFiles directory and user account ID."""
    if safety_dir is not None:
        target = Path(safety_dir)
        if not (target / "ahkey_256.store").is_file():
            raise FileNotFoundError(f"ahkey_256.store not found in {target}")
        resolved_id = my_id
        if not resolved_id:
            parent_name = target.parent.name
            if parent_name.endswith("_v2"):
                resolved_id = parent_name[:-3]
        if not resolved_id:
            raise ValueError("Unable to infer my_id; pass --my-id explicitly")
        return target, resolved_id

    appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    dingtalk_dir = appdata / "DingTalk"
    if not dingtalk_dir.is_dir():
        raise FileNotFoundError("DingTalk roaming profile directory not found")

    matches: list[tuple[Path, str]] = []
    for candidate in sorted(dingtalk_dir.glob("*_v2/SafetyFiles")):
        if (candidate / "ahkey_256.store").is_file():
            uid = candidate.parent.name[:-3]
            if uid and (my_id is None or uid == my_id):
                matches.append((candidate, uid))
    if not matches:
        raise FileNotFoundError("safechat_safety_files_not_found")
    if len(matches) != 1:
        raise RuntimeError("ambiguous_safechat_safety_files; pass --safety-dir and --my-id")
    return matches[0]


class SafeChatSession:
    """Isolated ASCII-path SafeChat file decryption session using local SafetyFiles."""

    def __init__(self, dll_path: Path, safety_dir: Path, my_id: str):
        self.dll_path = Path(dll_path)
        self.safety_dir = Path(safety_dir)
        self.my_id = my_id
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._dll_dir_handle = None
        self._lib = None
        self._proxy_called = False
        self._proxy_fn = None
        self._counter = 0

    def __enter__(self) -> "SafeChatSession":
        if os.name != "nt":
            raise RuntimeError("windows_client_required")
        self._tmpdir = tempfile.TemporaryDirectory(prefix="sc_")
        root = Path(self._tmpdir.name)
        safety_copy = root / "safety"
        shutil.copytree(self.safety_dir, safety_copy)

        if hasattr(os, "add_dll_directory"):
            self._dll_dir_handle = os.add_dll_directory(str(self.dll_path.parent))
        lib = ctypes.CDLL(str(self.dll_path))
        lib.init.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        lib.init.restype = ctypes.c_int

        proxy_cb_type = ctypes.CFUNCTYPE(
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
        )

        def _on_proxy(*_args) -> int:
            self._proxy_called = True
            return 0

        self._proxy_fn = proxy_cb_type(_on_proxy)
        lib.decryptFile.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        lib.decryptFile.restype = ctypes.c_int

        rc = lib.init(str(safety_copy).encode("utf-8"), self.my_id.encode("utf-8"))
        if rc != 0:
            raise RuntimeError(f"safechat_init_failed:{rc}")
        self._lib = lib
        return self

    def decrypt(self, corp_id: str, src_bytes: bytes) -> bytes:
        if self._tmpdir is None or self._lib is None:
            raise RuntimeError("SafeChatSession is not active")
        self._counter += 1
        root = Path(self._tmpdir.name)
        in_path = root / f"in_{self._counter}.bin"
        out_path = root / f"out_{self._counter}.bin"
        in_path.write_bytes(src_bytes)
        self._proxy_called = False
        try:
            rc = self._lib.decryptFile(
                corp_id.encode("ascii"),
                b"",
                self.my_id.encode("utf-8"),
                str(in_path).encode("utf-8"),
                str(out_path).encode("utf-8"),
                b"1",
                ctypes.cast(self._proxy_fn, ctypes.c_void_p),
                None,
            )
            if self._proxy_called:
                raise RuntimeError("safechat_key_not_cached")
            if rc != 0 or not out_path.is_file():
                raise RuntimeError(f"safechat_decrypt_failed:{rc}")
            return out_path.read_bytes()
        finally:
            in_path.unlink(missing_ok=True)
            out_path.unlink(missing_ok=True)

    def __exit__(self, exc_type, exc, tb) -> None:
        self._lib = None
        self._proxy_fn = None
        if self._dll_dir_handle is not None:
            self._dll_dir_handle.close()
            self._dll_dir_handle = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None


def _write_atomic(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp")
    tmp.write_bytes(data)
    tmp.replace(dest)


def decrypt_file(
    src_path: str | Path,
    out_path: str | Path,
    corp_id: str,
    *,
    dll_path: str | Path | None = None,
    safety_dir: str | Path | None = None,
    my_id: str | None = None,
    key_provider_factory=None,
    safechat_decrypt_fn=None,
    overwrite: bool = False,
) -> dict:
    """Decrypt a DingTalk encrypted attachment (SafeChat outer layer and/or DING binary layer)."""
    if not isinstance(corp_id, str) or not CORP_RE.fullmatch(corp_id):
        raise ValueError("Invalid corp_id; expected ding<alnum>")

    src = Path(src_path)
    out = Path(out_path)
    if not src.is_file():
        raise FileNotFoundError(f"Input file not found: {src}")
    if out.exists() and not overwrite:
        raise FileExistsError(f"Output already exists: {out}")

    raw = src.read_bytes()
    input_sha256 = hashlib.sha256(raw).hexdigest()
    input_format = detect_file_format(raw[:16], len(raw))

    if input_format in PLAINTEXT_FORMATS:
        _write_atomic(out, raw)
        return {
            "ok": True,
            "status": "already_plaintext",
            "layers": [],
            "corp_id": corp_id,
            "crypto_type": None,
            "key_version": None,
            "input_sha256": input_sha256,
            "output_sha256": input_sha256,
            "input_size": len(raw),
            "output_size": len(raw),
            "detected_format": input_format,
            "output_path": str(out),
        }

    if input_format == "empty":
        raise ValueError("Input file is empty")

    working = raw
    layers: list[str] = []
    client_target = None

    if input_format == "safechat_encrypted":
        if safechat_decrypt_fn is not None:
            working = safechat_decrypt_fn(corp_id, working)
        else:
            if dll_path is None:
                from client_bridge import discover_client
                client_target, error = discover_client()
                if error:
                    raise RuntimeError(error)
                resolved_dll = discover_safechat_dll(client_target)
            else:
                resolved_dll = Path(dll_path)
            resolved_safety, resolved_uid = discover_safety_files(safety_dir=safety_dir, my_id=my_id)
            with SafeChatSession(resolved_dll, resolved_safety, resolved_uid) as session:
                working = session.decrypt(corp_id, working)
        layers.append("safechat")

    crypto_type = None
    key_version = None
    next_format = detect_file_format(working[:16], len(working))
    if next_format == "ding_binary_candidate":
        envelope = parse_binary_envelope(working)
        crypto_type = envelope.crypto_type
        key_version = envelope.key_version
        if key_provider_factory is not None:
            provider_cm = key_provider_factory()
        else:
            from client_runtime.ding_key_provider import WindowsDingKeyProvider
            if client_target is None:
                from client_bridge import discover_client
                client_target, error = discover_client()
                if error:
                    raise RuntimeError(error)
            provider_cm = WindowsDingKeyProvider(client_target)

        if not hasattr(provider_cm, "__enter__"):
            provider_cm = nullcontext(provider_cm)
        key = None
        try:
            with provider_cm as provider:
                key = provider.get_key_for_enterprise(corp_id, key_version, crypto_type)
                working = decrypt_binary_envelope(working, key, expected_version=key_version)
        finally:
            if key is not None:
                del key
        layers.append("ding_binary")

    if not layers:
        raise ValueError(f"Unsupported or unrecognized encrypted file format ({input_format})")

    output_format = detect_file_format(working[:16], len(working))
    _write_atomic(out, working)
    return {
        "ok": True,
        "status": "decrypted",
        "layers": layers,
        "corp_id": corp_id,
        "crypto_type": crypto_type,
        "key_version": key_version,
        "input_sha256": input_sha256,
        "output_sha256": hashlib.sha256(working).hexdigest(),
        "input_size": len(raw),
        "output_size": len(working),
        "detected_format": output_format,
        "output_path": str(out),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Encrypted attachment path")
    parser.add_argument("--output", required=True, type=Path, help="Output path for decrypted file")
    parser.add_argument("--corp-id", required=True, help="Enterprise corpId (ding...)")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output file")
    parser.add_argument("--safety-dir", type=Path, help="Explicit SafeChat SafetyFiles directory")
    parser.add_argument("--my-id", help="Explicit SafeChat account ID")
    parser.add_argument("--dll", type=Path, help="Explicit safechat.dll path")
    args = parser.parse_args(argv)
    try:
        report = decrypt_file(
            args.input,
            args.output,
            args.corp_id,
            dll_path=args.dll,
            safety_dir=args.safety_dir,
            my_id=args.my_id,
            overwrite=args.overwrite,
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
