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
DEFAULT_MAX_BYTES = 512 * 1024 * 1024
CORP_RE = re.compile(r"^ding[0-9a-zA-Z]+$")
ACCOUNT_DIR_RE = re.compile(r"^(.+)_v(\d+)$")
PLAINTEXT_FORMATS = frozenset({
    "pdf", "png", "jpeg", "gif", "webp", "zip_office",
    "rar", "gzip", "7z", "ole2_office", "mp4", "utf8_text",
})


class FileDecryptError(RuntimeError):
    """Structured fail-closed error for DingTalk encrypted file operations."""

    def __init__(self, code: str, stage: str, message: str, hint: str = ""):
        super().__init__(message)
        self.code = code
        self.stage = stage
        self.hint = hint

    def to_dict(self) -> dict:
        payload = {
            "ok": False,
            "error_code": self.code,
            "stage": self.stage,
            "error": str(self),
        }
        if self.hint:
            payload["hint"] = self.hint
        return payload


def _is_utf8_text(sample: bytes) -> bool:
    if not sample or b"\x00" in sample:
        return False
    chunk = sample[:4096]
    text = None
    for trim in range(4):
        piece = chunk if trim == 0 else chunk[:-trim]
        if not piece:
            return False
        try:
            text = piece.decode("utf-8", errors="strict")
            break
        except UnicodeDecodeError as exc:
            # Allow a trailing incomplete multi-byte UTF-8 sequence when sliced at 4096 bytes.
            if len(sample) > 4096 and exc.start >= len(chunk) - 3:
                continue
            return False
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def detect_file_format(sample: bytes, size: int) -> str:
    """Identify plaintext media/archive/text formats, SafeChat container (f6 f1), or binary DING envelope."""
    if size == 0:
        return "empty"
    if sample.startswith(b"%PDF-"):
        return "pdf"
    if sample.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if sample.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if sample.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(sample) >= 12 and sample[:4] == b"RIFF" and sample[8:12] == b"WEBP":
        return "webp"
    if sample.startswith(b"PK\x03\x04"):
        return "zip_office"
    if sample.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if sample.startswith(b"\x1f\x8b"):
        return "gzip"
    if sample.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if sample.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2_office"
    if len(sample) >= 8 and sample[4:8] == b"ftyp":
        return "mp4"
    if sample.startswith(SAFECHAT_MAGIC):
        return "safechat_encrypted"
    if size >= 40 and (size - 8) % 16 == 0 and len(sample) >= 8:
        crypto_type, key_version = struct.unpack_from(">II", sample, 0)
        if crypto_type in (1, 2) and 1 <= key_version <= 0x7FFFFFFF:
            return "ding_binary_candidate"
    if _is_utf8_text(sample):
        return "utf8_text"
    return "unknown"


def _common_safechat_dll_paths() -> list[Path]:
    bases = []
    for env_key in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        val = os.environ.get(env_key, "").strip()
        if val:
            bases.append(Path(val))
    candidates = []
    for base in bases:
        for app_dir in ("DingDing", "DingTalk"):
            for channel in ("current_new", "current"):
                candidates.append(base / app_dir / "main" / channel / "safechat.dll")
    return candidates


def discover_safechat_dll(client_target: dict | None = None) -> Path:
    """Locate safechat.dll alongside the running Windows DingTalk client or standard install paths."""
    candidates: list[Path] = []
    if client_target is None:
        try:
            from client_bridge import discover_client
            client_target, _error = discover_client()
        except Exception:
            client_target = None
    if client_target:
        if client_target.get("dll"):
            candidates.append(Path(client_target["dll"]).parent / "safechat.dll")
        if client_target.get("exe"):
            candidates.append(Path(client_target["exe"]).parent / "safechat.dll")
    candidates.extend(_common_safechat_dll_paths())
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileDecryptError(
        "safechat_dll_not_found",
        "safechat_discovery",
        "Unable to locate safechat.dll from running DingTalk client or standard install directories",
        hint="Start Windows DingTalk client or pass --dll explicitly.",
    )


def discover_safety_files(
    safety_dir: str | Path | None = None,
    my_id: str | None = None,
    *,
    appdata_dir: str | Path | None = None,
) -> tuple[Path, str]:
    """Locate the DingTalk local SafeChat SafetyFiles directory and user account ID."""
    if safety_dir is not None:
        target = Path(safety_dir)
        if not (target / "ahkey_256.store").is_file():
            raise FileDecryptError(
                "safety_files_incomplete",
                "safechat_discovery",
                f"ahkey_256.store not found in {target}",
            )
        resolved_id = my_id
        if not resolved_id:
            parent_match = ACCOUNT_DIR_RE.fullmatch(target.parent.name)
            if parent_match:
                resolved_id = parent_match.group(1)
        if not resolved_id:
            raise FileDecryptError(
                "missing_my_id",
                "safechat_discovery",
                "Unable to infer my_id from SafetyFiles directory",
                hint="Pass --my-id explicitly.",
            )
        return target, resolved_id

    if appdata_dir is not None:
        appdata = Path(appdata_dir)
    else:
        appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    dingtalk_dir = appdata / "DingTalk"
    if not dingtalk_dir.is_dir():
        raise FileDecryptError(
            "dingtalk_roaming_not_found",
            "safechat_discovery",
            "DingTalk roaming profile directory not found",
            hint="Ensure Windows DingTalk desktop client has logged in on this machine or pass --safety-dir.",
        )

    by_uid: dict[str, tuple[int, Path]] = {}
    for entry in sorted(dingtalk_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_dir():
            continue
        dir_match = ACCOUNT_DIR_RE.fullmatch(entry.name)
        if not dir_match:
            continue
        uid, ver = dir_match.group(1), int(dir_match.group(2))
        if not uid or (my_id is not None and uid != my_id):
            continue
        candidate = entry / "SafetyFiles"
        if (candidate / "ahkey_256.store").is_file():
            prev = by_uid.get(uid)
            if prev is None or ver > prev[0]:
                by_uid[uid] = (ver, candidate)
    matches: list[tuple[Path, str]] = [(path, uid) for uid, (_ver, path) in sorted(by_uid.items())]
    if not matches:
        raise FileDecryptError(
            "safechat_safety_files_not_found",
            "safechat_discovery",
            "No DingTalk SafetyFiles directory with ahkey_256.store was found",
            hint="Log in to Windows DingTalk desktop client or pass --safety-dir / --my-id.",
        )
    if len(matches) != 1:
        raise FileDecryptError(
            "ambiguous_safechat_safety_files",
            "safechat_discovery",
            "Multiple DingTalk SafetyFiles directories found",
            hint="Pass --safety-dir and --my-id explicitly to select one account.",
        )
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
            raise FileDecryptError("windows_client_required", "safechat_init", "Windows client required")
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
            raise FileDecryptError(
                "safechat_init_failed",
                "safechat_init",
                f"safechat_init_failed:{rc}",
            )
        self._lib = lib
        return self

    def decrypt(self, corp_id: str, src_bytes: bytes) -> bytes:
        if self._tmpdir is None or self._lib is None:
            raise FileDecryptError("safechat_session_inactive", "safechat_decrypt", "SafeChatSession is not active")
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
                raise FileDecryptError(
                    "safechat_key_not_cached",
                    "safechat_decrypt",
                    "safechat_key_not_cached",
                    hint="Ensure the target corp_id is cached in SafetyFiles or open the file once in DingTalk client.",
                )
            if rc != 0 or not out_path.is_file():
                raise FileDecryptError(
                    "safechat_decrypt_failed",
                    "safechat_decrypt",
                    f"safechat_decrypt_failed:{rc}",
                )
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
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.tmp")
    try:
        tmp.write_bytes(data)
        tmp.replace(dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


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
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict:
    """Decrypt a DingTalk encrypted attachment (SafeChat outer layer and/or DING binary layer)."""
    if not isinstance(corp_id, str) or not CORP_RE.fullmatch(corp_id):
        raise FileDecryptError("invalid_corp_id", "input", "Invalid corp_id; expected ding<alnum>")

    src = Path(src_path)
    out = Path(out_path)
    if not src.is_file():
        raise FileDecryptError("input_not_found", "input", f"Input file not found: {src}")
    if out.exists() and not overwrite:
        raise FileDecryptError("output_exists", "input", f"Output already exists: {out}")
    size = src.stat().st_size
    if size > max_bytes:
        raise FileDecryptError(
            "input_too_large",
            "input",
            f"Input file exceeds max_bytes limit ({size} > {max_bytes})",
        )

    raw = src.read_bytes()
    input_sha256 = hashlib.sha256(raw).hexdigest()
    input_format = detect_file_format(raw[:4096], len(raw))

    if input_format in PLAINTEXT_FORMATS:
        warning = "pdf_missing_eof" if (input_format == "pdf" and b"%%EOF" not in raw[-1024:]) else None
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
            "integrity_warning": warning,
            "output_path": str(out),
        }

    if input_format == "empty":
        raise FileDecryptError("empty_input", "input", "Input file is empty")

    working = raw
    layers: list[str] = []
    client_target = None

    if input_format == "safechat_encrypted":
        if safechat_decrypt_fn is not None:
            working = safechat_decrypt_fn(corp_id, working)
        else:
            if dll_path is None:
                try:
                    from client_bridge import discover_client
                    client_target, _ = discover_client()
                except Exception:
                    client_target = None
                resolved_dll = discover_safechat_dll(client_target)
            else:
                resolved_dll = Path(dll_path)
            resolved_safety, resolved_uid = discover_safety_files(safety_dir=safety_dir, my_id=my_id)
            with SafeChatSession(resolved_dll, resolved_safety, resolved_uid) as session:
                working = session.decrypt(corp_id, working)
        layers.append("safechat")

    crypto_type = None
    key_version = None
    next_format = detect_file_format(working[:4096], len(working))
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
                    raise FileDecryptError(
                        error,
                        "ding_key_lookup",
                        f"DingTalk client unavailable for DING key lookup: {error}",
                        hint="Ensure Windows DingTalk desktop client is running and logged in.",
                    )
            provider_cm = WindowsDingKeyProvider(client_target)

        if not hasattr(provider_cm, "__enter__"):
            provider_cm = nullcontext(provider_cm)
        key = None
        try:
            with provider_cm as provider:
                key = provider.get_key_for_enterprise(corp_id, key_version, crypto_type)
                working = decrypt_binary_envelope(working, key, expected_version=key_version)
        except FileDecryptError:
            raise
        except Exception as exc:
            raise FileDecryptError(
                "ding_decrypt_failed",
                "ding_decrypt",
                str(exc),
            ) from exc
        finally:
            if key is not None:
                del key
        layers.append("ding_binary")

    if not layers:
        raise FileDecryptError(
            "unsupported_format",
            "format_detect",
            f"Unsupported or unrecognized encrypted file format ({input_format})",
        )

    output_format = detect_file_format(working[:4096], len(working))
    warning = "pdf_missing_eof" if (output_format == "pdf" and b"%%EOF" not in working[-1024:]) else None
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
        "integrity_warning": warning,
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
    except FileDecryptError as exc:
        print(json.dumps(exc.to_dict(), ensure_ascii=False))
        return 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error_code": type(exc).__name__, "stage": "unknown", "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
