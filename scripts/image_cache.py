"""Pure disk read-only locator for locally cached DingTalk chat images.

This module never opens processes, reads process memory, loads DingTalk DLLs,
or makes network calls. It only inspects cached files in the local DingTalk
client ImageFiles directory to propose candidate images when DWS strips
encrypted image payloads.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import sys

ORG_DIR_RE = re.compile(r"^\d{5,}$")
ACCOUNT_DIR_RE = re.compile(r"^(.+)_v(\d+)$")
THUMB_NAME_RE = re.compile(r"^(\d+)_(\d+)\.([A-Za-z0-9]+)$")
FULL_NAME_RE = re.compile(r"^(\d+)_(\d+)_(.+)$")
IMAGE_FORMATS = frozenset({"png", "jpeg", "gif", "webp"})
SAFECHAT_MAGIC = b"\xf6\xf1"

LIMITATIONS = [
    "Pure disk read-only lookup of local DingTalk client cache; does not verify API messageId/conversationId binding.",
    "Only images previously loaded/viewed in the Windows DingTalk PC client appear in ImageFiles.",
    "Encrypted chat image cache space_id differs from group drive newCSpaceIdIM; verify content against conversation context.",
]


class ImageCacheError(RuntimeError):
    """Structured fail-closed error for local DingTalk image cache lookup."""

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


def detect_image_format(header: bytes, size: int) -> str:
    """Identify image formats or SafeChat binary containers from magic bytes."""
    if size <= 0 or not header:
        return "empty"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "webp"
    if header.startswith(SAFECHAT_MAGIC):
        return "safechat_encrypted"
    return "unknown"


def parse_timestamp(value: str) -> datetime:
    """Parse YYYY-MM-DD HH:MM:SS or ISO-8601 timestamp into local naive datetime."""
    if not isinstance(value, str) or not value.strip():
        raise ImageCacheError("invalid_timestamp", "input", "Timestamp must be a nonempty string")
    raw = value.strip()
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ImageCacheError("invalid_timestamp", "input", f"Invalid timestamp: {value}") from exc
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone().replace(tzinfo=None)
    return parsed


def parse_cache_filename(name: str) -> dict:
    """Parse DingTalk ImageFiles naming patterns into space_id, file_id, original_name, is_thumbnail."""
    thumb_match = THUMB_NAME_RE.fullmatch(name)
    if thumb_match:
        space_id, file_id, ext = thumb_match.groups()
        return {
            "space_id": space_id,
            "file_id": file_id,
            "original_name": None,
            "is_thumbnail": ext.lower() == "webp",
        }
    full_match = FULL_NAME_RE.fullmatch(name)
    if full_match:
        space_id, file_id, original_name = full_match.groups()
        return {
            "space_id": space_id,
            "file_id": file_id,
            "original_name": original_name,
            "is_thumbnail": False,
        }
    return {
        "space_id": None,
        "file_id": None,
        "original_name": name,
        "is_thumbnail": False,
    }


def _resolve_org_subdir(root: Path, my_id: str | None, org_id: str | None) -> tuple[Path, str | None, str | None]:
    org_dirs = sorted(
        (p for p in root.iterdir() if p.is_dir() and ORG_DIR_RE.fullmatch(p.name)),
        key=lambda p: p.name,
    )
    if org_id is not None:
        if not isinstance(org_id, str) or not ORG_DIR_RE.fullmatch(org_id):
            raise ImageCacheError(
                "invalid_org_id",
                "discovery",
                f"Invalid org_id: {org_id}",
                hint="Pass a numeric DingTalk org_id directory name (e.g. 20000001).",
            )
        target = root / org_id
        if not target.is_dir():
            candidates = ", ".join(p.name for p in org_dirs) or "none"
            raise ImageCacheError(
                "org_dir_not_found",
                "discovery",
                f"Organization image directory not found: {target}",
                hint=f"Available numeric org_id directories: {candidates}",
            )
        return target, my_id, org_id

    if len(org_dirs) == 1:
        return org_dirs[0], my_id, org_dirs[0].name
    if len(org_dirs) > 1:
        candidates = ", ".join(p.name for p in org_dirs)
        raise ImageCacheError(
            "ambiguous_org_image_dirs",
            "discovery",
            f"Multiple organization image directories found in {root}",
            hint=f"Pass --org-id explicitly. Candidates: {candidates}",
        )
    inferred_org = root.name if ORG_DIR_RE.fullmatch(root.name) else None
    return root, my_id, inferred_org


def discover_image_dir(
    *,
    image_dir: str | Path | None = None,
    appdata_dir: str | Path | None = None,
    my_id: str | None = None,
    org_id: str | None = None,
) -> tuple[Path, str | None, str | None]:
    """Locate the target DingTalk ImageFiles organization directory (fail-closed on ambiguity)."""
    if image_dir is not None:
        target = Path(image_dir)
        if not target.is_dir():
            raise ImageCacheError(
                "image_dir_not_found",
                "discovery",
                f"Image directory not found: {target}",
            )
        if ORG_DIR_RE.fullmatch(target.name):
            if org_id is not None and org_id != target.name:
                raise ImageCacheError(
                    "org_dir_mismatch",
                    "discovery",
                    f"Provided --image-dir ({target.name}) conflicts with --org-id ({org_id})",
                )
            return target, my_id, target.name
        return _resolve_org_subdir(target, my_id, org_id)

    if appdata_dir is not None:
        appdata = Path(appdata_dir)
    else:
        appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    dingtalk_dir = appdata / "DingTalk"
    if not dingtalk_dir.is_dir():
        raise ImageCacheError(
            "dingtalk_roaming_not_found",
            "discovery",
            f"DingTalk roaming directory not found: {dingtalk_dir}",
            hint="Ensure Windows DingTalk PC client has logged in on this machine or pass --image-dir.",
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
        candidate = entry / "ImageFiles"
        if candidate.is_dir():
            prev = by_uid.get(uid)
            if prev is None or ver > prev[0]:
                by_uid[uid] = (ver, candidate)
    matches: list[tuple[Path, str]] = [(path, uid) for uid, (_ver, path) in sorted(by_uid.items())]
    if not matches:
        raise ImageCacheError(
            "image_cache_not_found",
            "discovery",
            "No DingTalk *_v2/*_v3/ImageFiles directory found",
            hint="Ensure DingTalk PC client has cached images or pass --image-dir / --my-id explicitly.",
        )
    if len(matches) != 1:
        accounts = ", ".join(uid for _, uid in matches)
        raise ImageCacheError(
            "ambiguous_image_cache_dirs",
            "discovery",
            "Multiple DingTalk account ImageFiles directories found",
            hint=f"Pass --my-id or --image-dir explicitly. Accounts: {accounts}",
        )
    root, resolved_uid = matches[0]
    return _resolve_org_subdir(root, resolved_uid, org_id)


def _read_header(path: Path, nbytes: int = 16) -> bytes:
    with path.open("rb") as stream:
        return stream.read(nbytes)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _copy_atomic(src: Path, dest: Path, *, overwrite: bool) -> None:
    if dest.exists() and not overwrite:
        raise ImageCacheError(
            "output_exists",
            "copy",
            f"Copy destination already exists: {dest}",
            hint="Pass --overwrite to replace existing files.",
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.tmp")
    try:
        tmp.write_bytes(src.read_bytes())
        tmp.replace(dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _in_window(ts_dt: datetime, lo: datetime | None, hi: datetime | None) -> bool:
    if lo is not None and ts_dt < lo:
        return False
    if hi is not None and ts_dt > hi:
        return False
    return True


def _format_local(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def find_cached_images(
    *,
    around: str | None = None,
    window_seconds: int | None = None,
    before_seconds: int = 120,
    after_seconds: int = 300,
    start: str | None = None,
    end: str | None = None,
    queries: list[str] | None = None,
    space_id: str | None = None,
    include_thumbnails: bool = False,
    limit: int = 20,
    copy_to: str | Path | None = None,
    overwrite: bool = False,
    image_dir: str | Path | None = None,
    appdata_dir: str | Path | None = None,
    my_id: str | None = None,
    org_id: str | None = None,
) -> dict:
    """Search local DingTalk ImageFiles cache for candidate images without process/memory access."""
    if limit < 1:
        raise ImageCacheError("invalid_limit", "input", "--limit must be >= 1")
    if around is not None and (start is not None or end is not None):
        raise ImageCacheError(
            "invalid_time_arguments",
            "input",
            "--around cannot be combined with --start or --end",
        )
    if window_seconds is not None:
        if window_seconds < 0:
            raise ImageCacheError("invalid_time_arguments", "input", "--window-seconds must be >= 0")
        before_seconds = window_seconds
        after_seconds = window_seconds
    if before_seconds < 0 or after_seconds < 0:
        raise ImageCacheError(
            "invalid_time_arguments",
            "input",
            "--before-seconds and --after-seconds must be >= 0",
        )
    if space_id is not None and not str(space_id).isdigit():
        raise ImageCacheError("invalid_space_id", "input", f"Invalid numeric space_id: {space_id}")

    around_dt: datetime | None = None
    lo_dt: datetime | None = None
    hi_dt: datetime | None = None
    if around is not None:
        around_dt = parse_timestamp(around)
        lo_dt = around_dt - timedelta(seconds=before_seconds)
        hi_dt = around_dt + timedelta(seconds=after_seconds)
    elif start is not None or end is not None:
        lo_dt = parse_timestamp(start) if start is not None else None
        hi_dt = parse_timestamp(end) if end is not None else None
        if lo_dt is not None and hi_dt is not None and lo_dt > hi_dt:
            raise ImageCacheError("invalid_time_arguments", "input", "--start must not be later than --end")

    normalized_queries = [q.strip().lower() for q in (queries or []) if isinstance(q, str) and q.strip()]
    scan_dir, resolved_uid, resolved_org = discover_image_dir(
        image_dir=image_dir,
        appdata_dir=appdata_dir,
        my_id=my_id,
        org_id=org_id,
    )

    entries: list[tuple[Path, os.stat_result, dict]] = []
    thumbs: dict[tuple[str, str], str] = {}
    for entry in scan_dir.iterdir():
        if not entry.is_file():
            continue
        try:
            st = entry.stat()
        except OSError:
            continue
        parsed = parse_cache_filename(entry.name)
        if parsed["is_thumbnail"] and parsed["space_id"] and parsed["file_id"]:
            thumbs[(parsed["space_id"], parsed["file_id"])] = str(entry)
        entries.append((entry, st, parsed))

    matched: list[tuple[tuple, dict]] = []
    for entry, st, parsed in entries:
        if parsed["is_thumbnail"] and not include_thumbnails:
            continue
        if space_id is not None and parsed["space_id"] != str(space_id):
            continue
        name_lower = entry.name.lower()
        if normalized_queries and not all(q in name_lower for q in normalized_queries):
            continue

        mtime_dt = datetime.fromtimestamp(st.st_mtime)
        ctime_dt = datetime.fromtimestamp(st.st_ctime)
        if not (_in_window(mtime_dt, lo_dt, hi_dt) or _in_window(ctime_dt, lo_dt, hi_dt)):
            continue

        try:
            header = _read_header(entry, 16)
        except OSError:
            continue
        fmt = detect_image_format(header, st.st_size)
        if fmt not in IMAGE_FORMATS and fmt != "safechat_encrypted":
            continue

        delta_seconds: float | None = None
        if around_dt is not None:
            delta_seconds = round((mtime_dt - around_dt).total_seconds(), 1)
            sort_key = (abs(delta_seconds), -st.st_size, -st.st_mtime, entry.name)
        else:
            sort_key = (-st.st_mtime, -st.st_size, entry.name)

        thumb_path = None
        if parsed["space_id"] and parsed["file_id"]:
            thumb_path = thumbs.get((parsed["space_id"], parsed["file_id"]))

        record = {
            "path": str(entry),
            "name": entry.name,
            "original_name": parsed["original_name"],
            "space_id": parsed["space_id"],
            "file_id": parsed["file_id"],
            "is_thumbnail": parsed["is_thumbnail"],
            "thumbnail_path": thumb_path,
            "format": fmt,
            "size": st.st_size,
            "mtime": _format_local(st.st_mtime),
            "ctime": _format_local(st.st_ctime),
            "delta_seconds": delta_seconds,
        }
        matched.append((sort_key, record))

    matched.sort(key=lambda item: item[0])
    total_matched = len(matched)
    selected = [item[1] for item in matched[:limit]]

    copy_dir = Path(copy_to) if copy_to is not None else None
    for item in selected:
        src_path = Path(item["path"])
        item["sha256"] = _sha256_file(src_path)
        if copy_dir is not None:
            dest = copy_dir / src_path.name
            _copy_atomic(src_path, dest, overwrite=overwrite)
            item["copied_path"] = str(dest)

    return {
        "ok": True,
        "status": "found" if selected else "empty",
        "binding_basis": "local_disk_image_cache_candidate",
        "api_identity_verified": False,
        "my_id": resolved_uid,
        "org_id": resolved_org,
        "image_dir": str(scan_dir),
        "query": {
            "around": around,
            "window_start": lo_dt.strftime("%Y-%m-%d %H:%M:%S") if lo_dt else None,
            "window_end": hi_dt.strftime("%Y-%m-%d %H:%M:%S") if hi_dt else None,
            "queries": list(queries or []),
            "space_id": space_id,
            "include_thumbnails": include_thumbnails,
            "limit": limit,
        },
        "total_matched": total_matched,
        "returned_count": len(selected),
        "candidates": selected,
        "limitations": list(LIMITATIONS),
    }


def _load_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def lookup_from_unresolved(
    target: str | Path,
    *,
    window_seconds: int | None = None,
    before_seconds: int = 120,
    after_seconds: int = 300,
    queries: list[str] | None = None,
    space_id: str | None = None,
    include_thumbnails: bool = False,
    limit: int = 20,
    copy_to: str | Path | None = None,
    overwrite: bool = False,
    image_dir: str | Path | None = None,
    appdata_dir: str | Path | None = None,
    my_id: str | None = None,
    org_id: str | None = None,
) -> dict:
    """Inspect unresolved encrypted empty-body image messages from dws_decrypt output."""
    target_path = Path(target)
    if target_path.is_dir():
        unresolved_path = target_path / "unresolved.jsonl"
        resolved_path = target_path / "resolved.jsonl"
    elif target_path.is_file():
        unresolved_path = target_path
        resolved_path = target_path.parent / "resolved.jsonl"
    else:
        raise ImageCacheError("unresolved_not_found", "input", f"Target path not found: {target_path}")

    if not unresolved_path.is_file():
        raise ImageCacheError("unresolved_not_found", "input", f"unresolved.jsonl not found: {unresolved_path}")
    if not resolved_path.is_file():
        raise ImageCacheError("resolved_not_found", "input", f"resolved.jsonl not found: {resolved_path}")

    unresolved_rows = _load_jsonl(unresolved_path)
    resolved_rows = _load_jsonl(resolved_path)

    originals: dict[tuple[str, str], dict] = {}
    for row in resolved_rows:
        orig = row.get("original")
        if not isinstance(orig, dict):
            continue
        cid = orig.get("openConversationId") or orig.get("conversationId")
        mid = orig.get("openMessageId") or orig.get("messageId")
        if isinstance(cid, str) and isinstance(mid, str):
            originals[(cid, mid)] = orig

    scan_dir, resolved_uid, resolved_org = discover_image_dir(
        image_dir=image_dir,
        appdata_dir=appdata_dir,
        my_id=my_id,
        org_id=org_id,
    )

    items: list[dict] = []
    for row in unresolved_rows:
        if row.get("field") != "body" or row.get("status") != "unresolved":
            continue
        cid = row.get("conversation_id")
        mid = row.get("message_id")
        orig = originals.get((cid, mid))
        if not orig:
            continue
        msg_type = orig.get("messageType") or orig.get("msgType")
        content = orig.get("content")
        media = orig.get("mediaContent") if isinstance(orig.get("mediaContent"), dict) else {}
        is_encrypted_image_candidate = (
            msg_type == "encrypted"
            and (content is None or (isinstance(content, str) and not content.strip()))
        ) or media.get("type") == "image_ocr"
        if not is_encrypted_image_candidate:
            continue
        create_time = orig.get("createTime")
        if not isinstance(create_time, str) or not create_time.strip():
            continue

        item_copy_dir = (Path(copy_to) / re.sub(r"[^A-Za-z0-9._-]", "_", mid)) if copy_to is not None else None
        res = find_cached_images(
            around=create_time,
            window_seconds=window_seconds,
            before_seconds=before_seconds,
            after_seconds=after_seconds,
            queries=queries,
            space_id=space_id,
            include_thumbnails=include_thumbnails,
            limit=limit,
            copy_to=item_copy_dir,
            overwrite=overwrite,
            image_dir=scan_dir,
            my_id=resolved_uid,
            org_id=resolved_org,
        )
        items.append({
            "conversation_id": cid,
            "message_id": mid,
            "create_time": create_time,
            "sender": orig.get("sender"),
            "message_type": msg_type,
            "media_content": media or None,
            "unresolved_reason": row.get("reason"),
            "binding_status": "candidate_by_time_window",
            "api_identity_verified": False,
            "total_matched": res["total_matched"],
            "returned_count": res["returned_count"],
            "candidates": res["candidates"],
        })

    return {
        "ok": True,
        "status": "found" if any(item["returned_count"] > 0 for item in items) else "empty",
        "binding_basis": "local_disk_image_cache_candidate",
        "api_identity_verified": False,
        "my_id": resolved_uid,
        "org_id": resolved_org,
        "image_dir": str(scan_dir),
        "unresolved_encrypted_image_count": len(items),
        "items": items,
        "limitations": list(LIMITATIONS),
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--around", help="Target message timestamp (YYYY-MM-DD HH:MM:SS or ISO-8601)")
    p.add_argument("--window-seconds", type=int, help="Symmetric window around --around in seconds")
    p.add_argument("--before-seconds", type=int, default=120, help="Seconds before --around (default 120)")
    p.add_argument("--after-seconds", type=int, default=300, help="Seconds after --around (default 300)")
    p.add_argument("--start", help="Window start timestamp (mutually exclusive with --around)")
    p.add_argument("--end", help="Window end timestamp (mutually exclusive with --around)")
    p.add_argument("--query", action="append", default=[], help="Case-insensitive filename substring filter (repeatable)")
    p.add_argument("--space-id", help="Exact numeric cache space_id prefix filter")
    p.add_argument("--from-unresolved", type=Path, help="dws_decrypt output dir or unresolved.jsonl path")
    p.add_argument("--include-thumbnails", action="store_true", help="Include .webp thumbnail cache files")
    p.add_argument("--limit", type=int, default=20, help="Maximum candidate images to return (default 20)")
    p.add_argument("--copy-to", type=Path, help="Optional directory to copy matched candidate images")
    p.add_argument("--overwrite", action="store_true", help="Allow overwriting files in --copy-to")
    p.add_argument("--org-id", help="Explicit numeric DingTalk org_id directory (e.g. 20000001)")
    p.add_argument("--my-id", help="Explicit DingTalk *_v2 account numeric ID")
    p.add_argument("--image-dir", type=Path, help="Explicit ImageFiles or ImageFiles/<org_id> directory")
    p.add_argument("--appdata-dir", type=Path, help="Explicit Roaming AppData directory")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.from_unresolved is not None:
            if args.around is not None or args.start is not None or args.end is not None:
                raise ImageCacheError(
                    "invalid_time_arguments",
                    "input",
                    "--from-unresolved cannot be combined with --around, --start, or --end",
                )
            report = lookup_from_unresolved(
                args.from_unresolved,
                window_seconds=args.window_seconds,
                before_seconds=args.before_seconds,
                after_seconds=args.after_seconds,
                queries=args.query,
                space_id=args.space_id,
                include_thumbnails=args.include_thumbnails,
                limit=args.limit,
                copy_to=args.copy_to,
                overwrite=args.overwrite,
                image_dir=args.image_dir,
                appdata_dir=args.appdata_dir,
                my_id=args.my_id,
                org_id=args.org_id,
            )
        else:
            report = find_cached_images(
                around=args.around,
                window_seconds=args.window_seconds,
                before_seconds=args.before_seconds,
                after_seconds=args.after_seconds,
                start=args.start,
                end=args.end,
                queries=args.query,
                space_id=args.space_id,
                include_thumbnails=args.include_thumbnails,
                limit=args.limit,
                copy_to=args.copy_to,
                overwrite=args.overwrite,
                image_dir=args.image_dir,
                appdata_dir=args.appdata_dir,
                my_id=args.my_id,
                org_id=args.org_id,
            )
    except ImageCacheError as exc:
        print(json.dumps(exc.to_dict(), ensure_ascii=False))
        return 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error_code": type(exc).__name__, "stage": "unknown", "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
