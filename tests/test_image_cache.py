from contextlib import redirect_stdout
from datetime import datetime
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from image_cache import (
    ImageCacheError,
    detect_image_format,
    discover_image_dir,
    find_cached_images,
    lookup_from_unresolved,
    main as image_cache_main,
    parse_cache_filename,
)

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
JPEG_BYTES = b"\xff\xd8\xff\xe0" + b"\x00" * 24
GIF_BYTES = b"GIF89a" + b"\x00" * 16
WEBP_BYTES = b"RIFF\x10\x00\x00\x00WEBP" + b"\x00" * 16
SAFECHAT_BYTES = b"\xf6\xf1\x01\x00\x02\x0080" + b"\x11" * 24


def _set_mtime(path: Path, timestamp: str) -> None:
    ts = datetime.fromisoformat(timestamp).timestamp()
    os.utime(path, (ts, ts))


class ImageCacheTests(unittest.TestCase):
    def test_detect_image_format_and_filename_parsing(self):
        self.assertEqual(detect_image_format(b"", 0), "empty")
        self.assertEqual(detect_image_format(PNG_BYTES[:16], len(PNG_BYTES)), "png")
        self.assertEqual(detect_image_format(JPEG_BYTES[:16], len(JPEG_BYTES)), "jpeg")
        self.assertEqual(detect_image_format(GIF_BYTES[:16], len(GIF_BYTES)), "gif")
        self.assertEqual(detect_image_format(WEBP_BYTES[:16], len(WEBP_BYTES)), "webp")
        self.assertEqual(detect_image_format(SAFECHAT_BYTES[:16], len(SAFECHAT_BYTES)), "safechat_encrypted")
        self.assertEqual(detect_image_format(b"not-an-image", 12), "unknown")

        orig = parse_cache_filename("30000000001_400000000001_06-sample-update.png")
        self.assertEqual(orig, {
            "space_id": "30000000001",
            "file_id": "400000000001",
            "original_name": "06-sample-update.png",
            "is_thumbnail": False,
        })
        thumb = parse_cache_filename("30000000001_400000000001.webp")
        self.assertEqual(thumb, {
            "space_id": "30000000001",
            "file_id": "400000000001",
            "original_name": None,
            "is_thumbnail": True,
        })
        plain = parse_cache_filename("clipboard.png")
        self.assertEqual(plain, {
            "space_id": None,
            "file_id": None,
            "original_name": "clipboard.png",
            "is_thumbnail": False,
        })

    def test_discover_ignores_hex_buckets_and_fails_closed_on_ambiguity(self):
        with tempfile.TemporaryDirectory() as tmp:
            appdata = Path(tmp)
            img_root = appdata / "DingTalk" / "100000001_v2" / "ImageFiles"
            for bucket in ("00", "12", "99", "ff"):
                (img_root / bucket).mkdir(parents=True)
            org1 = img_root / "20000001"
            org1.mkdir()

            found_dir, uid, org_id = discover_image_dir(appdata_dir=appdata)
            self.assertEqual(found_dir, org1)
            self.assertEqual(uid, "100000001")
            self.assertEqual(org_id, "20000001")

            org2 = img_root / "40888999"
            org2.mkdir()
            with self.assertRaises(ImageCacheError) as ctx:
                discover_image_dir(appdata_dir=appdata)
            self.assertEqual(ctx.exception.code, "ambiguous_org_image_dirs")

            found_dir2, _, org_id2 = discover_image_dir(appdata_dir=appdata, org_id="40888999")
            self.assertEqual(found_dir2, org2)
            self.assertEqual(org_id2, "40888999")

            other_account = appdata / "DingTalk" / "999888777_v2" / "ImageFiles" / "12345678"
            other_account.mkdir(parents=True)
            with self.assertRaises(ImageCacheError) as ctx2:
                discover_image_dir(appdata_dir=appdata)
            self.assertEqual(ctx2.exception.code, "ambiguous_image_cache_dirs")

            found_dir3, uid3, org_id3 = discover_image_dir(appdata_dir=appdata, my_id="999888777")
            self.assertEqual(found_dir3, other_account)
            self.assertEqual(uid3, "999888777")
            self.assertEqual(org_id3, "12345678")

    def test_find_cached_images_filters_sorts_and_attaches_thumbnails(self):
        with tempfile.TemporaryDirectory() as tmp:
            appdata = Path(tmp)
            org_dir = appdata / "DingTalk" / "100000001_v2" / "ImageFiles" / "20000001"
            org_dir.mkdir(parents=True)

            target = org_dir / "30000000001_400000000001_06-sample-update.png"
            target.write_bytes(PNG_BYTES + b"sample")
            _set_mtime(target, "2026-12-14 15:16:16")

            thumb = org_dir / "30000000001_400000000001.webp"
            thumb.write_bytes(WEBP_BYTES)
            _set_mtime(thumb, "2026-12-14 15:16:16")

            other = org_dir / "30000000002_400000000002_05-other-update.png"
            other.write_bytes(PNG_BYTES)
            _set_mtime(other, "2026-12-14 15:16:04")

            enc_bin = org_dir / "30000000001_999999999999_secret.bin"
            enc_bin.write_bytes(SAFECHAT_BYTES)
            _set_mtime(enc_bin, "2026-12-14 15:16:30")

            empty_file = org_dir / "30000000001_111111111111_empty.png"
            empty_file.write_bytes(b"")
            _set_mtime(empty_file, "2026-12-14 15:16:25")

            junk = org_dir / "30000000001_222222222222_junk.dat"
            junk.write_bytes(b"plain text junk")
            _set_mtime(junk, "2026-12-14 15:16:26")

            outside = org_dir / "30000000001_333333333333_old.jpg"
            outside.write_bytes(JPEG_BYTES)
            _set_mtime(outside, "2026-12-14 12:00:00")

            res = find_cached_images(
                around="2026-12-14 15:16:27",
                window_seconds=60,
                appdata_dir=appdata,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["status"], "found")
            self.assertFalse(res["api_identity_verified"])
            names = [c["name"] for c in res["candidates"]]
            self.assertEqual(names, [enc_bin.name, target.name, other.name])
            self.assertEqual(res["candidates"][1]["delta_seconds"], -11.0)
            self.assertEqual(res["candidates"][1]["thumbnail_path"], str(thumb))
            self.assertEqual(res["candidates"][0]["format"], "safechat_encrypted")

            q_res = find_cached_images(
                around="2026-12-14 15:16:27",
                window_seconds=60,
                queries=["sample", "png"],
                space_id="30000000001",
                appdata_dir=appdata,
            )
            self.assertEqual(q_res["returned_count"], 1)
            self.assertEqual(q_res["candidates"][0]["name"], target.name)

            with_thumbs = find_cached_images(
                start="2026-12-14 15:16:00",
                end="2026-12-14 15:16:20",
                include_thumbnails=True,
                appdata_dir=appdata,
            )
            self.assertEqual(
                {c["name"] for c in with_thumbs["candidates"]},
                {target.name, thumb.name, other.name},
            )

    def test_lookup_from_unresolved_and_copy_to_overwrite_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            appdata = root / "appdata"
            org_dir = appdata / "DingTalk" / "100000001_v2" / "ImageFiles" / "20000001"
            org_dir.mkdir(parents=True)

            cached_img = org_dir / "30000000001_400000000001_06-sample.gif"
            cached_img.write_bytes(GIF_BYTES)
            _set_mtime(cached_img, "2026-12-14 15:16:16")

            decrypt_dir = root / "decrypt-out"
            decrypt_dir.mkdir()
            (decrypt_dir / "unresolved.jsonl").write_text(
                json.dumps({
                    "conversation_id": "cidTest==",
                    "message_id": "msgImg1==",
                    "field": "body",
                    "status": "unresolved",
                    "reason": "invalid_text_or_envelope",
                }) + "\n",
                encoding="utf-8",
            )
            (decrypt_dir / "resolved.jsonl").write_text(
                json.dumps({
                    "original": {
                        "conversationId": "cidTest==",
                        "openConversationId": "cidTest==",
                        "messageId": "msgImg1==",
                        "openMessageId": "msgImg1==",
                        "createTime": "2026-12-14 15:16:27",
                        "messageType": "encrypted",
                        "content": "",
                        "sender": "SenderA",
                        "mediaContent": {"status": "unavailable", "type": "image_ocr"},
                    },
                    "resolution": {"body": {"status": "unresolved", "reason": "invalid_text_or_envelope"}},
                }) + "\n",
                encoding="utf-8",
            )

            copy_dir = root / "copied"
            report = lookup_from_unresolved(
                decrypt_dir,
                window_seconds=60,
                copy_to=copy_dir,
                appdata_dir=appdata,
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["status"], "found")
            self.assertEqual(report["unresolved_encrypted_image_count"], 1)
            item = report["items"][0]
            self.assertEqual(item["message_id"], "msgImg1==")
            self.assertEqual(item["binding_status"], "candidate_by_time_window")
            self.assertFalse(item["api_identity_verified"])
            self.assertEqual(item["returned_count"], 1)
            copied_path = Path(item["candidates"][0]["copied_path"])
            self.assertTrue(copied_path.is_file())
            self.assertEqual(copied_path.read_bytes(), GIF_BYTES)

            with self.assertRaises(ImageCacheError) as ctx:
                lookup_from_unresolved(
                    decrypt_dir,
                    window_seconds=60,
                    copy_to=copy_dir,
                    appdata_dir=appdata,
                )
            self.assertEqual(ctx.exception.code, "output_exists")

            overwritten = lookup_from_unresolved(
                decrypt_dir,
                window_seconds=60,
                copy_to=copy_dir,
                overwrite=True,
                appdata_dir=appdata,
            )
            self.assertEqual(overwritten["items"][0]["returned_count"], 1)

    def test_cli_json_output_and_argument_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            appdata = Path(tmp)
            org_dir = appdata / "DingTalk" / "100000001_v2" / "ImageFiles" / "20000001"
            org_dir.mkdir(parents=True)
            img = org_dir / "30000000001_1_sample.png"
            img.write_bytes(PNG_BYTES)
            _set_mtime(img, "2026-12-14 15:16:16")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = image_cache_main([
                    "--around", "2026-12-14 15:16:27",
                    "--window-seconds", "60",
                    "--query", "sample",
                    "--appdata-dir", str(appdata),
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["returned_count"], 1)

            err_buf = io.StringIO()
            with redirect_stdout(err_buf):
                err_rc = image_cache_main([
                    "--around", "2026-12-14 15:16:27",
                    "--start", "2026-12-14 15:00:00",
                    "--appdata-dir", str(appdata),
                ])
            self.assertEqual(err_rc, 1)
            err_payload = json.loads(err_buf.getvalue())
            self.assertFalse(err_payload["ok"])
            self.assertEqual(err_payload["error_code"], "invalid_time_arguments")

    def test_discover_image_dir_supports_v3_prefers_highest_version_and_ignores_tmp(self):
        with tempfile.TemporaryDirectory() as tmp:
            appdata = Path(tmp)
            dt = appdata / "DingTalk"
            v2_org = dt / "2f819ecb97750dc81379_v2" / "ImageFiles" / "30767088"
            v3_org = dt / "2f819ecb97750dc81379_v3" / "ImageFiles" / "30767088"
            tmp_org = dt / "2f819ecb97750dc81379_v3_tmp" / "ImageFiles" / "30767088"
            for p in (v2_org, v3_org, tmp_org):
                p.mkdir(parents=True)

            found_dir, uid, org_id = discover_image_dir(appdata_dir=appdata)
            self.assertEqual(found_dir, v3_org)
            self.assertEqual(uid, "2f819ecb97750dc81379")
            self.assertEqual(org_id, "30767088")


if __name__ == "__main__":
    unittest.main()
