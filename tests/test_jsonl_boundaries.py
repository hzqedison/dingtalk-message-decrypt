"""Synthetic JSONL boundary regressions; no business data or external calls."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import caller_checks
import message_pipeline as pipeline


class JsonlBoundaries(unittest.TestCase):
    def test_caller_roundtrip_preserves_unicode_separators(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rows.jsonl'
            rows = [{'messageId': 'one', 'content': 'a\u0085b\u2028c\u2029d'},
                    {'messageId': 'two', 'content': 'next\nline'}]
            caller_checks.write_rows(path, rows)
            self.assertEqual(caller_checks.read_rows(path), rows)

    def test_raw_input_accepts_lf_and_crlf_without_splitting_text(self):
        for newline in ('\n', '\r\n'):
            with self.subTest(newline=repr(newline)), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'raw.jsonl'
                rows = [{'messageId': 'one', 'content': 'a\u0085b\u2028c\u2029d'},
                        {'messageId': 'two', 'content': 'next\nline'}]
                path.write_bytes((newline.join(json.dumps(r, ensure_ascii=False) for r in rows) + newline).encode())
                self.assertEqual(pipeline.load_inputs([path])[0], rows)

    def test_client_index_preserves_text_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'client.jsonl'
            text = 'a\u0085b\u2028c\u2029d'
            row = dict(evidence_type='native_message_double_read', text=text,
                       text_sha256=pipeline.sha(text), api_message_id='one',
                       api_conversation_id='cid', cipher_sha256='hash',
                       recall_metadata_checked=True, recalled=False)
            caller_checks.write_rows(path, [row])
            self.assertEqual(pipeline.load_client_index([path])[('cid', 'one', 'hash')], [row])


if __name__ == '__main__':
    unittest.main()
