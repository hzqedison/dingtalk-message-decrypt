import unittest
from message_pipeline import plaintext


class RichMentionPlaintextTests(unittest.TestCase):
    def test_only_complete_numeric_mention_pairs_are_allowed(self):
        for text in ('正文', '加密接口已关闭', '请\x0212345678901234567\x01确认', '\x021\x01\x022\x01', '正文\n\t下一行'):
            with self.subTest(text=repr(text)):
                self.assertTrue(plaintext(text))
        for text in ('', ' ', '\x02x\x01', '\x021', '1\x01', '\x021\x01\x00', '\x021\x01\x03', '\ud800', '1_1_abcdef', '[加密消息]', '该消息已撤回'):
            with self.subTest(text=repr(text)):
                self.assertFalse(plaintext(text))
