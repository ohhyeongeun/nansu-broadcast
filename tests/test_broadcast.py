import unittest

from nansu import broadcast


class BroadcastTest(unittest.TestCase):
    BODY = "45935913551358625702"

    def test_check_group(self):
        self.assertEqual(broadcast.check_group("12345" "11111"), "23456")

    def test_script_round_trip(self):
        msg = broadcast.Message(self.BODY, call_sign="527", indicator="21878")
        for style in ("script", "groups"):
            text = broadcast.render(msg, style=style)
            back = broadcast.parse(text)
            self.assertEqual(back.body, self.BODY)
            self.assertEqual(back.call_sign, "527")
            self.assertEqual(back.indicator, "21878")

    def test_script_format(self):
        text = broadcast.render(broadcast.Message("45935"), repeat=2)
        self.assertIn("459페지 35번", text)
        self.assertIn("다시 한번 반복하겠습니다.", text)
        self.assertIn("1묶음.", text)

    def test_copy_error_detected(self):
        text = broadcast.render(broadcast.Message(self.BODY), style="groups")
        broken = text.replace("45935", "45936", 1)
        with self.assertRaises(ValueError):
            broadcast.parse(broken)
        self.assertEqual(broadcast.parse(broken, verify=False).body[:5], "45936")

    def test_missing_group_detected(self):
        text = broadcast.render(broadcast.Message(self.BODY), style="groups")
        with self.assertRaises(ValueError):
            broadcast.parse(text.replace("91355 ", "", 1))

    def test_bytes_digits_round_trip(self):
        for data in (b"", b"\x00", bytes(range(256)), b"\xff\xff", b"ab"):
            d = broadcast.bytes_to_digits(data)
            self.assertEqual(len(d) % 5, 0)
            self.assertEqual(broadcast.digits_to_bytes(d), data)

    def test_dummy_looks_like_real(self):
        msg = broadcast.dummy(12, call_sign="301")
        back = broadcast.parse(broadcast.render(msg))
        self.assertEqual(len(back.groups), 12)
        self.assertEqual(back.check, msg.check)
        self.assertNotEqual(broadcast.dummy(12).body, broadcast.dummy(12).body)


if __name__ == "__main__":
    unittest.main()
