from __future__ import annotations

import tkinter as tk
import unittest

from main import CaptchaWidget
from services.captcha import (
    DEFAULT_CAPTCHA_ALPHABET,
    DEFAULT_CAPTCHA_LENGTH,
    CaptchaService,
)


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class CaptchaServiceTests(unittest.TestCase):
    def test_generates_code_from_unambiguous_alphabet(self) -> None:
        service = CaptchaService()
        challenge = service.new_challenge()

        self.assertEqual(len(challenge.code), DEFAULT_CAPTCHA_LENGTH)
        self.assertTrue(all(char in DEFAULT_CAPTCHA_ALPHABET for char in challenge.code))
        for ambiguous in ("0", "O", "1", "I", "L"):
            self.assertNotIn(ambiguous, DEFAULT_CAPTCHA_ALPHABET)

    def test_verify_accepts_case_insensitive_trimmed_input_once(self) -> None:
        service = CaptchaService()
        challenge = service.new_challenge()

        first = service.verify(f"  {challenge.code.lower()}  ")
        self.assertTrue(first.valid)
        self.assertIsNone(first.error_message)
        self.assertFalse(first.requires_refresh)

        replay = service.verify(challenge.code)
        self.assertFalse(replay.valid)
        self.assertTrue(replay.requires_refresh)

    def test_empty_input_does_not_consume_active_challenge(self) -> None:
        service = CaptchaService()
        challenge = service.new_challenge()

        empty = service.verify("   ")
        self.assertFalse(empty.valid)
        self.assertFalse(empty.requires_refresh)

        valid = service.verify(challenge.code)
        self.assertTrue(valid.valid)

    def test_wrong_input_consumes_challenge_and_requests_refresh(self) -> None:
        service = CaptchaService()
        challenge = service.new_challenge()
        wrong = "A" * len(challenge.code)
        if wrong == challenge.code:
            wrong = "B" * len(challenge.code)

        failed = service.verify(wrong)
        self.assertFalse(failed.valid)
        self.assertTrue(failed.requires_refresh)

        second_try = service.verify(challenge.code)
        self.assertFalse(second_try.valid)
        self.assertTrue(second_try.requires_refresh)

    def test_expired_challenge_is_rejected_even_with_correct_code(self) -> None:
        clock = FakeClock(start=50.0)
        service = CaptchaService(ttl_seconds=60.0, clock=clock)
        challenge = service.new_challenge()

        clock.advance(60.1)
        result = service.verify(challenge.code)
        self.assertFalse(result.valid)
        self.assertTrue(result.requires_refresh)
        self.assertIn("caducado", result.error_message or "")

    def test_new_challenge_resets_consumed_state(self) -> None:
        service = CaptchaService()
        first = service.new_challenge()
        self.assertTrue(service.verify(first.code).valid)

        second = service.new_challenge()
        self.assertTrue(service.verify(second.code).valid)

    def test_invalid_configuration_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            CaptchaService(length=0)
        with self.assertRaises(ValueError):
            CaptchaService(alphabet="")
        with self.assertRaises(ValueError):
            CaptchaService(ttl_seconds=0)


class CaptchaWidgetTests(unittest.TestCase):
    def test_widget_renders_and_refreshes_on_wrong_answer(self) -> None:
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tkinter display unavailable: {exc}")
        root.withdraw()
        try:
            service = CaptchaService(length=5)
            widget = CaptchaWidget(root, service=service)
            initial_challenge = service.current_challenge

            self.assertGreater(len(widget.canvas.find_all()), 0)

            wrong = "A" * len(initial_challenge.code)
            if wrong == initial_challenge.code:
                wrong = "B" * len(initial_challenge.code)
            widget.answer.set(wrong)
            failed = widget.verify()
            self.assertFalse(failed.valid)
            self.assertEqual(widget.answer.get(), "")

            refreshed_challenge = service.current_challenge
            self.assertIsNot(refreshed_challenge, initial_challenge)
            widget.answer.set(refreshed_challenge.code.lower())
            succeeded = widget.verify()
            self.assertTrue(succeeded.valid)
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
