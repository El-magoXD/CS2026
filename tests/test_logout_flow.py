from __future__ import annotations

import unittest
from unittest.mock import Mock, patch

import main


class LogoutFlowTests(unittest.TestCase):
    def test_logout_revokes_session_and_destroys_window(self) -> None:
        app = Mock()
        app.session = object()
        app.private_key = object()
        app.logged_out = False

        with patch("main.messagebox.askyesno", return_value=True):
            with patch("main.logout_remote_user") as logout:
                main.CryptoApp._logout(app)
                logout.assert_called_once_with(app.session)

        self.assertIsNone(app.private_key)
        self.assertTrue(app.logged_out)
        app.destroy.assert_called_once_with()

    def test_logout_failure_keeps_window_open_and_reports_error(self) -> None:
        app = Mock()
        app.session = object()
        app.private_key = object()
        app.logged_out = False

        with patch("main.messagebox.askyesno", return_value=True):
            with patch(
                "main.logout_remote_user",
                side_effect=RuntimeError("API error"),
            ):
                with patch("main.messagebox.showerror") as showerror:
                    main.CryptoApp._logout(app)
                    showerror.assert_called_once()

        self.assertIsNotNone(app.private_key)
        self.assertFalse(app.logged_out)
        app.destroy.assert_not_called()

    def test_successful_logout_returns_to_login(self) -> None:
        logged_in = Mock()
        logged_in.session = object()
        cancelled = Mock()
        cancelled.session = None
        app = Mock()
        app.logged_out = True

        with patch(
            "main.AccountLoginDialog",
            side_effect=[logged_in, cancelled],
        ) as login:
            with patch("main.CryptoApp", return_value=app):
                main.main()

        self.assertEqual(login.call_count, 2)
        app.mainloop.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
