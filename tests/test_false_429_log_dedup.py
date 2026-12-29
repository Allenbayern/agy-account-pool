import time
import unittest
from unittest.mock import patch

from agy_follow_lib import quota


def _make_acct(email, now):
    return {
        "email": email,
        "id": "acct-id-1",
        "disabled": False,
        "banned": False,
        "validation_blocked": False,
        "token": {"access_token": "tok", "refresh_token": "ref"},
        "quota": {
            "is_forbidden": False,
            "models": [
                {
                    "name": "gemini-4-argon",
                    "percentage": 80,
                    "reset_time": int(now + 10000),
                    "observed_at": int(now),
                }
            ],
        },
    }


class TestFalse429LogDedup(unittest.TestCase):
    def test_emit_log_false_suppresses_reject_log(self):
        now = int(time.time())
        em = "u1@example.com"
        state = {
            "account_cooldowns": {
                em: {
                    "groups": {
                        "gemini": {
                            "reason": "quota_error_429",
                            "reset_source": "explicit_429",
                            "source_conflict": True,
                            "pending_window_confirm": True,
                            "until": now + 3600,
                            "explicit_until": now + 3600,
                            "set_at": now - 60,
                        }
                    }
                }
            }
        }
        with patch.object(quota, "log") as mock_log:
            quota.reconcile_cooldowns(
                state, {em: _make_acct(em, now)}, "gemini", 0.15, now=now, emit_log=False
            )
        mock_log.assert_not_called()

    def test_permanent_reject_reason_logged_once(self):
        now = int(time.time())
        em = "u2@example.com"
        state = {
            "account_cooldowns": {
                em: {
                    "groups": {
                        "gemini": {
                            "reason": "quota_error_429",
                            "reset_source": "explicit_429",
                            "source_conflict": True,
                            "pending_window_confirm": True,
                            "until": now + 3600,
                            "explicit_until": now + 3600,
                            "set_at": now - 60,
                        }
                    }
                }
            }
        }
        acct = _make_acct(em, now)
        with patch.object(quota, "log") as mock_log:
            quota.reconcile_cooldowns(
                state, {em: acct}, "gemini", 0.15, now=now, emit_log=True
            )
            quota.reconcile_cooldowns(
                state, {em: acct}, "gemini", 0.15, now=now + 600, emit_log=True
            )
        rej_calls = [
            c for c in mock_log.call_args_list if "FALSE_429_HEAL_REJECTED" in str(c)
        ]
        self.assertEqual(len(rej_calls), 1)


if __name__ == "__main__":
    unittest.main()
