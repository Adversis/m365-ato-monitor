"""Issue #16: a correct password from a flagged IP on a network that the user did not use before is high.

signin_rating() decides the level and the reason. The journal, the mutes, the email, and the
digest read the result. Without 14 days of network history, the IP check alone decides.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import admin_store
import alerting
import config
import function_app as fa
import journal
import signin_networks
from tests.fakes import FakeTable

USER = "jane@contoso.com"
IP = "203.0.113.9"
HOME_NET = "198.51.100.0/24"
NOW = datetime.now(timezone.utc)
VPN = {"is_suspicious": True, "flags": ["vpn"], "confidence": "medium", "risk_score": 33,
       "org": "VPN Co", "asn": "AS64500", "city": "Amsterdam", "country": "Netherlands"}


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _event(outcome="success", event_id="s1"):
    event = {"Id": event_id, "UserId": USER, "ClientIP": IP, "RecordType": 15,
             "CreationTime": (NOW - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S")}
    if outcome == "success":
        event["Operation"] = "UserLoggedIn"
    else:
        event["Operation"] = "UserLoginFailed"
        event["ErrorNumber"] = "50074" if outcome == "password_ok" else "50126"
    return event


def _row(first_seen=None, history_days=30):
    """A network history row: the user's home network, and the sign-in IP's network if ``first_seen``."""
    nets = {HOME_NET: [_iso(NOW - timedelta(days=20)), _iso(NOW - timedelta(days=1))]}
    if first_seen is not None:
        nets[signin_networks.network_of(IP)] = [_iso(first_seen), _iso(first_seen)]
    return {"since": _iso(NOW - timedelta(days=history_days)), "nets": nets, "recent": [], "asns": {}}


def _rate(event, row, analysis=VPN):
    with patch("signin_networks.view", return_value=row):
        return fa.signin_rating(event, IP, analysis, FakeTable())


class TestRating:

    def test_correct_password_from_a_new_network_is_high(self):
        assert _rate(_event("success"), _row()) == ("high", fa.NEW_NETWORK_REASON)
        assert _rate(_event("password_ok"), _row()) == ("high", fa.NEW_NETWORK_REASON)

    def test_a_network_first_used_in_the_last_hour_is_still_new(self):
        # An attacker's second sign-in: the network is in the history, but only from minutes before.
        assert _rate(_event(), _row(first_seen=NOW - timedelta(minutes=30)))[0] == "high"

    def test_a_known_network_stays_medium(self):
        assert _rate(_event(), _row(first_seen=NOW - timedelta(days=10))) == ("medium", "")

    def test_less_than_14_days_of_history_stays_medium(self):
        assert _rate(_event(), _row(history_days=5)) == ("medium", "")
        assert _rate(_event(), {}) == ("medium", "")

    def test_a_wrong_password_stays_medium(self):
        assert _rate(_event("failed"), _row()) == ("medium", "")

    def test_without_storage_the_ip_check_decides(self):
        assert fa.signin_rating(_event(), IP, VPN, None) == ("medium", "")

    def test_a_high_confidence_ip_is_high_with_no_reason(self):
        assert _rate(_event(), _row(first_seen=NOW - timedelta(days=10)), dict(VPN, confidence="high")) == ("high", "")


@pytest.fixture
def jt():
    table = FakeTable()
    with patch("journal.table_client", return_value=table), \
            patch("geo_monitor.table_client", return_value=FakeTable()):
        yield table


def _alert(row, event=None, events=None):
    with patch("signin_networks.view", return_value=row), \
            patch("function_app.send_suspicious_login_alert", return_value=True) as send, \
            patch("function_app.queue_login_for_digest") as queue:
        assert fa._alert_signin(events if events is not None else FakeTable(), event or _event(), "s1", IP, VPN)
    return send, queue


class TestAlert:

    def test_the_email_and_the_journal_say_why(self, jt):
        send, _ = _alert(_row())
        analysis = send.call_args.args[2]
        assert (analysis["level"], analysis["level_reason"]) == ("high", fa.NEW_NETWORK_REASON)
        row = journal.recent(jt, NOW - timedelta(days=1))[0]
        assert row["severity"] == "high"
        assert fa.NEW_NETWORK_REASON in row["description"]

    def test_a_known_network_sends_a_medium_alert(self, jt):
        send, _ = _alert(_row(first_seen=NOW - timedelta(days=10)))
        assert send.call_args.args[2]["level"] == "medium"
        assert journal.recent(jt, NOW - timedelta(days=1))[0]["severity"] == "medium"

    def test_a_wrong_password_sends_no_email(self, jt):
        with patch.object(config, "LOGIN_ALERT_FAILED", False):
            send, queue = _alert(_row(), _event("failed"))
        send.assert_not_called()
        queue.assert_not_called()
        assert journal.recent(jt, NOW - timedelta(days=1))[0]["status"] == "alert off"

    def test_the_email_setting_still_decides_whether_to_send(self, jt):
        with patch.object(config, "LOGIN_ALERT_CONFIDENCE", "high"):
            send, queue = _alert(_row())
        send.assert_not_called()
        queue.assert_not_called()


class TestDigest:

    def test_a_high_sign_in_waits_for_the_digest(self, jt):
        with patch.object(config, "LOGIN_ALERT_MODE", "digest"), patch.object(config, "LOGIN_DIGEST_HIGH_NOW", False):
            send, queue = _alert(_row())
        send.assert_not_called()
        entry = queue.call_args.args[1]
        assert (entry["level"], entry["reason"]) == ("high", fa.NEW_NETWORK_REASON)

    def test_the_queued_entry_keeps_the_rating_until_the_digest_goes(self, jt):
        import ip_checker
        events = FakeTable()
        with patch.object(config, "LOGIN_ALERT_MODE", "digest"), patch.object(config, "LOGIN_DIGEST_HIGH_NOW", False), \
                patch("signin_networks.view", return_value=_row()), \
                patch("function_app.send_suspicious_login_alert") as send:
            assert fa._alert_signin(events, _event(), "s1", IP, VPN)
        send.assert_not_called()
        entries = ip_checker.read_login_digest(events)
        assert len(entries) == 1
        with patch("alerting._deliver", return_value=True) as deliver:
            alerting.send_login_digest(entries)
        assert " HIGH: 1 suspicious sign-in" in deliver.call_args.args[0]
        assert fa.NEW_NETWORK_REASON in deliver.call_args.args[1]

    def test_with_the_setting_a_high_sign_in_goes_at_once(self, jt):
        with patch.object(config, "LOGIN_ALERT_MODE", "digest"), patch.object(config, "LOGIN_DIGEST_HIGH_NOW", True):
            send, queue = _alert(_row())
        send.assert_called_once()
        queue.assert_not_called()

    def test_with_the_setting_a_medium_sign_in_still_waits(self, jt):
        with patch.object(config, "LOGIN_ALERT_MODE", "digest"), patch.object(config, "LOGIN_DIGEST_HIGH_NOW", True):
            send, queue = _alert(_row(first_seen=NOW - timedelta(days=10)))
        send.assert_not_called()
        queue.assert_called_once()


class TestMutes:

    def _mute(self, **over):
        body = {"type": "suspicious_signin", "user": USER, "rule_name": "", "days": 7, "reason": "Known VPN"}
        body.update(over)
        admin_store.add_mute(FakeTable(), body, "admin@contoso.com", datetime.now(timezone.utc) - timedelta(hours=1))

    def test_a_mute_with_no_network_does_not_hide_it(self, jt):
        self._mute()
        send, _ = _alert(_row())
        send.assert_called_once()

    def test_a_mute_for_one_type_user_and_network_hides_it(self, jt):
        self._mute(asn="AS64500")
        send, _ = _alert(_row())
        send.assert_not_called()
        assert journal.recent(jt, NOW - timedelta(days=1))[0]["status"] == "muted"


class TestEmail:

    def _sent(self, func, *args):
        with patch("alerting._deliver", return_value=True) as deliver:
            func(*args)
        return deliver.call_args.args[0], deliver.call_args.args[1], deliver.call_args.kwargs.get("summary", "")

    def test_a_high_rating_shows_in_the_subject_and_the_body(self):
        analysis = dict(VPN, level="high", level_reason=fa.NEW_NETWORK_REASON)
        subject, body, summary = self._sent(alerting.send_suspicious_login_alert, _event(), IP, analysis)
        assert " HIGH: Suspicious sign-in" in subject
        assert fa.NEW_NETWORK_REASON in body
        assert fa.NEW_NETWORK_REASON in summary          # the webhook text

    def test_with_no_rating_the_ip_check_decides(self):
        subject, body, _ = self._sent(alerting.send_suspicious_login_alert, _event(), IP, VPN)
        assert " MEDIUM: Suspicious sign-in" in subject
        assert "Rated high" not in body

    def test_the_digest_is_high_when_one_sign_in_in_it_is_high(self):
        high = {"user": USER, "ip": IP, "result": "Success", "flags": "vpn", "confidence": "medium",
                "level": "high", "reason": fa.NEW_NETWORK_REASON, "creation_time": "2026-12-07T10:00:00"}
        medium = dict(high, user="sam@contoso.com", level="medium", reason="")
        subject, body, _ = self._sent(alerting.send_login_digest, [high, medium])
        assert " HIGH: 2 suspicious sign-ins" in subject
        assert body.count(fa.NEW_NETWORK_REASON) == 1

    def test_a_digest_entry_queued_before_the_update_still_counts(self):
        old = {"user": USER, "ip": IP, "result": "Success", "flags": "tor", "confidence": "high",
               "creation_time": "2026-12-07T10:00:00"}
        subject, _, _ = self._sent(alerting.send_login_digest, [old])
        assert " HIGH: 1 suspicious sign-in" in subject
