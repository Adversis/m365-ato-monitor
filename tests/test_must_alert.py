"""Records that must always alert.

Each case is a record that an attacker can make. A change that hides one of these alerts, or
lowers its severity, fails here. Do not remove a case, and do not lower the severity of a
case, to make a change pass.

When a change hides or lowers an alert for some records, add a case: the record that an
attacker makes to get the same treatment.

The files in tests/records are real records from the Office 365 Management Activity API (a
test tenant). The tenant's identifiers are replaced.
"""

import json
from pathlib import Path

import pytest

import function_app

_RECORDS = Path(__file__).parent / "records"
_RANK = {"medium": 1, "high": 2}


def _record(name: str) -> dict:
    return json.loads((_RECORDS / name).read_text(encoding="utf-8"))


def _exchange_admin(operation: str, **params) -> dict:
    return {"Id": f"must-alert-{operation}", "RecordType": 1, "Workload": "Exchange", "Operation": operation,
            "ResultStatus": "True", "UserId": "admin@contoso.com", "UserType": 2, "ClientIP": "198.51.100.7",
            "CreationTime": "2026-01-15T10:15:00",
            "Parameters": [{"Name": k, "Value": v} for k, v in params.items()]}


# (name, record, alert type, lowest severity, text that the alert must show)
CASES = [
    # An allowed domain can start with "-" (DNS accepts it: RFC 2181, section 11). The record of
    # a removed domain has the same form, so the form cannot hide the alert.
    ("spam filter allow list, domain that starts with a hyphen",
     _exchange_admin("Set-HostedContentFilterPolicy", Identity="Default", AllowedSenderDomains="-a.evil.example"),
     "mail_protection_weakened", "medium", "-a.evil.example"),
    # SAML single sign-on setup adds a signing certificate as a Sign key and a Verify key. An
    # attacker who can change the app adds the same pair, so the pair cannot hide the alert.
    ("app credential, the key pair of a SAML signing certificate",
     _record("app_credential_saml_signing_certificate.json"),
     "app_credential", "medium", "contoso-saml-app"),
]


@pytest.mark.parametrize("name, record, alert_type, severity, text", CASES, ids=[c[0] for c in CASES])
def test_record_alerts(name, record, alert_type, severity, text):
    findings = [f for detector in function_app._DETECTORS for f in detector([record])]
    matches = [f for f in findings if f["type"] == alert_type]
    assert matches, f"no {alert_type} alert for: {name}"
    best = max(matches, key=lambda f: _RANK.get(f["severity"], 0))
    assert _RANK.get(best["severity"], 0) >= _RANK[severity], (
        f"{name}: severity {best['severity']}, expected {severity} or higher")
    assert text in best["description"], f"{name}: the alert does not show {text!r}"


def test_cases_have_a_known_severity():
    assert all(severity in _RANK for _, _, _, severity, _ in CASES)
