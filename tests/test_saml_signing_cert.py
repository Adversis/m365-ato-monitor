"""A SAML token-signing certificate gets a note in the app credential alert.

Setting up SAML single sign-on adds a token-signing certificate to the service principal. The audit
record ("Add service principal credentials.") then lists a Sign key and its public Verify half with
the certificate's name. When a record adds only that pair, the app_credential alert keeps its text
and adds a note. Any other key, or a value that does not parse, gives the alert with no note.
"""

import json
from datetime import datetime, timezone

import pytest

import compromise_detector as cd

SP = "11111111-1111-4111-8111-111111111111"
APP_ID = "22222222-2222-4222-8222-222222222222"
SIGN = ("[KeyIdentifier=33333333-3333-4333-8333-333333333333,KeyType=X509CertAndPassword,"
        "KeyUsage=Sign,DisplayName=CN=Example SSO]")
VERIFY = ("[KeyIdentifier=44444444-4444-4444-8444-444444444444,KeyType=AsymmetricX509Cert,"
          "KeyUsage=Verify,DisplayName=CN=Example SSO]")
SECRET = ("[KeyIdentifier=55555555-5555-4555-8555-555555555555,KeyType=Password,"
          "KeyUsage=Verify,DisplayName=backdoor]")
CLIENT_CERT = ("[KeyIdentifier=66666666-6666-4666-8666-666666666666,KeyType=AsymmetricX509Cert,"
               "KeyUsage=Verify,DisplayName=CN=client]")


def _keys(*entries) -> str:
    return json.dumps(list(entries), indent=1).replace("\n", "\r\n")


def record(new, old=()):
    return {
        "Id": f"r-{len(new)}-{len(old)}", "RecordType": 8,
        "CreationTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
        "Operation": "Add service principal credentials.", "Workload": "AzureActiveDirectory",
        "ResultStatus": "Success", "ObjectId": APP_ID, "UserId": "admin@contoso.com", "UserType": 0,
        "ModifiedProperties": [
            {"Name": "KeyDescription", "NewValue": _keys(*new), "OldValue": _keys(*old) if old else "[]"},
            {"Name": "Included Updated Properties", "NewValue": "KeyDescription", "OldValue": ""},
        ],
        "Actor": [{"ID": "admin@contoso.com", "Type": 5}],
        "Target": [{"ID": f"ServicePrincipal_{SP}", "Type": 2}, {"ID": SP, "Type": 2},
                   {"ID": "ServicePrincipal", "Type": 2}, {"ID": "Example SSO app", "Type": 1},
                   {"ID": APP_ID, "Type": 2}],
    }


def one(event):
    found = cd.detect_app_credentials([event])
    assert len(found) == 1 and found[0]["type"] == "app_credential" and found[0]["severity"] == "medium"
    return found[0]


ALERT = "An app credential gives access that does not need a user sign-in or MFA."
NOTE = "The new keys have the form of a SAML signing certificate."


def saml(event) -> bool:
    return cd._adds_token_signing_certificate(event)


def test_signing_pair_gets_the_note():
    description = one(record([SIGN, VERIFY]))["description"]
    assert description.startswith("A secret or certificate was added to the service principal 'Example SSO app'.")
    assert ALERT in description and NOTE in description
    assert "An attacker can add the same keys. Confirm with the person who made the change." in description
    assert "CN=Example SSO" not in description          # the name comes from the record: not in the text
    assert saml(record([SIGN, VERIFY]))


def _key(kind, usage, name="CN=Example SSO", key_id="77777777-7777-4777-8777-777777777777"):
    return f"[KeyIdentifier={key_id},KeyType={kind},KeyUsage={usage},DisplayName={name}]"


SIGN_2 = _key("X509CertAndPassword", "Sign", name="CN=Second", key_id="88888888-8888-4888-8888-888888888888")
VERIFY_2 = _key("AsymmetricX509Cert", "Verify", name="CN=Second", key_id="99999999-9999-4999-8999-999999999999")


@pytest.mark.parametrize("new", [
    [SECRET], [CLIENT_CERT], [SIGN, VERIFY, SECRET], [SIGN, CLIENT_CERT],
    [SIGN],                                                            # no public half
    [VERIFY],                                                          # no private key
    [SIGN, _key("Password", "Verify")],                                # a client secret with the same name
    [_key("Password", "Sign"), VERIFY],                                # a Sign key that is not a certificate
    [SIGN, _key("AsymmetricX509Cert", "Encrypt")],
    [SIGN, _key("AsymmetricX509Cert", "Verify", name="CN=Other")],     # names do not match
    [SIGN, VERIFY, SIGN_2, VERIFY_2],                                  # two pairs
])
def test_any_other_key_gets_no_note(new):
    assert not saml(record(new))
    description = one(record(new))["description"]
    assert ALERT in description and "SAML" not in description


def test_keys_that_were_there_before_are_ignored():
    # The signing pair already existed; this record adds a client secret.
    event = record([SIGN, VERIFY, SECRET], old=[SIGN, VERIFY])
    assert not saml(event)
    assert "SAML" not in one(event)["description"]


def test_single_sign_on_on_an_app_with_a_client_certificate():
    # The app already had a client certificate; this record adds only the signing pair.
    assert saml(record([CLIENT_CERT, SIGN, VERIFY], old=[CLIENT_CERT]))


def test_a_key_that_was_there_before_does_not_complete_a_pair():
    # The public half existed already; this record adds only a Sign key.
    assert not saml(record([SIGN, VERIFY], old=[VERIFY]))


def test_a_display_name_cannot_add_a_key():
    # A client certificate whose display name holds the text of a Sign entry is still one key.
    name = "CN=x],[KeyIdentifier=y,KeyType=X509CertAndPassword,KeyUsage=Sign,DisplayName=CN=x"
    event = record([_key("AsymmetricX509Cert", "Verify", name=name)])
    assert not saml(event)
    assert "SAML" not in one(event)["description"]


@pytest.mark.parametrize("value", ['["[KeyIdentifier=3', "not json", '{"a": 1}', "[1, 2]", "5", "null"])
def test_a_value_that_does_not_parse_gets_no_note(value):
    for field in ("NewValue", "OldValue"):
        event = record([SIGN, VERIFY])
        event["ModifiedProperties"][0][field] = value
        assert not saml(event)
        assert "SAML" not in one(event)["description"]


def test_a_value_that_raises_still_alerts():
    event = record([SIGN, VERIFY])
    event["ModifiedProperties"][0]["NewValue"] = "[" * 100000 + "]" * 100000
    assert "SAML" not in one(event)["description"]


def test_app_registration_credentials_get_no_note():
    event = record([SIGN, VERIFY])
    event["Operation"] = "Update application – Certificates and secrets management "
    assert "SAML" not in one(event)["description"]


def test_a_record_without_key_details_alerts_as_before():
    event = record([SIGN, VERIFY])
    event["ModifiedProperties"] = []
    assert not saml(event)
    assert "SAML" not in one(event)["description"]


def test_a_real_record_from_saml_setup_gets_the_note():
    """The record that SAML setup in a test tenant wrote (Graph addTokenSigningCertificate)."""
    from pathlib import Path
    event = json.loads((Path(__file__).parent / "records" / "app_credential_saml_signing_certificate.json").read_text())
    finding = one(event)
    assert finding["severity"] == "medium"
    assert NOTE in finding["description"]
    assert saml(event)
