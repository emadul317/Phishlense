"""Basic sanity tests for the walking skeleton."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishlens.parser import parse_email
from phishlens.scoring import analyze, verdict_for
from phishlens.registry import get_modules

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")


def _score(fname):
    email = parse_email(os.path.join(SAMPLES, fname))
    return analyze(email, get_modules())


def test_parser_reads_headers():
    email = parse_email(os.path.join(SAMPLES, "phishing_paypal.eml"))
    assert email.from_domain == "paypal.com"
    assert email.return_path_domain == "secure-paypa1-alert.com"
    assert email.reply_to_domain == "account-security-check.info"


def test_legit_scores_low():
    report = _score("legit_google_classroom.eml")
    assert report.score == 0
    assert report.verdict == "Likely Legitimate"


def test_phishing_auth_flags():
    report = _score("phishing_paypal.eml")
    rule_ids = {f.rule_id for f in report.findings}
    # M1 catches the authentication failures ...
    assert "M1.DMARC_FAIL" in rule_ids
    assert "M1.SPF_SOFTFAIL" in rule_ids
    # ... M1 alone contributes 19 points
    m1 = next(m for m in report.module_results if m.module == "M1 Authentication")
    assert m1.points == 19


def test_m2_identity_flags():
    report = _score("phishing_paypal.eml")
    rule_ids = {f.rule_id for f in report.findings}
    # M2 catches the return-path and reply-to domains not matching paypal.com
    assert "M2.FROM_RETURNPATH_MISMATCH" in rule_ids
    assert "M2.REPLYTO_MISMATCH" in rule_ids
    # with M2 added the paypal sample now clears the "Likely Legitimate" band
    assert report.score >= 25
    assert report.verdict != "Likely Legitimate"


def test_m7_language_flags():
    report = _score("phishing_paypal.eml")
    rule_ids = {f.rule_id for f in report.findings}
    # the paypal subject ("account is limited - verify within 24h") should trip
    # the account-threat, credential and urgency language signals
    assert "M7.ACCOUNT_THREAT" in rule_ids
    assert "M7.CREDENTIAL_LURE" in rule_ids


def test_language_silent_on_legit():
    # M7 must NOT fire on the legitimate sample (keeps false positives at zero)
    report = _score("legit_google_classroom.eml")
    m7 = next(m for m in report.module_results if m.module == "M7 Language")
    assert m7.points == 0


def test_verdict_bands():
    assert verdict_for(0)[0] == "Likely Legitimate"
    assert verdict_for(30)[0] == "Suspicious"
    assert verdict_for(60)[0] == "Likely Phishing"
    assert verdict_for(90)[0] == "Confirmed Phishing"


if __name__ == "__main__":
    import traceback
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for t in tests:
        try:
            t()
            print(f"PASS  {t.__name__}")
            passed += 1
        except Exception:
            print(f"FAIL  {t.__name__}")
            traceback.print_exc()
    print(f"\n{passed}/{len(tests)} tests passed")
    raise SystemExit(0 if passed == len(tests) else 1)
