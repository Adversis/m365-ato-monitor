# Contributing

Thanks for your help.

- For a change to what the monitor detects, how it rates an alert, or what the installer grants, open an issue first.
- Keep each pull request to one change. Add a test for each change of behavior.
- Run `make docker-check` before you push.
- Do not edit `CHANGELOG.md` or `function/version.py`. We update them at release time.
- Do not remove a case from `tests/test_must_alert.py` or lower its severity. If your change hides or lowers an alert for some records, add a case for the record an attacker would make to get the same result.
- Report a security problem privately through [GitHub security advisories](https://github.com/Adversis/m365-ato-monitor/security/advisories/new), not in a public issue.

We may fix the problem in our own pull request instead. Then we credit you as co-author.
