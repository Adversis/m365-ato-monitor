# Changelog

The changes in each release. Versions follow `function/version.py`. The release workflow tags `v<VERSION>`.

## Unreleased

- The weekly and monthly reports and the "errors" alert (`alert-<name>-errors`, 5 or more errors in 1 hour) no longer count "Exception encountered while listening to EventStream". The Functions host logs this message each time Azure stops an instance, about 10 times a day. Before, each weekly report showed about 80 errors in a healthy week. `scripts/errors.ps1` already left the message out. The alert changes after `./install.ps1 -Update`.
- An alert below **Lowest severity sent to the webhook** no longer goes to the webhook when the email fails and the app setting `ALERT_DELIVERY` has a value other than `email`, `both`, or `webhook`. Only `both` and `webhook` send to the webhook. Any other value means email only, as before 1.3.0. The log shows a warning for such a value.

## 1.3.0 (2026-12-07)

- A suspicious sign-in alert (the IP is flagged: VPN, proxy, hosting, or high risk) is high when the password was correct (a success, or stopped by MFA or Conditional Access) and the user did not use that network (/24 or /48) before. The email says why. The monitor needs 14 days of sign-in history for the user to tell. A sign-in from a clean IP still sends no alert, also from a new network. A sign-in that sent no email before sends none now.
- A mute with no network does not hide these high sign-in alerts. A mute for one alert type, one user, and one network still hides them.
- New setting **Send high sign-ins at once** (`LOGIN_DIGEST_HIGH_NOW`, off). In digest mode, a high sign-in then goes in its own email at once. Off: it waits for the digest, and the digest subject says HIGH.
- Webhook alerts carry the alert severity: the JSON format has a `severity` field. New setting **Lowest severity sent to the webhook** (`WEBHOOK_MIN_SEVERITY`, default `low`): an alert below it goes by email, and also to the webhook if the email fails.
- The app credential alert says when the new keys have the form of a SAML signing certificate. Single sign-on setup adds such keys, and so can an attacker. The severity stays medium.
- `install.ps1` names the subscription of the run in each `az` call that works on a subscription (`--subscription`). Before, those calls used the default subscription of the Azure CLI. Another terminal can change that default while the script runs.
- CI runs the PSScriptAnalyzer security rules on `install.ps1` and `scripts/*.ps1`. The dev container pins PSScriptAnalyzer 1.25.0.
- CodeQL also checks the GitHub Actions workflows.
- New tests with records that an attacker can make (`tests/test_must_alert.py`). Each must alert. The first two: an allowed sender domain that starts with `-`, and a real record of a SAML signing certificate added to an app.

## 1.2.1 (2026-12-07)

- `install.ps1` with `-MailSendScope mailbox`, started as a script file (`pwsh ./install.ps1`, for example from bash or zsh), no longer stops at the management UI app with "The term 'Set-ServicePrincipal' is not recognized". With `-UpdateAll`, the next installation also stopped, at the monitor app. Exchange Online has a cmdlet with the name of an installer function, and `Disconnect-ExchangeOnline` removed the function.
- The installer loads only the Exchange Online cmdlets that it uses (`Connect-ExchangeOnline -CommandName`). Then no other Exchange Online cmdlet can replace a function of the installer.
- `install.ps1 -DryRun` no longer stops with "(ResourceNotFound)" when the monitor app or the managed identity exists but a resource that the run would make does not, for example the action group. The dry run shows the role assignment as a plan line.
- The text about the response permissions is correct now. Management UI admins can use the response actions on the user page as soon as the permissions are granted. Only the automatic response stays off until you turn it on. Before, the help and the docs said that the actions stay off.

## 1.2.0 (2026-12-07)

- After an install from your computer, the installer asks whether to sign out of the Azure CLI. Enter signs out. The Azure CLI keeps a sign-in token in a file on the computer, and software that reads it can act as your account. The installer does not ask in Azure Cloud Shell or with `-Yes`.
- The install ends with a summary: the management UI address, the alert mailbox, how the monitor sends email, the response actions, the automatic response, the proxycheck.io key, and the next steps. `/api/status` reports the automatic response settings (`config.automatic_response`).
- At the plan, Enter continues (`Continue? [Y/n]`). Before, Enter stopped the install.
- The Mail.Send question and the response question use fewer words. Choice 1 says "Higher risk". Choice 2 says "Tightly scoped". The response question says that the automatic response is off by default.
- The install instructions start with Azure Cloud Shell. It needs no tools on your computer: paste three commands, then answer the questions.
- A first install shows preflight lines before it makes a change: the Azure role, the Entra ID role, the permission to register applications, and (for the alert mailbox scope) the Exchange role. Each line is `passed`, `failed`, or `not verified`. If a line failed, the installer asks whether to continue.
- If you give no `-Location`, the installer shows the regions with Flex Consumption before it asks.
- Each release has the SHA-256 of its source archive. The release notes start with the lines that download the release in Azure Cloud Shell, compare the SHA-256, and start the installer.
- `install.ps1` and `./install.ps1 -Verify` end with five readiness lines: infrastructure, authorization, monitor, detection self-test, and email. A line is `ready` only if a check showed it. A check that did not run is `not verified`. With `-Verify`, the exit code is 1 if a line failed. Before, it was always 0.
- `./install.ps1 -Verify -SendTestEmail` sends one test email. After an install, the script offers one test email, not one for each alert type. `-SendTestAlerts` still sends one for each alert type.
- `-Verify` reports a Graph `Mail.Send` grant on an installation that is set to the alert mailbox only.
- The installer shows the `-Verify` command with the subscription ID. The command finds the installation from a new session, for example in Azure Cloud Shell.
- If the Azure CLI is missing, `install.ps1` asks to install it (winget on Windows, Homebrew on macOS). If the Azure CLI is older than 2.60, it asks to run `az upgrade`. With `-Yes` it does not ask. With `-DryRun` it shows the command and stops.
- `install.ps1` registers the Azure resource providers at the same time. In a new subscription, the wait is the time of the slowest registration, not the sum of all five.
- The install instructions start with the PowerShell 7 install on Windows (winget).
- A first install asks how the monitor can send email. The default is now Graph `Mail.Send` for every mailbox (`-MailSendScope tenant`), with no Exchange Online sign-in. Before, the default was `mailbox`, which needs an Exchange Online sign-in with a device code. Answer 2, or `-MailSendScope mailbox`, limits Mail.Send to the alert mailbox. An installation keeps its scope.
- Getting Started has a quick install: one command with `-Yes`, which uses the defaults and asks no questions.
- `install.ps1` offers your own account as the alert mailbox only if it has an email address. It stops before any change when the alert mailbox is an account with no mailbox, for example an admin account with no license. Such an account has no email address, no proxy address, and no Exchange Online license. The docs show how to make a shared mailbox.
- Update the Microsoft 365 server ranges to the Microsoft lists of 23 November 2026: 5 prefixes removed, 5 added. The session and mail access checks skip records from these ranges.
- Skip HxService backend REST mail reads with the same narrow relay checks as Copilot. This removes backend-IP session alerts when Graph ownership lookup is unavailable. Sign-ins and direct client access still count.
- Apply the same REST mail-read relay checks to QueryFormulationService, Microsoft Teams Services, GroupsRemoteApiRestClient, and ContactsInferencingEmailProcessor. An app ID alone does not exclude a record.

## 1.1.1 (2026-11-24)

- Skip Copilot backend REST mail-read records in session and mail-access checks even when Graph cannot identify the app's owner. The record must identify the Copilot API as the relay. Sign-ins and direct client access still count.
- Session alerts separate observed activity from possible causes. Email and webhook alerts include observation times, elapsed time, client and app details, and both the network provider and organisation when available. Webhooks also summarize related alerts. Alert severity is unchanged.
- Raise dependency minimum versions to address reported vulnerabilities. Pin CI security tools by hash. Keep the dev container on Python 3.12. Include the provenance file with public release archives.
- Document the rulesets on main and release tags.

## 1.1.0 (2026-11-19)

Detection:

- MFA method changes: the alert shows the old and new methods. A change that keeps the same number of methods alerts. A reset to no methods is listed with no email. The learning period is quiet, and 30 days of past sign-ins load once after the update.
- IP reputation moves to proxycheck.io v3. Alerts show the VPN or proxy service, the hostname, and the attacks that proxycheck.io recorded. A proxy is medium, and high with recorded attacks. Cloud hosts show as hosting, not VPN.
- Exchange `SERVICE\` accounts are skipped as service actors.
- An MFA change after a sign-in from a new network of a provider (ASN) that the user signed in from before, from a clean IP, sends no email (a phone on a mobile carrier).
- Webhook alerts name the source network.
- IP lookups go to proxycheck.io in batches of up to 1,000 IPs (100 without a key).

Management UI:

- Overview > Failed sign-ins: 7 days of failed sign-ins from all IPs (password spraying). No alerts.
- Alerts show how long before the alert the event happened, and how long a session has existed.
- A mute that names one alert type, one user, and one network also hides high alerts.
- Opt-in: end the UI session of a blocked or revoked admin (`UI_ACCOUNT_CHECK`). `install.ps1 -UiSessionHours` sets the sign-in length.
- Layout: long user names, the Overview cards, and the Access card.

Security and CI:

- `install.ps1 -HostLogs warnings`: about 85% less log volume (the Functions host logs warnings only).
- bandit in CI. CodeQL, OpenSSF Scorecard, and attested release archives in a public repository.
- Docs: a diagram of the architecture and its controls (docs/SECURITY.md), a comparison with Entra ID P2, revoke timing (continuous access evaluation), cost by tenant size, and the roles needed to install.

## 1.0.0

First version with the update check.
