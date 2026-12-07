<img src="docs/images/logo.svg" alt="M365 ATO Monitor owl logo" width="112" height="112" align="right">

# M365 ATO Monitor

[![CI](https://github.com/Adversis/m365-ato-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Adversis/m365-ato-monitor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB)
![Azure Functions Flex Consumption](https://img.shields.io/badge/Azure%20Functions-Flex%20Consumption-0078D4)
![No Entra ID P2 needed](https://img.shields.io/badge/Entra%20ID%20P2-not%20needed-success)

M365 ATO Monitor detects signs of account takeover in Microsoft 365. It runs in your Azure subscription and needs no Entra ID P2 or Defender license.

> [!IMPORTANT]
> The monitor checks for new audit records every 2 minutes. Alerts and automatic responses start only after Microsoft publishes the record. Some records take hours to arrive.

[Install](#install) · [What it detects](#what-it-detects) · [Detection limits](#what-it-does-not-detect) · [Documentation](#documentation)

![Management UI overview](docs/images/management-ui.png)

## How it works

An Azure Function reads the unified audit log with a managed identity. It checks IP reputation with proxycheck.io. Each alert email gives investigation steps and lists other alerts for the user from the last 24 hours. The findings journal keeps alerts for 90 days.

### Example alert

<img src="docs/images/example-signin-alert.png" alt="Example suspicious sign-in alert with IP details, investigation steps, and a link to the affected user." width="600">

## Requirements

- A Microsoft 365 commercial tenant with [unified audit logging](docs/GETTING_STARTED.md#unified-audit-logging) on.
- An Azure subscription in the same tenant and a region with Flex Consumption.
- An alert mailbox in the tenant: a licensed mailbox or a shared mailbox (free). It is not the account that installs. See [Alert mailbox](#alert-mailbox).
- A place to run the installer:
  - [Azure Cloud Shell](https://shell.azure.com), in the browser. You install nothing on your computer.
  - Or your computer, with PowerShell 7.2 or later and Azure CLI 2.60 or later. Windows PowerShell 5.1, which comes with Windows, is not sufficient. If the Azure CLI is missing or too old, the installer asks to install or upgrade it.
- An account with the [required Azure and Entra roles](docs/GETTING_STARTED.md#roles-for-the-person-who-installs). This account installs. It needs no mailbox.

### Alert mailbox

Two accounts have a part in the install. They can be the same account, but often they are not.

- **The account that installs.** Your admin account. It needs the roles. It needs no mailbox and no license.
- **The alert mailbox** (`-AdminEmail`). The monitor sends every alert email as this mailbox, to this mailbox. It needs a mailbox. It needs no roles.

An admin account often has no license, and then it has no mailbox. Do not use such an account as the alert mailbox. The installer checks the alert mailbox before it makes a change.

A shared mailbox for the security team is a good alert mailbox. It is free and needs no license. A group cannot be the alert mailbox. To make a shared mailbox:

1. Open the [Microsoft 365 admin center](https://admin.microsoft.com). Go to **Teams & groups** > **Shared mailboxes**. Select **Add a shared mailbox**.
2. Enter a name, for example `Security Alerts`. The name gives the email address. To use another address, change it, for example to `security@contoso.com`. Select **Save changes**.
3. Select **Add members to this mailbox**. If you cannot add members yet, wait some minutes. Add the people who read the alerts. The mailbox shows in their Outlook after they restart Outlook.
4. Use the address as `-AdminEmail`.

Details: [Create a shared mailbox](https://learn.microsoft.com/microsoft-365/admin/email/create-a-shared-mailbox) (Microsoft).

## Install

### In Azure Cloud Shell

Azure Cloud Shell is a terminal in the browser. It has PowerShell 7, the Azure CLI, and Git, and it is signed in to Azure. You install nothing on your computer.

1. Open [Azure Cloud Shell](https://shell.azure.com). Sign in with the account that installs.
2. Select **PowerShell**.
3. The first time, Cloud Shell shows **Getting started**. Select **No storage account required** and your subscription. Do not select **Use an existing private virtual network**. Then select **Apply**.
4. Paste these commands:

   ```powershell
   git clone https://github.com/Adversis/m365-ato-monitor.git
   cd m365-ato-monitor
   ./install.ps1
   ```

5. Answer the questions. To use the default in the brackets, press Enter.
6. Check the preflight lines and the plan. Then answer **Continue?**.

Cloud Shell ends a session after 20 minutes with no input, and it keeps no files. If the session ends during the install, do the steps again. The installer checks what exists and continues. See [Install from Azure Cloud Shell](docs/GETTING_STARTED.md#install-from-azure-cloud-shell).

To install a release, use the lines at the top of the [release page](https://github.com/Adversis/m365-ato-monitor/releases/latest). They also compare the SHA-256 of the download.

### On your computer

> [!CAUTION]
> After an install from your computer, sign out of the Azure CLI. The installer asks at the end. The Azure CLI keeps your sign-in token in a file on the computer. Software that reads the file can act as your account. For a Global Administrator, that is control of the tenant. Azure Cloud Shell keeps no token on your computer.

1. Install PowerShell 7. On Windows:

   ```powershell
   winget install --id Microsoft.PowerShell --source winget
   ```

   Then open a new **PowerShell 7** window (`pwsh`). PowerShell 7 does not replace Windows PowerShell 5.1, and the installer does not run in Windows PowerShell 5.1. For macOS, Linux, and an upgrade of an older PowerShell 7, see [Tools](docs/GETTING_STARTED.md#tools).

2. In PowerShell 7, run the following commands. Replace the example mailbox and region with your own values.

   ```powershell
   git clone https://github.com/Adversis/m365-ato-monitor.git
   cd m365-ato-monitor
   ./install.ps1 -AdminEmail security@contoso.com -Location eastus
   ```

   If the Azure CLI is missing, the installer asks to install it (winget on Windows, Homebrew on macOS). If it is older than 2.60, the installer asks to upgrade it.

   To install with the defaults and no questions, use `./install.ps1 -AdminEmail security@contoso.com -Yes`. With `-Yes`, the installer does not wait for you to check the plan. It gives the app `Mail.Send` for every mailbox and the response permissions. Read [Quick install](docs/GETTING_STARTED.md#quick-install) before you use it.

### What the installer asks and checks

The installer asks for the Azure region and the alert mailbox. It does not ask for a value that you give as a parameter.

On a first install, the installer asks how the monitor can send email:

| Choice | Result |
|---|---|
| 1 (the default) | As any mailbox in the tenant (Graph `Mail.Send`). Fastest. Higher risk: the app can send as any user |
| 2 | As the alert mailbox only. Tightly scoped. It adds one sign-in to Exchange Online, which needs Exchange Administrator or Global Administrator |

On a first install, the installer also checks your Azure and Entra ID roles before it makes a change (the preflight). If a line shows `failed`, the installer asks whether to continue.

Check the tenant, mailbox, and permissions in the plan before you continue. At **Continue?**, Enter continues.

The install ends with a summary: the management UI address, how the monitor sends email, the response actions, the automatic response, and the proxycheck.io key. Use `-DryRun` to preview the changes. Follow [Getting Started](docs/GETTING_STARTED.md) for each step and for troubleshooting.

### Install in another tenant

Run one installation per tenant. Use `-Tenant <domain>` to select it. Use `-List` to see saved installations and `-UpdateAll` to update them. See [Install in another tenant](docs/GETTING_STARTED.md#install-in-another-tenant).

## After installation

Run `./install.ps1 -Verify` to check the setup and run the detector self-test. It ends with five readiness lines. Add `-SendTestEmail` to send one test email, or `-SendTestAlerts` to send a test email for each alert type. See [what to expect after installation](docs/GETTING_STARTED.md#4-after-installation).

## Automatic response

Automatic response is off by default. With the required permissions, the monitor can revoke sessions, block sign-in, or turn off a malicious inbox rule. Configure these actions in **Settings > Automatic response**. See [Respond automatically to account-takeover alerts](docs/HOW_TO.md#respond-automatically-to-account-takeover-alerts).

## Management UI

Open the `/api/manage` link that the installer prints. Sign in with the account that installed the monitor. Use **Overview** to check health, **Alerts** to triage findings, and **Users** to investigate an account. See [How-To](docs/HOW_TO.md#where-to-change-what) for settings, access, and response actions.

## What it detects

| Detection | Examples | Severity |
| --- | --- | --- |
| Inbox rules | Forward to an external address; move mail to a folder that users seldom open; hide mail about payments or security; a rule named `..`. A rule that only deletes mail sends email only with another sign of takeover | High or medium |
| Mailbox forwarding | Forwarding to an external address (high) or an internal address (medium) | High or medium |
| Mail flow (transport) rules | External BCC or redirect; skip spam filtering | High or medium |
| OAuth consent | An app gets mailbox, file, or directory access, such as `Mail.Read` or `full_access_as_app` | High |
| MFA changes | A method added or replaced, or the default method changed, on an account that already has MFA; per-user MFA turned off. A method change sends email only after another alert, or after a sign-in from a new network. All methods removed: listed, no email | High or medium |
| Admin roles | Global Administrator or another admin role assigned | High or medium |
| Mailbox delegation | Full Access or Send As granted; a folder shared with everyone | Medium |
| App credentials | A secret or certificate added to an app registration | Medium |
| Domains and federation | Federation set on a domain; a domain added | High or medium |
| Protection turned off | Unified audit logging off; external auto-forwarding allowed; an anti-phishing policy removed | High or medium |
| Risky sign-in methods | Legacy authentication (password only, no MFA); device code sign-in; an attack tool or a scripting library in the user agent | High or medium |
| Suspicious sign-in IP | A sign-in from a VPN, Tor, proxy, or hosting address | Low to high |
| New country | A successful sign-in from a country that is new for the user. The monitor learns each user's countries for 14 days first | High |
| Stolen session | One sign-in session used from two countries, or used in the same country from a VPN, proxy, hosting, or Tor IP that did not sign in | High or medium |
| Mail access from a risky IP | Mail read or sent from a VPN, proxy, hosting, or new-country IP that did not sign in as the user in the last 7 days | High or medium |

IP reputation or a new country can raise the severity of a finding. Wrong-password attempts in suspicious sign-in, attack-tool, and automation-client detections send email only when **Email failed sign-ins** is on. A sign-in stopped by MFA or Conditional Access can still alert when this setting is off.

How each check works: [Architecture](docs/ARCHITECTURE.md#compromise-check). How to investigate each alert: [Alert Triage](docs/TRIAGE.md).

## What it does not detect

The monitor can miss a sign-in or stolen session from a residential IP in the user's country. Mail access checks need audit records for the action and a client IP. See [Detection limits](docs/ARCHITECTURE.md#detection-limits) for the full list.

## Cost

The software is free under the MIT license. Azure charges are about $1.50 per month for a tenant with fewer than 100 users, and a few dollars at 1,000 users. See [Costs](docs/ARCHITECTURE.md#costs) for what affects your bill.

## Documentation

- [Getting Started](docs/GETTING_STARTED.md) for installation and troubleshooting.
- [How-To Guide](docs/HOW_TO.md) for settings, updates, and common tasks.
- [Alert Triage](docs/TRIAGE.md) for investigation and response steps.
- [Documentation index](docs/INDEX.md) for technical references and development.
- [Changelog](CHANGELOG.md) for release changes.

## License

MIT
