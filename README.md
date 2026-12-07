<img src="docs/images/logo.svg" alt="M365 ATO Monitor owl logo" width="112" height="112" align="right">

# M365 ATO Monitor

[![CI](https://github.com/Adversis/m365-ato-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Adversis/m365-ato-monitor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB)
![Azure Functions Flex Consumption](https://img.shields.io/badge/Azure%20Functions-Flex%20Consumption-0078D4)
![No Entra ID P2 needed](https://img.shields.io/badge/Entra%20ID%20P2-not%20needed-success)

M365 ATO Monitor is a free, self-hosted security monitoring tool that detects signs of account takeover (ATO) and business email compromise (BEC) in Microsoft 365.

It runs in your Azure subscription, monitors Microsoft 365 activity, and sends email alerts when it detects suspicious behavior. It can also take [automatic action](#automatic-response) to contain compromised accounts.

- Designed for Microsoft 365 tenants, including Business Basic and Business Standard.
- No Entra ID P1, P2, Defender, or Sentinel required.
- Runs entirely in your Azure subscription.
- Costs approximately $1.50 per month in Azure charges for tenants with fewer than 100 users. See [Cost](#cost).
- Free and open source under the [MIT license](LICENSE).

> [!IMPORTANT]
> The monitor checks for new audit records every two minutes. However, Microsoft can take several hours to publish some records. Alerts and automatic responses depend on when these records become available, so detection is not always in real time.

[Installation](#installation) · [What it detects](#what-it-detects) · [Detection limits](#what-it-does-not-detect) · [Documentation](#documentation)

![Management UI overview](docs/images/management-ui.png)

## How it works

The monitor runs as an Azure Function and uses a managed identity to read the Microsoft 365 unified audit log. It analyzes audit events for signs of account takeover and uses [proxycheck.io](https://proxycheck.io) to evaluate IP address reputation.

When the monitor detects suspicious activity, it sends an email containing:

- A description of the suspicious activity.
- Relevant information about the affected account.
- Recommended investigation steps.
- Other alerts associated with the account in the past 24 hours.

The monitor stores findings for 90 days. A web-based [management interface](#management-ui) allows you to review alerts, investigate users, configure settings, and check the health of your installation.

### Example alert

<img src="docs/images/example-signin-alert.png" alt="Example suspicious sign-in alert with IP details, investigation steps, and a link to the affected user." width="600">

## Requirements

Before installing, make sure you have:

- A commercial Microsoft 365 tenant with [unified audit logging](docs/GETTING_STARTED.md#unified-audit-logging) enabled.
- An [Azure subscription](docs/GETTING_STARTED.md#azure-subscription) in the same tenant.
- An [Azure region](docs/GETTING_STARTED.md#azure-region) that supports Azure Functions Flex Consumption.
- An administrator account with the [required Azure and Entra ID roles](docs/GETTING_STARTED.md#roles-for-the-person-who-installs).
- A licensed or shared mailbox for receiving alerts. See [Choose an alert mailbox](#choose-an-alert-mailbox).

We recommend installing through [Azure Cloud Shell](#option-1-azure-cloud-shell-recommended). It includes the necessary tools and does not require you to install software on your computer.

If you prefer to install locally, you will need PowerShell 7.2 or later, Azure CLI 2.60 or later, and Git. See [Tools](docs/GETTING_STARTED.md#tools).

### Choose an alert mailbox

The monitor uses two account roles during installation and operation:

| Account | Purpose | Requirements |
|---|---|---|
| Installation account | Deploys and configures the monitor | Required administrative roles |
| Alert mailbox | Sends and receives alert emails | A Microsoft 365 mailbox |

These can be the same account, but they do not need to be.

The installation account does not require a mailbox or a Microsoft 365 license. The alert mailbox does not require administrative permissions.

The monitor sends alert emails from the alert mailbox to itself. We recommend using a dedicated shared mailbox, such as `security@contoso.com`, so multiple team members can access alerts without requiring an additional mailbox license.

To create a shared mailbox:

1. Open the [Microsoft 365 admin center](https://admin.microsoft.com).
2. Go to **Teams & groups > Shared mailboxes**.
3. Select **Add a shared mailbox**.
4. Enter a name and email address, then save your changes.
5. Add the team members who should receive and review alerts.

Use this mailbox address when the installer asks for an alert email address.

Distribution groups and accounts without mailboxes cannot be used as the alert mailbox. The installer validates the mailbox before making changes.

For more detail, including the PowerShell commands, see [Create a shared mailbox](docs/GETTING_STARTED.md#create-a-shared-mailbox).

## Installation

### Option 1: Azure Cloud Shell (recommended)

Azure Cloud Shell provides a browser-based terminal with PowerShell, Azure CLI, and Git already installed.

1. Open [Azure Cloud Shell](https://shell.azure.com) and sign in with your administrator account.
2. Select **PowerShell** as your shell environment.
3. If prompted to configure Cloud Shell, select **No storage account required** and choose your Azure subscription. Leave the private virtual network option disabled. Then select **Apply**.
4. Run the following commands:

```powershell
git clone https://github.com/Adversis/m365-ato-monitor.git
cd m365-ato-monitor
./install.ps1
```

Follow the installation prompts. Press Enter to accept a default value shown in brackets.

The installer checks your environment and displays a deployment plan. Review the plan before continuing.

Cloud Shell sessions expire after 20 minutes of inactivity. If your session expires during installation, repeat the steps above. The installer checks for existing resources and continues the installation. See [Install from Azure Cloud Shell](docs/GETTING_STARTED.md#install-from-azure-cloud-shell).

To install a specific release instead of the latest source code, follow the instructions on the [release page](https://github.com/Adversis/m365-ato-monitor/releases/latest). Those instructions also verify the SHA-256 hash of the download.

### Option 2: Install locally

> [!CAUTION]
> After an install from your computer, sign out of the Azure CLI. The installer asks at the end. The Azure CLI keeps your sign-in token in a file on the computer. Software that reads the file can act as your account. For a Global Administrator, that is control of the tenant. Azure Cloud Shell keeps no token on your computer.

Install PowerShell 7. On Windows, you can use:

```powershell
winget install --id Microsoft.PowerShell --source winget
```

Open a new PowerShell 7 terminal (`pwsh`). For macOS and Linux, see [Tools](docs/GETTING_STARTED.md#tools).

The installer does not support Windows PowerShell 5.1, which is included with Windows.

Run the following commands, replacing the example email address and Azure region with your own values:

```powershell
git clone https://github.com/Adversis/m365-ato-monitor.git
cd m365-ato-monitor
./install.ps1 -AdminEmail security@contoso.com -Location eastus
```

If the Azure CLI is missing or older than 2.60, the installer asks to install or upgrade it.

For each installer question, the `-Yes` option, and troubleshooting, see [Getting Started](docs/GETTING_STARTED.md).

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
| Suspicious sign-in IP | A sign-in from a VPN, Tor, proxy, or hosting address | Low to high. High for a correct password from such an address on a network that the user did not use before |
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
