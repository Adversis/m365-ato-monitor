# Getting Started

Install the monitor in an Azure subscription in your Microsoft 365 tenant. The installer creates the Azure resources, grants permissions, and deploys the code.

Use a Microsoft 365 commercial tenant. GCC, GCC High, DoD, and 21Vianet are outside the supported scope.

## 1. Prerequisites

### Tools

With [Azure Cloud Shell](https://shell.azure.com), you need none of these tools. See [Install from Azure Cloud Shell](#install-from-azure-cloud-shell).

To install from your computer, you need the tools in the table.

> [!CAUTION]
> After an install from your computer, sign out of the Azure CLI. The installer asks at the end. The Azure CLI keeps your sign-in token in a file on the computer. Software that reads the file can act as your account. For a Global Administrator, that is control of the tenant. Azure Cloud Shell keeps no token on your computer.

| Tool | Check | Install |
|---|---|---|
| PowerShell 7.2 or later | `pwsh --version` | Windows: `winget install --id Microsoft.PowerShell --source winget`. macOS: `brew install powershell` (not `--cask`). Linux: [Install PowerShell on Linux](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-linux) |
| Azure CLI 2.60 or later | `az version` | The installer asks to install it (Windows and macOS) or to upgrade it. To do it yourself: Windows: `winget install --id Microsoft.AzureCLI --source winget`. macOS: `brew install azure-cli`. Linux: [Install the Azure CLI on Linux](https://learn.microsoft.com/cli/azure/install-azure-cli-linux). Older version: `az upgrade` |
| Git | `git --version` | To clone the repository. Windows: `winget install --id Git.Git --source winget`. macOS: `brew install git` |

Run the commands in PowerShell 7 (`pwsh`). From bash or zsh, start the installer with `pwsh ./install.ps1`.

#### PowerShell 7 on Windows

Windows comes with Windows PowerShell 5.1. The installer does not run in it. Install PowerShell 7:

```powershell
winget install --id Microsoft.PowerShell --source winget
```

PowerShell 7 does not replace Windows PowerShell 5.1. The two are separate programs. After the install, open a new **PowerShell 7** window from the Start menu, or run `pwsh`. Run all commands of this guide in that window.

To upgrade a PowerShell 7 that is older than 7.2:

```powershell
winget upgrade --id Microsoft.PowerShell --source winget
```

#### The Azure CLI

You do not have to install the Azure CLI first. The installer checks it in step 1:

- If the Azure CLI is missing, the installer shows the install command and asks **Install the Azure CLI now?** It uses winget on Windows and Homebrew on macOS. Windows can ask for administrator permission. On Linux, and on a computer with no winget or Homebrew, the installer shows the instructions and stops.
- If the Azure CLI is older than 2.60, the installer asks to run `az upgrade`.
- If you answer no, the installer stops and shows the command.
- With `-Yes`, the installer does not ask. It installs or upgrades the Azure CLI.
- With `-DryRun`, the installer does not install or upgrade. It shows the command and stops.

### Azure subscription

You need an enabled Azure subscription in the same tenant as Microsoft 365. To check:

```powershell
az login
az account list --query "[].{name:name, tenant:tenantId, state:state}" -o table
```

The tenant ID must match Microsoft Entra admin center > Overview > **Tenant ID**. If no row matches, or `az login` says "No subscriptions found", get a subscription.

#### Get an Azure subscription

Sign in to https://portal.azure.com with your Microsoft 365 work account. Do not use a personal Microsoft account: it makes a separate tenant. Go to **Subscriptions** > **+ Add**. What you see depends on how your organization pays Microsoft:

| The portal shows | Do this |
|---|---|
| A sign-up for pay-as-you-go or a free account | Enter a card and a phone number (no prepaid cards). Choose pay-as-you-go. A free account stops after 30 days. Flex Consumption can refuse it. Upgrade it first (Subscriptions > the subscription > **Upgrade subscription**) |
| **Create a subscription**, with Billing account, Billing profile, and Invoice section | Your organization already has a Microsoft Customer Agreement, for example from a Microsoft 365 purchase. **Billing profile**: the invoice and payment method that pays for the monitor, usually the one that pays for Microsoft 365. **Invoice section**: a group of costs on that invoice. **Plan**: Microsoft Azure Plan. **Advanced** tab: the subscription directory must be the tenant that you monitor. Optional, **Budget** tab: a monthly budget, for example $20 |
| A partner (CSP) bills your Microsoft 365 | Ask the partner for an Azure plan subscription in your tenant, with the **Owner** role for the person who installs. Or create a pay-as-you-go subscription that Microsoft bills to you |

To create a subscription on a billing profile, you need one of these roles:

- Owner, Contributor, or Azure subscription creator on the invoice section.
- Owner or Contributor on the billing profile.

You become Owner of the new subscription.

Run `az login` again. `az account show --query tenantId -o tsv` must show your tenant ID. The monitor costs about $1.50 per month for a small tenant ([Costs](ARCHITECTURE.md#costs)).

| Other situations | Do this |
|---|---|
| Somebody else made the subscription | Ask them for the Owner role. Or, as Global Administrator: Microsoft Entra ID > **Properties** > **Access management for Azure resources** > **Yes**. Then Subscriptions > the subscription > **Access control (IAM)** > add Owner for yourself. Then set the toggle back to **No** |
| The subscription is in another tenant | Make a new one with your work account. Or move it: Subscriptions > the subscription > **Change directory** (needs Owner and an account in both tenants. CSP subscriptions cannot move) |

Subscriptions > the subscription > **Overview** > **Offer** shows the type (pay-as-you-go, free trial, CSP, Microsoft Azure Plan).

### Roles for the person who installs

| Scope | Role | Required | Why |
|---|---|---|---|
| Azure subscription | Owner, or Contributor + User Access Administrator | Yes | The script creates role assignments for the managed identity and the monitor app |
| Entra ID | Privileged Role Administrator, or Global Administrator | Yes | The script grants admin consent for Microsoft Graph application permissions. Only these two roles can grant them. Application Administrator and Cloud Application Administrator cannot |
| Exchange Online | Exchange Administrator, or Global Administrator | Only with `-MailSendScope mailbox` | The script signs in to Exchange Online to limit Mail.Send to the alert mailbox. Without this role, use the default (`-MailSendScope tenant`): Graph Mail.Send for every mailbox, no Exchange sign-in |
| Entra ID | Permission to register applications (the default for users, or Application Developer) | Yes | The script creates two app registrations: the monitor and the management UI |

Global Administrator covers all the Entra ID and Exchange roles. Without it, the smallest set is Privileged Role Administrator plus Exchange Administrator, or Privileged Role Administrator alone with `-MailSendScope tenant`.

On a first install, the installer checks these roles before it makes a change. It shows the result as **Preflight** lines:

| Line | What the installer reads |
|---|---|
| Azure role | Your permissions on the subscription: to create a resource group, and to create role assignments |
| Entra ID role | Your active directory roles: Global Administrator or Privileged Role Administrator |
| App registration | Whether the tenant lets users register applications. If it does not: your Application Developer, Application Administrator, or Global Administrator role |
| Exchange role | Only with `-MailSendScope mailbox`: Exchange Administrator or Global Administrator |
| Audit logging | Nothing. The installer cannot read this setting, so the line always shows `not verified`. Check it yourself: [Unified audit logging](#unified-audit-logging) |

Each line shows `passed`, `failed`, or `not verified`. `not verified` means that the installer cannot read the value. If a line shows `failed`, the installer asks whether to continue. With `-Yes`, it continues. The installer reads the built-in roles only. If a custom role gives you the permission, continue. A role that is only eligible in Privileged Identity Management shows as `failed`. Activate it first.

If the resource group of the monitor exists (a rerun or `-Update`), the installer shows no preflight.

The monitor does not use your roles after the install. Assign the roles for the install and remove them after it, or with Privileged Identity Management (Entra ID P2) activate them only for the install. A later `-Update` grants nothing new if the permissions are already in place.

### Unified audit logging

Check auditing in every tenant. Microsoft 365 Business plans start with auditing off. See [Microsoft's audit logging instructions](https://learn.microsoft.com/purview/audit-log-enable-disable).

1. In Microsoft Purview, open **Solutions > Audit**.
2. If you see **Start recording user and admin activity**, select it.

You can also use Exchange Online PowerShell. Check the setting first. Run the second command if the result is `False`.

```powershell
Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled
Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true
```

Allow up to 60 minutes for the change to apply. If Exchange asks for `Enable-OrganizationCustomization`, run it once. Wait until `Get-OrganizationConfig | Format-List IsDehydrated` returns `False`. Then try to turn on auditing again.

### Azure region

The Function App uses the Flex Consumption plan, which some regions do not have. If you give no `-Location`, the script shows the regions that have it and asks. The script also checks a region that you give. To list the regions yourself:

```powershell
az functionapp list-flexconsumption-locations --query "[].name" -o tsv
```

### Alert mailbox

The alert mailbox (`-AdminEmail`) is a licensed mailbox or a shared mailbox in the tenant. The monitor sends every email as this mailbox, to this mailbox. To also send alerts to other addresses, add them after the install (Settings > Email > Extra recipients).

The alert mailbox and the account that installs are two different things:

| | The account that installs | The alert mailbox |
|---|---|---|
| What it is | Your admin account. You sign in with it when the script runs | The address in `-AdminEmail` |
| What the monitor does with it | Nothing after the install. It gets the Monitor.Admin role for the management UI | The monitor sends every alert and report as this mailbox, to this mailbox |
| Roles | [Necessary](#roles-for-the-person-who-installs) | Not necessary |
| Mailbox | Not necessary | Necessary: a licensed mailbox, or a shared mailbox (free) |

If your admin account has a mailbox, the two can be the same account. An admin account often has no license, and then it has no mailbox. In that case, use a shared mailbox. A group or a contact cannot be the alert mailbox.

The installer checks the alert mailbox in step 2, before it makes a change:

- If your own account has no email address, the installer does not offer it as the alert mailbox.
- If the alert mailbox has no email address, no proxy address, and no Exchange Online license, the installer stops. Such an account has no mailbox. With `-Update`, the installer shows a warning and continues.
- If only the email address is missing in Entra ID, the installer shows a warning.
- With `-MailSendScope mailbox`, the Exchange Online step also checks the mailbox.

The check does not find every case. An account that has an email address but no mailbox passes it, for example a user whose license was removed. The alert emails then fail after the install with `MailboxNotEnabledForRESTAPI`. To correct it, change the alert mailbox in the management UI (Settings > Email).

#### Create a shared mailbox

A shared mailbox for the security team is a good alert mailbox. It is free and needs no license (up to 50 GB).

1. Open the [Microsoft 365 admin center](https://admin.microsoft.com). Go to **Teams & groups** > **Shared mailboxes**. Select **Add a shared mailbox**.
2. Enter a name, for example `Security Alerts`. The name gives the email address. To use another address, change it, for example to `security@contoso.com`. Select **Save changes**.
3. Select **Add members to this mailbox**. If you cannot add members yet, wait some minutes. Add the people who read the alerts. The mailbox shows in their Outlook after they restart Outlook.
4. Use the address as `-AdminEmail`.

Or in Exchange Online PowerShell:

```powershell
New-Mailbox -Shared -Name "Security Alerts" -PrimarySmtpAddress security@contoso.com
Add-MailboxPermission -Identity security@contoso.com -User sam@contoso.com -AccessRights FullAccess
```

Details: [Create a shared mailbox](https://learn.microsoft.com/microsoft-365/admin/email/create-a-shared-mailbox) (Microsoft). A person who is not a member can also get the alerts: add the address in Settings > Email > Extra recipients after the install.

### proxycheck.io API key (recommended)

Without a key, proxycheck.io allows 100 IP lookups per day. A free key allows 1,000. Register at the [proxycheck.io dashboard](https://proxycheck.io/dashboard/). Confirm your email address. Copy the key. You enter it in the management UI after the install ([Enter the proxycheck.io key](#enter-the-proxycheckio-key)).

## 2. Install

### Install from Azure Cloud Shell

Azure Cloud Shell is a terminal in the browser. It has PowerShell 7, the Azure CLI, and Git. It is signed in to Azure with your account. You install nothing on your computer.

1. Open [https://shell.azure.com](https://shell.azure.com). Sign in with the account that installs.
2. If Cloud Shell asks for the shell, select **PowerShell**.
3. The first time, Cloud Shell shows **Getting started**. Make these choices. Then select **Apply**.

   | Item | Choice | Why |
   |---|---|---|
   | **No storage account required** or **Mount storage account** | **No storage account required** | The installer needs no files from an earlier session. This choice makes nothing in your subscription and has no cost |
   | Subscription | A subscription of the tenant | Cloud Shell needs one to start. The installer shows the subscription that it uses in the plan. Check it there |
   | **Use an existing private virtual network** | Do not select it | It runs Cloud Shell in a virtual network of your organization. It needs a virtual network, Azure Relay (a paid service), and a storage account. The installer uses only public Microsoft addresses |

   **Mount storage account** also works. It makes a resource group and a storage account in your subscription and keeps your files between sessions. The storage has a cost. To change the choice later, open **Settings** (the gear icon) in the Cloud Shell toolbar. Select **Reset user settings**, then **Reset**.

4. Paste these commands:

   ```powershell
   git clone https://github.com/Adversis/m365-ato-monitor.git
   cd m365-ato-monitor
   ./install.ps1
   ```

5. Continue with step 1 of [Install with questions](#install-with-questions).

These commands install the newest code. To install a release, use the lines at the top of the [release page](https://github.com/Adversis/m365-ato-monitor/releases/latest). They download the release, compare its SHA-256, and start the installer.

Cloud Shell has these limits:

| Limit | What to do |
|---|---|
| A session ends after 20 minutes with no input | If the session ends during the install, open Cloud Shell again. Then do steps 4 and 5 again. The installer checks what exists and continues |
| With **No storage account required**, no files stay after the session | Download the code again in each new session. To check the monitor, use the `-Verify` command that the installer shows. It has the subscription ID |
| With **Mount storage account**, the folder `m365-ato-monitor` stays | In a later session, `git clone` stops because the folder exists. Use `cd m365-ato-monitor` and `git pull` |
| `-List` and `-UpdateAll` read a file in your home folder | In a new session, they show no installation. Use `./install.ps1 -Update` for each tenant |
| Cloud Shell does not start in a new subscription | In the Azure portal, open **Subscriptions** > your subscription > **Resource providers**. Select `Microsoft.CloudShell`. Then select **Register** |

### Quick install

To install with the defaults and no questions, paste these commands into PowerShell 7. Replace `security@contoso.com` with your [alert mailbox](#alert-mailbox). Then wait until the script shows the **Summary**.

```powershell
git clone https://github.com/Adversis/m365-ato-monitor.git
cd m365-ato-monitor
./install.ps1 -AdminEmail security@contoso.com -Yes
```

`-Yes` answers every question for you. Read what it accepts before you use it:

| With `-Yes`, the script | What this means | To do it differently |
|---|---|---|
| Does not ask "Continue?" | It prints the plan and starts to make changes at once. You cannot check the tenant, the subscription, and the permissions first | Run the same command with `-DryRun` added first. A dry run makes no change |
| Gives the app Graph `Mail.Send` for every mailbox | Code that runs as the monitor app can send email as any user of the tenant. The install needs no Exchange Online module and no Exchange Online sign-in | `-MailSendScope mailbox`: only the alert mailbox. This adds an Exchange Online sign-in ([How the monitor sends email](#how-the-monitor-sends-email)) |
| Gives the app the response permissions | The app can revoke sessions, block sign-in, and turn off inbox rules. Management UI admins can use these actions on the user page. The monitor does not do them automatically until you turn on the automatic response in the management UI | `-ResponsePermissions no` |
| Installs a missing Azure CLI, and upgrades one older than 2.60 | It changes software on this computer (Windows: winget. macOS: Homebrew) | Install the Azure CLI before you start |
| Uses the region `eastus` | The Azure resources are in East US | `-Location <region>` |
| Uses the current subscription of the Azure CLI | If you have more than one subscription, check that it is the correct one: `az account show` | `-SubscriptionId <ID>` |
| Does not sign out of the Azure CLI | On your computer, the sign-in token stays in a file. See the caution in [Tools](#tools) | Run `az logout` after the install. Or use Azure Cloud Shell |
| Does not wait for the first monitor run | The self-test does not run, and the script does not offer the test email. The readiness shows these lines as not checked | Run `./install.ps1 -Verify` about 10 minutes later |

The script still needs you in these cases:

- If the Azure CLI is not signed in, the browser opens for the Azure sign-in.
- If the Azure sign-in is expired, the script stops and shows the `az login` command.
- On Windows, an install of the Azure CLI can ask for administrator permission.

### Install with questions

```powershell
git clone https://github.com/Adversis/m365-ato-monitor.git
cd m365-ato-monitor
./install.ps1 -AdminEmail security@contoso.com -Location eastus
```

If the Azure CLI is missing or too old, the script first asks to install or upgrade it. See [The Azure CLI](#the-azure-cli).

The script uses your Azure CLI sign-in or opens a browser to sign in. To select a different tenant, pass `-Tenant <domain>`.

1. Answer the questions: the region, the alert mailbox, how the monitor sends email, and the response permissions. The installer does not ask for a value that you give as a parameter.
2. On a first install, read the **Preflight** lines. If a line shows `failed`, see [Roles for the person who installs](#roles-for-the-person-who-installs).
3. Review the tenant, subscription, alert mailbox, and permissions in the plan.
4. At **Continue?**, press Enter to continue. To stop with no change, type `n`.
5. If you chose the alert mailbox only, open the Exchange Online sign-in URL that the installer prints. Enter the code. Use an account in the tenant shown in the plan.
6. On your computer, the installer asks **Sign out of the Azure CLI now?** at the end. Press Enter to sign out. A later `./install.ps1 -Verify` opens the sign-in again.
7. Read the **Summary**. It shows the management UI address, how the monitor sends email, the response actions, the automatic response, and the proxycheck.io key.

#### How the monitor sends email

On a first install, the installer asks how the monitor can send email:

| Answer | Parameter | Result |
|---|---|---|
| `1`, or Enter | `-MailSendScope tenant` | Fastest. Higher risk: the app can send as any user of the tenant (Graph `Mail.Send`). There is no other sign-in |
| `2` | `-MailSendScope mailbox` | Tightly scoped: the app can send only as the alert mailbox. This needs one more sign-in during the install: Exchange Online, with a URL and a code (a device code). You need Exchange Administrator or Global Administrator. A Conditional Access policy can block a device code sign-in. The monitor sends a "Device code sign-in" alert for this sign-in. That alert is expected |

To install with no Exchange Online module and no Exchange Online sign-in, use answer 1 or `-MailSendScope tenant`. If the Exchange Online step is in progress, press Ctrl+C. Then run the script again with `-MailSendScope tenant`.

With `-MailSendScope` or `-Yes`, the installer does not ask. With `-Yes` alone, it uses `tenant`. A rerun keeps the choice. To limit Mail.Send later, run `./install.ps1 -MailSendScope mailbox` ([How-To](HOW_TO.md#limit-mailsend-to-the-alert-mailbox)).

Automatic response starts off. If a step fails, follow the `Fix` message. Then run the same command again. The script reuses existing resources and keeps management UI settings.

### Parameters

| Parameter | Default | Function |
|---|---|---|
| `-AdminEmail` | Asks (your account) | The alert mailbox. A rerun without it keeps the current one |
| `-Location` | Asks (`eastus`) | A region with Flex Consumption. A rerun keeps the region of the resource group |
| `-Name` | `m365-ato-monitor` | Base name for all resources (1–30 letters, digits, or hyphens). Use the same name in each later command |
| `-SubscriptionId` | The current `az` subscription | The Azure subscription |
| `-Tenant` | The tenant of the current `az` sign-in | A domain of the tenant, or its tenant ID. For a second tenant ([Install in another tenant](#install-in-another-tenant)). `-Update`, `-Verify`, and `-Uninstall` take it too |
| `-ResponsePermissions` | `ask` | `yes`, `no`, or `ask`. With `ask`, a rerun keeps the earlier choice. `no` removes the permissions |
| `-MailSendScope` | Asks (`tenant`) | `tenant`: Graph `Mail.Send` for every mailbox, no other sign-in. `mailbox`: the app can send only as the alert mailbox, through the Exchange Online group `<name>-senders`. This choice needs the ExchangeOnlineManagement module and an Exchange Online sign-in with a device code ([How-To](HOW_TO.md#limit-mailsend-to-the-alert-mailbox)). The script installs the module if it is missing. A rerun keeps the earlier choice |
| `-UiAdmins` | (none) | More users who get the Monitor.Admin role, for example `-UiAdmins sam@contoso.com,alex@contoso.com`. You get it automatically |
| `-DryRun` | | Show each change. Make no change |
| `-Yes` | | Ask no questions. With `-Uninstall`, delete with no confirmation |

### Other commands

| Command | Make target | Function |
|---|---|---|
| `./install.ps1 -Update` | `make deploy` | Deploy the code of this folder and repair the setup. Keeps all settings |
| `./install.ps1 -Verify` | `make verify` | Show `/api/status`, run each detector on a synthetic record, and show the [readiness](#check-the-status). No email. The exit code is 1 if a readiness line failed |
| `./install.ps1 -Verify -SendTestEmail` | `make verify ARGS=-SendTestEmail` | Also send one `[SELF-TEST]` email to the alert mailbox |
| `./install.ps1 -Verify -SendTestAlerts` | `make verify ARGS=-SendTestAlerts` | Also send one `[SELF-TEST]` email for each alert type |
| `./install.ps1 -Uninstall` | `make uninstall` | Delete the resource group and both app registrations ([section 7](#7-remove-the-monitor)) |
| `./install.ps1 -List` | | Show the installations on this computer |
| `./install.ps1 -UpdateAll` | | Run `-Update` for each saved installation. Asks one time. Prints a summary |

`./install.ps1 -Help` lists the commands and options. `Get-Help ./install.ps1 -Detailed` shows the full help.

### Install in another tenant

Each tenant gets its own installation, in an Azure subscription of that tenant. For the second tenant and each one after it:

```powershell
./install.ps1 -Tenant fabrikam.com -AdminEmail security@fabrikam.com -Location eastus
```

1. If the Azure CLI is not signed in to that tenant, the browser opens. Sign in with an account of that tenant: Owner of a subscription there, and Global Administrator.
2. The script selects the subscription of that tenant. If there is more than one, it asks (with `-Yes`, give `-SubscriptionId`).
3. Check the tenant name in the plan before you answer "Continue?".
4. With `-MailSendScope mailbox`: for the Exchange Online sign-in, the script shows a URL and a code. Open the URL in any browser (also on another computer). Enter the code. Sign in with an account of the same tenant. If the browser picks another account, use a private browser window. The monitor sends a "Device code sign-in" alert for this sign-in. This alert is expected. If the sign-in goes to another tenant, the script stops before any Exchange change.
5. The alert subjects start with the organization name: `[M365 Alert][Fabrikam]`.
6. At the end, the Azure CLI goes back to the subscription that you used before.

Each installation is saved in `~/.m365-ato-monitor/tenants.json` (tenant, subscription, `-Name`, and region).

- `./install.ps1 -List` shows them.
- `./install.ps1 -Tenant fabrikam -Update` updates one. A short name works when it matches a saved installation.
- `./install.ps1 -UpdateAll` updates each one. A tenant with an expired sign-in opens the browser (with `-Yes`, the script skips it and names it in the summary). It also puts the organization name in the subjects of an installation that has no tenant name.

The Azure CLI keeps each sign-in for 90 days of no use. On another computer, run `-Tenant ... -Update` once for each tenant.

### Check the status

Run `./install.ps1 -Verify` to check the service and run the detector self-test. If `/api/status` gives no answer, wait a few minutes for role assignments to apply. Then run the command again.

The first monitor run starts the audit subscriptions. Until then, `o365_api_*` can show `AF20022` or `AF20023`. A result of `0 content blobs` is normal while Microsoft prepares the first content.

Without `-Yes`, the installer waits up to 10 minutes for the first run. Press Ctrl+C to stop the wait after deployment. After the first run, the installer runs the self-test and offers to send one test email.

The installer and `./install.ps1 -Verify` end with five readiness lines and a result. A line is `ready` only if a check showed it.

| Line | `ready` means |
|---|---|
| Infrastructure | The Function App answers and reads its storage |
| Authorization | The app gets its tokens for the audit log and for Microsoft Graph. With Mail.Send for the alert mailbox only, the app also has no Graph `Mail.Send` for every mailbox |
| Monitor | The audit log answers, and one monitor run is complete |
| Detection self-test | Each alert type was detected on a synthetic record (`passed`) |
| Email | Never `ready`. `submitted` means that Microsoft Graph accepted one test email. The script cannot see the mailbox: check that the email arrived |

The other words:

- `pending`: wait, then run the command again. Examples: the audit subscriptions are not started, or Exchange did not apply a new Mail.Send permission yet (30 minutes to 2 hours).
- `not verified`, `not run`, `not tested`: the check did not run. This is not a failure, and it is not `ready`.
- `failed`: the line shows the reason. With `-Verify`, the exit code is 1.

The result is `Ready` only if no line is failed, pending, or not checked. A completed deployment alone does not give this result.

The installer also shows the command that checks the installation later. It has the subscription ID, so it also works from a new Azure Cloud Shell session, which keeps no files:

```powershell
./install.ps1 -Verify -SubscriptionId <subscription ID>
```

### Open the management UI

Open the link that the script shows (`https://<function app>.azurewebsites.net/api/manage`) and sign in with your Microsoft 365 account. You have the **Monitor.Admin** role. To give other people access: Settings > Management UI access.

**Overview** shows the health of the monitor. **Settings** has all detection and alert settings.

### Enter the proxycheck.io key

Management UI > Settings > Suspicious sign-ins > **proxycheck.io API key**. Paste the key and select **Save changes**. The monitor stores the key in Table Storage and never shows it again.

### Run the self-test

Follow [Test the alerts](HOW_TO.md#test-the-alerts). Use the synthetic test to check the detectors and email delivery.

### Do the next steps

1. Add a mail rule to keep `[M365 Alert]` mail out of junk.
2. If you use an IP lookup key, [enter it in the management UI](#enter-the-proxycheckio-key).
3. With mailbox-scoped Mail.Send, allow 30 minutes to 2 hours for Exchange to apply the permission. Alerts can wait in the outbox during this time.

## 3. See each step before you install (dry run)

A dry run reads Azure and Entra ID to show its plan. Use an Azure CLI sign-in with access to the target subscription.

```powershell
./install.ps1 -DryRun -AdminEmail security@contoso.com -Location eastus
```

`PLAN` identifies a proposed change. `OK` identifies an existing resource or a passed check. Review the [resource list](ARCHITECTURE.md#infrastructure-installps1) and the [permissions](SECURITY.md#permissions) before installation.

## 4. After installation

| When | What to expect |
|---|---|
| First run | The monitor starts the audit subscriptions and queues the onboarding scan. |
| First audit content | The monitor sends a setup email. Microsoft documents up to 12 hours for first content. In observed installs, it can take 12–24 hours. |
| Onboarding scan complete | The monitor sends a Starting state report. [Review the findings](TRIAGE.md). |
| First 14 days | The monitor learns each user's countries. Set home countries to enable new-country alerts during this period. |
| Mondays at 07:17 UTC | Weekly report, if enabled. |
| First day of the month at 08:00 UTC | Monthly report. |

If a report is missing, [check that the monitor runs](HOW_TO.md#check-that-the-monitor-runs). See [Microsoft's Activity API description](https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-reference) for initial content delivery.

## 5. Settings

Change settings in the management UI > **Settings**. A change applies from the next run. History records the change, and the monitor emails it to the alert mailbox. A rerun of `install.ps1` does not revert it. See [How-To: where to change what](HOW_TO.md#where-to-change-what).

The defaults come from `function/config.py`, or from a Function App setting that `install.ps1` writes. A value saved in the UI wins over both.

| Setting | Default | Function |
|---|---|---|
| `ADMIN_EMAIL` | Set by `install.ps1` | The alert mailbox (Settings > Email). A test send runs before the save |
| `ALERT_RECIPIENTS` | (empty) | Extra addresses for alerts |
| `REPORT_RECIPIENTS` | (empty) | Extra addresses for reports |
| `TENANT_LABEL` | (empty; with `-Tenant`, the organization name) | Tenant name in subjects: `[M365 Alert][Contoso]` |
| `PROXYCHECK_API_KEY` | (empty) | proxycheck.io key. Write-only |
| `WEEKLY_REPORT` | true | Send the weekly report |
| `ALLOWED_IPS` | (empty) | IPs or CIDRs that never cause a sign-in, new-country, or session alert |
| `INTERNAL_DOMAINS` | (empty) | Extra mail domains that count as internal for forwarding checks |
| `RISK_SCORE_THRESHOLD` | 33 | proxycheck.io risk score (0–100) that flags an IP |
| `LOOKBACK_MINUTES` | 8 | Minutes of content each run fetches (3–60) |
| `IP_CACHE_DAYS` | 7 | Days to keep a proxycheck.io answer for an IP that is not flagged (1–7). A flagged answer: 24 hours |
| `LOGIN_ALERT_CONFIDENCE` | low | Sign-in emails: `low` (all), `medium`, `high`, `off` |
| `LOGIN_ALERT_FAILED` | false | Include wrong-password attempts in suspicious IP, automation-client, and attack-tool emails. The normal alert rules still apply to MFA and Conditional Access blocks |
| `LOGIN_ALERT_MODE` | immediate | `immediate` (one email per sign-in) or `digest` |
| `LOGIN_DIGEST_MINUTES` | 60 | Digest mode: age of the oldest queued sign-in before the digest goes |
| `LOGIN_DIGEST_HIGH_NOW` | false | Digest mode: send a high sign-in at once, in its own email |
| `GEO_ANOMALY_ENABLED` | true | Alert on a sign-in from a country that is new for the user |
| `HOME_COUNTRIES` | (empty) | Country codes that are never new, for example `US,CA` |
| `SESSION_CHECK_ENABLED` | true | Alert when one session is used from two countries, or moves to a risky IP |
| `MAIL_ACCESS_CHECK` | true | Alert when mail is read or sent from a risky or new-country IP that did not sign in as the user in 7 days |
| `MAIL_ACCESS_MAX_LOOKUPS` | 25 | proxycheck.io lookups per run for the mail access check |
| `ALERT_DELIVERY` | email | `email`, `both` (email and webhook), or `webhook` (email if the webhook fails or the alert is below `WEBHOOK_MIN_SEVERITY`). Reports and change notices always go by email |
| `WEBHOOK_URL` | (empty) | Incoming webhook URL (Slack, Microsoft Teams Workflows, or other). HTTPS only. A secret |
| `WEBHOOK_FORMAT` | slack | `slack`, `teams`, or `json` |
| `WEBHOOK_MIN_SEVERITY` | low | `low`, `medium`, or `high`. Alerts below it go by email, and also to the webhook if the email fails |
| `UI_ADMIN_USERS` | (empty) | Users who can open the management UI (their sign-in address) |
| `UI_ADMIN_ROLES` | (empty) | Directory roles whose members can open the management UI. Needs `RoleManagement.Read.Directory` |
| `ANOMALY_ACTION` | none | `none`, `revoke`, or `disable` on a new-country sign-in ([How-To](HOW_TO.md#respond-automatically-to-a-new-country-sign-in)) |
| `ANOMALY_ACTION_EXEMPT` | (empty) | Users that the automatic response never changes |
| `COMPROMISE_ACTION` | none | `none`, `revoke`, or `disable` on a high account-takeover alert ([How-To](HOW_TO.md#respond-automatically-to-account-takeover-alerts)) |
| `AUTO_DISABLE_INBOX_RULES` | false | Turn off the rule of a high inbox rule alert |
| `ALERTS_OFF` | (empty) | Alert types that send no email, for example `mail_flow_rule,device_code` |
| `MAIL_FLOW_RULE_ANY` | false | Alert on every new mail flow rule, not only risky ones |
| `ALLOWED_ASNS` | (empty) | Networks that are never VPN, proxy, or hosting for sign-in alerts, for example `AS21928` |
| `PRIVATE_RELAY_TRUSTED` | true | iCloud Private Relay IPs are not VPN. Their country comes from Apple's list |
| `NO_CONTENT_ALERT_HOURS` | 48 | Log an error after this many hours with no audit content. 0 = off |
| `RESOLVE_USER_IDS` | false | Link alerts to the exact user in Entra ID |
| `ATTACK_TOOL_USER_AGENTS` | AADInternals, ROADtools, ... | User agents that cause a high alert |
| `AUTOMATION_USER_AGENTS` | python-requests, PowerShell, ... | User agents that cause a medium alert |
| `HIGH_RISK_OAUTH_SCOPES` | Mail.Read, EWS.AccessAsUser.All, ... | Scopes that cause a consent alert |
| `INBOX_RULE_KEYWORDS` | invoice, payment, wire, password, ... | Words that make an inbox rule with mark-as-read, move, or delete a medium alert |

The response settings need the response permissions (`-ResponsePermissions yes`).

`install.ps1` also writes these settings. They are not in the UI. Do not change them by hand. Run `./install.ps1` again.

| Setting | Content |
|---|---|
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `MONITOR_SP_ID` | The tenant and the monitor app |
| `MANAGED_IDENTITY_CLIENT_ID` | The managed identity (the app's credential) |
| `STORAGE_ACCOUNT_NAME`, `AzureWebJobsStorage__*` | Storage through the managed identity (no key) |
| `APPLICATIONINSIGHTS_CONNECTION_STRING`, `APP_INSIGHTS_APP_ID` | Logs, and the source of the reports |
| `APPLICATIONINSIGHTS_AUTHENTICATION_STRING` | The host sends telemetry with the managed identity (`Authorization=AAD;ClientId=<identity>`). Application Insights accepts no other telemetry |
| `ACTION_GROUP_ID` | The health alert action group |
| `ADMIN_UI_ENABLED`, `MONITOR_HOSTNAME` | The management UI and the links in emails |
| `MAIL_SEND_SCOPE`, `MAIL_SEND_GROUP`, `RESPONSE_PERMISSIONS` | The choices of `-MailSendScope` and `-ResponsePermissions` |

## 6. Troubleshooting

### The script stops

| Message | Cause | Action |
|---|---|---|
| `Signed in as` shows the wrong account, tenant, or subscription | The Azure CLI is signed in elsewhere | Use `-Tenant <domain>`, or `-SubscriptionId` |
| `<address> is not in the tenant that the Azure CLI is signed in to` | The alert mailbox is in another tenant | To monitor that tenant: the `Fix:` command with `-Tenant`. For an outside address: use a mailbox of this tenant, and add the outside address as an extra recipient |
| `... has no user or shared mailbox <address>` | The address is a group, a contact, or unused | Use a licensed or shared mailbox of the tenant |
| `<address> has no mailbox: the account has no email address and no Exchange Online license` | The alert mailbox is an account with no mailbox, often an admin account with no license | Use a licensed mailbox, or [create a shared mailbox](#create-a-shared-mailbox) (free). Give it with `-AdminEmail` |
| `The tenant has more than one subscription.` | `-Yes` cannot ask | Add `-SubscriptionId` with one of the listed subscriptions |
| `The Exchange Online sign-in went to another tenant` | The browser used another account | Run the script again. Open the URL in a private window and sign in with an account of the tenant in the plan |
| `Exchange Online sign-in failed` with `AADSTS53003` or "blocked" | Conditional Access blocks the device code sign-in | Use `-MailSendScope tenant`. Or allow the device code flow for your admin account for this step |
| `No Microsoft 365 tenant has the domain '<domain>'.` | `-Tenant` has a domain that no tenant has verified | Use a verified domain (for example `<name>.onmicrosoft.com`) or the tenant ID |
| `The Azure sign-in has expired`, `AADSTS700082`, `does not exist in MSAL token cache` | 90 days without use | The script signs in again. With `-Yes`: `az login --tenant <tenant ID>`, then run the script again |
| `cannot be run because it contained a "#requires" statement for Windows PowerShell 7.2` | You started the script in Windows PowerShell 5.1 | `winget install --id Microsoft.PowerShell --source winget`. Open a new PowerShell 7 window (`pwsh`). Run the script there. See [PowerShell 7 on Windows](#powershell-7-on-windows) |
| `The Azure CLI (az) is not installed.`, `Azure CLI <version> is too old.` | No Azure CLI, or older than 2.60. You answered no, or the script cannot install it on this computer, or it is a dry run | Run the script again and answer `y`. Or use the command in the `Fix:` line. See [The Azure CLI](#the-azure-cli) |
| `The Azure CLI did not install` | winget or Homebrew failed, for example no administrator permission or no network | Read the message of winget or Homebrew above the error. Or install the Azure CLI yourself ([Tools](#tools)) |
| `The Azure CLI is installed, but this PowerShell window does not find it.` | The open window has the old `PATH` | Close the window. Open a new PowerShell 7 window. Run the script again |
| `Azure did not register these resource providers in 15 minutes` | Azure is slow to register a resource provider in a new subscription | Wait some minutes. Run the script again. The registration continues in Azure |
| macOS: `pwsh: command not found` after `brew install --cask powershell@preview` | The preview installs as `pwsh-preview` | `brew uninstall --cask powershell@preview`, then `brew install powershell` |
| `Azure sign-in failed.`, "No subscriptions found" | No Azure subscription in this tenant | [Get an Azure subscription](#get-an-azure-subscription) |
| "Free trial subscription is not supported for Flex Consumption" | A free trial | Upgrade it to pay-as-you-go ([Get an Azure subscription](#get-an-azure-subscription)). If the error stays after 24 hours, open an Azure support request |
| `Region '<name>' does not offer Flex Consumption.` | No Flex Consumption there | Use a region from the `Fix:` line |
| `role assignment create failed`, `AuthorizationFailed` | Not Owner or User Access Administrator | Get the role |
| A `Grant ... (admin consent)` step fails, `Authorization_RequestDenied` | Not Global Administrator or Privileged Role Administrator | Get the role |
| `/api/status did not answer` | The app is starting, or role assignments are not applied yet | Wait 10 minutes, then `./install.ps1 -Verify`. If it still fails, `./install.ps1 -Update` |
| `WARN  Code deployed. The host check did not pass yet` | The host starts after the changes of step 8 | Wait 10 minutes, then `./install.ps1 -Verify` |
| `Not ready yet ... Next try in 15 seconds.` | A new object is not replicated yet. The script tries for 5 minutes | Wait. If the step fails, run the script again |
| `More than one app registration named '<name>' has the tag m365-ato-monitor.` | Two app registrations with the same name | Delete the unused one, or use another `-Name` |
| `No installation named '<name>' in this subscription.` | `-Update` found no `rg-<name>` | Use the correct `-Name`, `-SubscriptionId`, or `-Tenant`. Or install without `-Update` |

For each row: do the action. Then run the script again.

### A check in `/api/status` shows FAILED

| Check | Cause | Action |
|---|---|---|
| `azure_ad_token` | The federated credential or the managed identity is missing | `./install.ps1 -Update` |
| `o365_api_aad`, `o365_api_exchange` | `AF20022`/`AF20023`: no audit subscription yet. `AF10001`: no consent for `ActivityFeed.Read` | `AF20022`, `AF20023`: wait. The monitor starts the subscription. `AF10001`: `./install.ps1 -Update` |
| `graph_api_token` | No admin consent for the Graph permissions | `./install.ps1 -Update` |
| `table_storage` | The storage roles are not applied yet, or are missing | Wait 10 minutes, then `./install.ps1 -Update` |
| `proxycheck_io` | `status=denied`: quota used or key not valid. `status=warning` ("within 10% of your query limit"): quota low | Check the key and the usage on the proxycheck.io dashboard. Overview > Monitor > IP lookups shows the state |

### A change in the management UI fails with HTTP 403

Pages load, but a save, mute, or response action fails with "Request failed (HTTP 403...)".

- **"no details from the server"**: the platform refused the request before the code ran, usually because the app's own origin is not in its CORS list. Run `./install.ps1 -Update`. Then reload the page. Or add the origin yourself:

  ```bash
  az functionapp cors add -g rg-m365-ato-monitor -n <function app> --allowed-origins https://<function app>.azurewebsites.net
  ```

- **"Request refused: ..."**: the monitor's own check refused it. Application Insights has the trace "Management UI request refused" with the Origin and Host.

### The management UI shows "App Service Authentication is not detected"

The UI trusts the platform's identity header only if the setting `WEBSITE_AUTH_ENABLED` is `true`. The platform sets it when App Service Authentication is on. If the setting is missing, the UI stays off, so that the UI never trusts a forged header. Alerts still work.

1. Run `./install.ps1 -Update`. Step 8 turns on App Service Authentication again.
2. Check: Azure portal > the Function App > Settings > Authentication. Microsoft must be the identity provider.
3. If the message stays, report an issue. Do not set `WEBSITE_AUTH_ENABLED` by hand.

### The Function App has no functions after a deployment

A deployment to a stopped Flex Consumption app reports success, but the app starts with no functions (a known Microsoft bug). The script starts the app first. Run `./install.ps1 -Update` again. Then run `./install.ps1 -Verify`.

### An Azure Monitor "errors" alert arrives

Run the [Errors query](APP_INSIGHTS_QUERIES.md#errors). Common messages:

| Message | Cause | Action |
|---|---|---|
| `No audit content for N hours` | Unified audit logging is off, or the subscriptions stopped | Check [audit logging](#unified-audit-logging). The monitor restarts a stopped subscription within 6 hours |
| `Listing ... content failed: HTTP 400 AF20022` | No subscription for that content type | None. The monitor starts it. Content follows within 12 hours |
| `Audit subscription ... not started` | No consent for `ActivityFeed.Read`, or a Microsoft error | `./install.ps1 -Update` |
| `Email not sent`, `Outbox: N email(s) not delivered` | The alert mailbox is not licensed, `Mail.Send` has no consent, or (mailbox scope) the mailbox is not in the group `<name>-senders` or Exchange did not apply the grant yet (up to 2 hours) | Fix the mailbox (Settings > Email), or `./install.ps1 -Update`. Queued emails go on the next run |
| `proxycheck.io quota or access problem`, or the email "proxycheck.io quota is low" or "is used up" | Quota used, or the key is not valid | Add or check the key, or buy a larger plan ([How-To](HOW_TO.md#check-the-proxycheckio-quota)). The monitor checks waiting sign-ins when lookups work again |
| `Token request ... failed` | The federated credential or the managed identity is missing | `./install.ps1 -Update` |

### "Coverage gap" errors in Application Insights

The monitor did not run, or a fetch failed, for more than 60 minutes. The monitor did not fully process the content in the reported interval. Find the cause in the errors before the gap. Then search Microsoft Purview > Audit for that interval by hand.

### No events after 48 hours

1. Check that [unified audit logging](#unified-audit-logging) is on.
2. Run `./install.ps1 -Verify`. `o365_api_aad` and `o365_api_exchange` must be `ok`.
3. Look for "Audit subscription" messages and other [errors](APP_INSIGHTS_QUERIES.md#errors).

### macOS: `az login` or the script stops with no error

An outbound firewall (LuLu, Little Snitch) can block a tool but allow your browser. Then the Azure CLI waits with no end. Allow the Python bundled with the Azure CLI (`…/azure-cli/<ver>/libexec/bin/python3.x`) and `pwsh`, or pause the firewall during the install.

### macOS: "python wants to use … my_service_name in your keychain"

The Azure CLI asks for this when its token cache encryption is on (off by default on macOS). Select **Always Allow**. The prompt can come back after a Homebrew update. To use the macOS default (a token file that only your account can read):

```bash
az config set core.encrypt_token_cache=false
az logout
az login
```

## 7. Remove the monitor

```powershell
./install.ps1 -Uninstall
```

The script asks you to type the resource group name. Then it deletes both app registrations and the resource group, with the settings, the history, and the findings journal. The audit subscriptions of the tenant stay. They cost nothing. With the mailbox scope, the Exchange Online group and its role assignment stay too: the script prints the commands to remove them. See [How-To: Remove the monitor](HOW_TO.md#remove-the-monitor).

## Next

- [How-To Guide](HOW_TO.md)
- [App Insights Queries](APP_INSIGHTS_QUERIES.md)
- [Architecture](ARCHITECTURE.md)
