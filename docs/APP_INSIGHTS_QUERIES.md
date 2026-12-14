# Application Insights Queries

In the Azure portal, open **Application Insights > Logs** for the monitor. Paste a query. Select **Run**.

## Suspicious sign-ins, last 24 hours

```kql
traces
| where timestamp > ago(24h)
| where message startswith "Suspicious login:"
| parse message with "Suspicious login: User=" user ", IP=" ip ", Flags=" flags ", Confidence=" confidence ", Result=" result ", Org=" org ", Location=" location
| project timestamp, user, ip, flags, confidence, result, org, location
| order by timestamp desc
```

## Compromise indicators, last 24 hours

```kql
traces
| where timestamp > ago(24h)
| where message startswith "Compromise indicator:"
| parse message with "Compromise indicator: type=" finding_type ", user=" user ", severity=" severity
| project timestamp, finding_type, user, severity
| order by timestamp desc
```

## New-country sign-ins and response actions

```kql
traces
| where timestamp > ago(30d)
| where message startswith "Country anomaly:" or message startswith "Response action"
| project timestamp, severityLevel, message
| order by timestamp desc
```

Automatic actions log `Response action (new country)` or `Response action (<alert type>)`. Actions from the user page log `Response action (manual)` with the admin in `By=`.

## Muted and turned-off alerts

```kql
traces
| where timestamp > ago(30d)
| where message startswith "Compromise indicator (muted)"
    or message startswith "Compromise indicator (alert turned off)"
    or message startswith "Suspicious sign-in, no email (muted:"
    or message startswith "Suspicious sign-in, no email (alert off:"
| project timestamp, message
| order by timestamp desc
```

## Management UI changes and the onboarding scan

```kql
traces
| where timestamp > ago(30d)
| where message startswith "Settings changed by" or message startswith "Mute added by"
    or message startswith "Mute ended by" or message startswith "Country approve"
    or message startswith "Country remove" or message startswith "Onboarding"
| project timestamp, message
| order by timestamp desc
```

## Emails sent and failed

```kql
traces
| where timestamp > ago(7d)
| where message startswith "Email sent:" or message startswith "Email not sent:"
| project timestamp, message
| order by timestamp desc
```

## Runs per hour

```kql
traces
| where timestamp > ago(24h)
| where message startswith "audit_log_monitor run completed"
| summarize runs = sum(itemCount) by bin(timestamp, 1h)
| render timechart
```

Expected: about 30 runs per hour. The health alert `alert-<name>-no-runs` uses the same message.

## Events per run

```kql
traces
| where timestamp > ago(24h)
| where message startswith "Login check:"
| parse message with "Login check: " events " events, " ips " IPs checked, " suspicious " suspicious, " skipped " skipped"
| project timestamp, events = toint(events), ips = toint(ips), suspicious = toint(suspicious), skipped = toint(skipped)
| order by timestamp desc
```

A high `skipped` count means proxycheck.io lookups failed.

## Suspicious sign-ins by user, top 10

```kql
traces
| where timestamp > ago(7d)
| where message startswith "Suspicious login:"
| parse message with "Suspicious login: User=" user ", IP=" *
| summarize count() by user
| top 10 by count_
```

## Suspicious sign-ins by country, top 10

```kql
traces
| where timestamp > ago(7d)
| where message startswith "Suspicious login:"
| parse message with * ", Location=" city "," country
| summarize count() by country
| top 10 by count_
```

## Coverage gaps and catch-up

```kql
traces
| where timestamp > ago(30d)
| where message startswith "Coverage gap:" or message startswith "Catch-up:"
| project timestamp, severityLevel, message
| order by timestamp desc
```

A "Coverage gap" row gives an interval that was not fully processed. Search the unified audit log for that interval by hand.

## Errors

You can also run `./scripts/errors.ps1` (`-Hours 72`, `-Warnings`, `-Full`, `-Tenant contoso.com`) from a terminal with your Azure CLI sign-in (read only). The script counts the errors by message, then lists the newest. `-Kql '<query>'` runs any query on this page.

The query, the script, the weekly and monthly reports, and the "errors" alert leave out "Exception encountered while listening to EventStream". The Functions host logs this message each time Azure stops an instance, about 10 times a day. `./scripts/errors.ps1 -All` shows it.

```kql
traces
| where timestamp > ago(24h)
| where severityLevel >= 3
| where not(tostring(customDimensions.Category) == "Microsoft.Azure.WebJobs.Script.Grpc.FunctionRpcService"
    and message == "Exception encountered while listening to EventStream")
| project timestamp, message, severityLevel
| order by timestamp desc
```

## Retry queues

```kql
traces
| where timestamp > ago(7d)
| where message startswith "Email queued in outbox" or message startswith "Outbox:"
    or message startswith "Email dropped" or message startswith "Pending IP checks:"
    or message startswith "Sign-in IP check abandoned"
| project timestamp, severityLevel, message
| order by timestamp desc
```

## No audit content

```kql
traces
| where timestamp > ago(7d)
| where message startswith "No audit content for"
| project timestamp, message
| order by timestamp desc
```

## Token failures

```kql
traces
| where timestamp > ago(7d)
| where message contains "Token request for" or message contains "Managed identity"
| project timestamp, message
| order by timestamp desc
```

Check the error code to identify the cause. For a missing managed identity or federated credential, run `./install.ps1 -Update`.

## proxycheck.io quota and errors

```kql
traces
| where timestamp > ago(7d)
| where message startswith "proxycheck.io"
| project timestamp, severityLevel, message
| order by timestamp desc
```

## Detector parse errors

```kql
traces
| where timestamp > ago(7d)
| where message contains "that did not parse" or message startswith "Detector "
| project timestamp, message
| order by timestamp desc
```

A row here can mean that Microsoft changed a record format.
