I collected Wazuh alerts from a Linux manager VM to investigate repeated failed Windows logons. My main question was whether a successful logon followed a series of failures for the same account from the same source IP address.

I saved the manager’s local rules alongside the December 12, 2026 alert export and the Windows agent log. Together, these files let me compare the detection logic with the events the manager recorded and check the agent’s activity during the same period.

## Evidence map

|Local path|What to look for|
|-|-|
|`rules/local\_rules.xml`|Custom rule definitions, thresholds, and correlation windows|
|`evidence/evidence\_dec12\_alerts.json`|Selected alerts from the December 12 archive, one JSON record per line|
|`evidence/agent\_ossec.log`|Agent startup, connection messages, and errors on the Windows endpoint|
|`screenshots/`|Folder reserved for supporting screenshots|

## How I collected the evidence

### 1\. Export the rules and alerts on the manager

I used Bash on the Wazuh VM to copy the rules into my home directory and filter the compressed daily archive. The commands leave the original rules and archive in place.

```
sudo cp /var/ossec/etc/rules/local\_rules.xml \~/local\_rules.xml \&\&
sudo chown <manager-user> \~/local\_rules.xml
sudo zcat /var/ossec/logs/alerts/2026/Dec/ossec-alerts-12.json.gz |
grep -E '"id":"(60122|100101|100102|100111|100112|60106|62154)"' > \~/evidence\_dec12\_alerts.json
ls -l \~/evidence\_\*.json \~/local\_rules.xml
```

The filter searches for matching ID text anywhere in each line. The review step below checks the actual rule.id field to distinguish rule matches from other IDs.

### 2\. Transfer the files to Windows

I used PowerShell and the OpenSSH client on the Windows PC. To repeat the transfer, enter the manager’s hostname or IP address when prompted. The wildcard copies every matching evidence export in the remote home directory.

```
$manager = Read-Host "Wazuh manager hostname or IP"
Set-Location "$env:USERPROFILE\\Documents"
New-Item -ItemType Directory -Force -Path capstone-repo\\rules, capstone-repo\\evidence, capstone-repo\\screenshots | Out-Null
Set-Location capstone-repo
scp "<manager-user>@${manager}:\~/local\_rules.xml" .\\rules\\
scp "<manager-user>@${manager}:\~/evidence\_\*.json" .\\evidence\\
Copy-Item "C:\\Program Files (x86)\\ossec-agent\\ossec.log" .\\evidence\\agent\_ossec.log
```

## Review the alerts

Run this optional PowerShell check from the repository root to count the alerts by rule and display a timeline of logon activity.

```
$ids = '60122','100101','100102','100111','100112','60106','62154'
$alerts = Get-Content .\\evidence\\evidence\_dec12\_alerts.json |
ForEach-Object { ConvertFrom-Json -InputObject $\_ -ErrorAction Stop } |
Where-Object { $\_.rule.id -in $ids }
$alerts | Group-Object { $\_.rule.id } | Select-Object Name, Count
$alerts | Sort-Object { \[datetimeoffset]$\_.timestamp } |
Select-Object timestamp, @{Name='Rule'; Expression={$\_.rule.id}},
@{Name='Account'; Expression={$\_.data.win.eventdata.targetUserName}},
@{Name='SourceIP'; Expression={$\_.data.win.eventdata.ipAddress}},
@{Name='EventID'; Expression={$\_.data.win.system.eventID}} |
Format-Table -AutoSize
```

Look for repeated Windows failed logons (4625) followed by a successful logon (4624). Compare the account and source IP across those events, then check the elapsed time against the window in local\_rules.xml. Treat missing account or IP values as unknown.

The IDs in the export command are search criteria. Only the exported records can establish which rules fired. A successful logon after several failures also warrants context, since a legitimate user may have mistyped a password.

