# HardeningKitty CIS audit: `WIN11`

Finding list: `finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv`

| Metric | Before | After | Change |
|---|---|---|---|
| **HardeningKitty score (1-6)** | **3.29** | **3.64** | **0.35** |
| Checks passed | 165 / 647 (25.5%) | 235 / 647 (36.3%) | +70 |
| High severity failures | 0 | 0 | 0 |
| Medium severity failures | 439 | 395 | -44 |
| Low severity failures | 43 | 17 | -26 |

## Findings fixed (70)

| ID | Category | Name |
|---|---|---|
| 1.1.1 | Account Policies | Length of password history maintained |
| 1.1.3 | Account Policies | Minimum password age |
| 1.1.4 | Account Policies | Minimum password length |
| 1.1.5 | Account Policies | Password must meet complexity requirements |
| 1.2.1 | Account Policies | Account lockout duration |
| 1.2.2 | Account Policies | Account lockout threshold |
| 1.2.4 | Account Policies | Reset account lockout counter |
| 2.3.7.2 | Security Options | Interactive logon: Don't display last signed-in |
| 2.3.7.5 | Security Options | Interactive logon: Message text for users attempting to log on |
| 2.3.7.6 | Security Options | Interactive logon: Message title for users attempting to log on |
| 2.3.8.1 | Security Options | Microsoft network client: Digitally sign communications (always) |
| 2.3.9.2 | Security Options | Microsoft network server: Digitally sign communications (always) |
| 2.3.10.3 | Security Options | Network access: Do not allow anonymous enumeration of SAM accounts and shares |
| 2.3.11.7 | Security Options | Network security: LAN Manager authentication level |
| 2.3.11.10 | Security Options | Network security: Minimum session security for NTLM SSP based (including secure RPC) clients |
| 2.3.11.11 | Security Options | Network security: Minimum session security for NTLM SSP based (including secure RPC) servers |
| 2.3.17.1 | Security Options | User Account Control: Admin Approval Mode for the Built-in Administrator account |
| 2.3.17.2 | Security Options | User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode |
| 2.3.17.3 | Security Options | User Account Control: Behavior of the elevation prompt for standard users |
| 9.1.1 | Windows Firewall | EnableFirewall (Domain Profile, Policy) |
| 9.1.5 | Windows Firewall | Log size limit (Domain Profile, Policy) |
| 9.1.6 | Windows Firewall | Log dropped packets (Domain Profile, Policy) |
| 9.1.7 | Windows Firewall | Log successful connections (Domain Profile, Policy) |
| 9.2.1 | Windows Firewall | EnableFirewall (Private Profile, Policy) |
| 9.2.5 | Windows Firewall | Log size limit (Private Profile, Policy) |
| 9.2.6 | Windows Firewall | Log dropped packets (Private Profile, Policy) |
| 9.2.7 | Windows Firewall | Log successful connections (Private Profile, Policy) |
| 9.3.1 | Windows Firewall | EnableFirewall (Public Profile, Policy) |
| 9.3.7 | Windows Firewall | Log size limit (Public Profile, Policy) |
| 9.3.8 | Windows Firewall | Log dropped packets (Public Profile, Policy) |
| 9.3.9 | Windows Firewall | Log successful connections (Public Profile, Policy) |
| 17.1.1 | Advanced Audit Policy Configuration | Credential Validation |
| 17.2.3 | Advanced Audit Policy Configuration | User Account Management |
| 17.3.1 | Advanced Audit Policy Configuration | Plug and Play Events |
| 17.3.2 | Advanced Audit Policy Configuration | Process Creation |
| 17.5.1 | Advanced Audit Policy Configuration | Account Lockout |
| 17.5.5 | Advanced Audit Policy Configuration | Other Logon/Logoff Events |
| 17.6.1 | Advanced Audit Policy Configuration | Detailed File Share |
| 17.6.2 | Advanced Audit Policy Configuration | File Share |
| 17.6.3 | Advanced Audit Policy Configuration | Other Object Access Events |
| 17.6.4 | Advanced Audit Policy Configuration | Removable Storage |
| 17.7.4 | Advanced Audit Policy Configuration | MPSSVC Rule-Level Policy Change |
| 17.8.1 | Advanced Audit Policy Configuration | Sensitive Privilege Use |
| 17.9.4 | Advanced Audit Policy Configuration | Security System Extension |
| 18.1.1.1 | Administrative Templates: Control Panel | Personalization: Prevent enabling lock screen camera |
| 18.1.1.2 | Administrative Templates: Control Panel | Personalization: Prevent enabling lock screen slide show |
| 18.4.3 | MS Security Guide | Configure SMB v1 server |
| 18.4.6 | MS Security Guide | NetBT NodeType configuration |
| 18.6.4.4 | Administrative Templates: Network | DNS Client: Turn off multicast name resolution (LLMNR) |
| 18.6.8.4 | Administrative Templates: Network | Lanman Workstation: Enable insecure guest logons |
| 18.9.3.1 | Administrative Templates: System | Audit Process Creation: Include command line in process creation events |
| 18.9.26.2 | Administrative Templates: System | Local Security Authority: Configures LSASS to run as a protected process |
| 18.9.35.1 | Administrative Templates: System | Remote Assistance: Configure Offer Remote Assistance |
| 18.9.35.2 | Administrative Templates: System | Remote Assistance: Configure Solicited Remote Assistance |
| 18.10.8.1 | Administrative Templates: Windows Components | AutoPlay Policies: Disallow Autoplay for non-volume devices |
| 18.10.8.2 | Administrative Templates: Windows Components | AutoPlay Policies: Set the default behavior for AutoRun |
| 18.10.8.3 | Administrative Templates: Windows Components | AutoPlay Policies: Turn off Autoplay |
| 18.10.26.1.2 | Administrative Templates: Windows Components | Event Log Service: Application: Specify the maximum log file size (KB) |
| 18.10.26.2.2 | Administrative Templates: Windows Components | Event Log Service: Security: Specify the maximum log file size (KB) |
| 18.10.26.4.2 | Administrative Templates: Windows Components | Event Log Service: System: Specify the maximum log file size (KB) |
| 18.10.43.16 | Administrative Templates: Windows Components | Microsoft Defender Antivirus: Configure detection for potentially unwanted applications |
| 18.10.57.2.3 | Administrative Templates: Windows Components | Remote Desktop Connection Client: Do not allow passwords to be saved |
| 18.10.57.3.3.3 | Administrative Templates: Windows Components | Remote Desktop Session Host: Device and Resource Redirection: Do not allow drive redirection |
| 18.10.57.3.9.1 | Administrative Templates: Windows Components | Remote Desktop Session Host: Security: Always prompt for password upon connection |
| 18.10.57.3.9.2 | Administrative Templates: Windows Components | Remote Desktop Session Host: Security: Require secure RPC communication |
| 18.10.57.3.9.3 | Administrative Templates: Windows Components | Remote Desktop Session Host: Security: Require use of specific security layer for remote (RDP) connections |
| 18.10.57.3.9.4 | Administrative Templates: Windows Components | Remote Desktop Session Host: Security: Require user authentication for remote connections by using Network Level Authentication |
| 18.10.57.3.9.5 | Administrative Templates: Windows Components | Remote Desktop Session Host: Security: Set client connection encryption level |
| 18.10.87.1 | Administrative Templates: Windows Components | Windows PowerShell: Turn on PowerShell Script Block Logging |
| 18.10.89.2.4 | Administrative Templates: Windows Components | WinRM Service: Disallow WinRM from storing RunAs credentials |

## High severity findings still failing (accepted risk / future work)

| ID | Category | Name | Result | Recommended |
|---|---|---|---|---|
