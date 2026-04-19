# Incident Response Report
**Analyst:** Martin (maxnetpro717)  
**Date:** 19/04/2026  
**Tool Used:** DeepBlueCLI  

---

## Investigation 01 — Mimikatz Pass The Hash Attack

### Summary
Attacker used Mimikatz tool to perform a Pass The Hash attack 
on a Windows machine. After gaining access, the attacker 
cleared the audit log to cover their tracks.

### Evidence File
`LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx`

### Findings

| Field | Value |
|-------|-------|
| Date | 3/18/2019 2:06 PM |
| Event ID | 1102 |
| Account | user01 |
| Action | Audit log cleared |
| Severity | CRITICAL |

### Attack Story
1. Attacker used Mimikatz to steal password hash
2. Used hash to authenticate as user01 (Pass The Hash)
3. Cleared audit log to hide their tracks

### MITRE ATT&CK
- T1550.002 — Pass the Hash
- T1070.001 — Clear Windows Event Logs

---

## Investigation 02 — Kerberos Password Spray Attack

### Summary
Attacker from IP 172.16.66.1 performed a password spray 
attack against multiple accounts in THREEBEESCO.COM domain. 
Successfully authenticated as account "normal" then cleared 
audit logs.

### Evidence File
`kerberos_pwd_spray_4771.evtx`

### Findings

| Field | Value |
|-------|-------|
| Date | 7/22/2020 11:29 PM |
| Attacker IP | 172.16.66.1 |
| Domain | THREEBEESCO.COM |
| Accounts Targeted | 9 |
| Successful Account | normal |
| Result Code | 0x0 (Success) |
| Severity | CRITICAL |

### Accounts Targeted
| Account | Result Code | Meaning |
|---------|-------------|---------|
| Administrator | 0x18 | Wrong password |
| backdoor | 0x18 | Wrong password |
| admin | 0x6 | Account not found |
| admin02 | 0x6 | Account not found |
| bob | 0x6 | Account not found |
| svc-01 | 0x6 | Account not found |
| svc-02 | 0x6 | Account not found |
| HD01 | 0x6 | Account not found |
| HD02 | 0x6 | Account not found |
| **normal** | **0x0** | **SUCCESS** |

### Attack Story
1. Attacker from 172.16.66.1 tried 9 accounts
2. Successfully authenticated as "normal"
3. Account "a-jbrown" cleared audit log to cover tracks

### MITRE ATT&CK
- T1110.003 — Password Spraying
- T1070.001 — Clear Windows Event Logs

---

## Conclusions
Both investigations show a pattern of:
- Credential based attacks to gain access
- Audit log clearing to cover tracks
- Targeting of privileged and service accounts

## Recommendations
1. Enable account lockout policy
2. Monitor Event ID 1102 (log clearing) in real time
3. Alert on multiple failed Kerberos authentications
4. Implement MFA for all accounts
5. Regular audit of service accounts