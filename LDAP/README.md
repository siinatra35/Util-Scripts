# ldap_enum.py — LDAP / Active Directory Enumeration

A Python script for enumerating users, groups, computers, and domain policy information from an Active Directory environment over LDAP or LDAPS.

> **Legal Notice:** This tool is intended for use only on systems you own or have explicit written authorization to test. Unauthorized use is illegal.

---

## Requirements

```bash
pip3 install ldap3
```

Python 3.8+ recommended.

---

## What It Enumerates

| Category | Attributes Collected |
|---|---|
| **Domain** | Password policy, lockout threshold, MachineAccountQuota, creation date |
| **Users** | sAMAccountName, UPN, email, group memberships, UAC flags, SPNs, logon timestamps, bad password count |
| **Groups** | Type, members, adminCount, managedBy, nested membership |
| **Computers** | Hostname, OS version, last logon, UAC flags |

### Automatic Flagging

The script automatically tags and summarizes accounts of interest:

- `ADMIN` — `adminCount > 0` (protected by SDProp, likely privileged)
- `KERBEROASTABLE` — has one or more SPNs set
- `AS-REP-ROASTABLE` — pre-authentication not required (`DONT_REQ_PREAUTH`)
- `UNCONSTRAINED-DELEG` — trusted for unconstrained Kerberos delegation
- `DISABLED` — account is disabled
- `PWD-NEVER-EXPIRES` — password expiry disabled

---

## Usage

```
python3 ldap_enum.py -H <host> -d <domain> [-u <user>] [-p <password>] [options]
```

### Options

| Flag | Description |
|---|---|
| `-H / --host` | Target IP or hostname |
| `-d / --domain` | Domain FQDN (e.g. `corp.local`) |
| `-u / --username` | Username (omit for anonymous bind) |
| `-p / --password` | Password |
| `--ssl` | Use LDAPS on port 636 |
| `--port` | Override port (default: 389, or 636 with `--ssl`) |
| `-o / --output` | JSON output file path (default: `ldap_results.json`) |
| `--no-computers` | Skip computer object enumeration |

---

## Examples

```bash
# Anonymous bind — works when null sessions are permitted
python3 ldap_enum.py -H 192.168.1.10 -d corp.local

# Authenticated with NTLM (preferred for AD) — falls back to SIMPLE BIND
python3 ldap_enum.py -H 192.168.1.10 -d corp.local -u jdoe -p 'P@ssw0rd'

# LDAPS (port 636)
python3 ldap_enum.py -H 192.168.1.10 -d corp.local -u jdoe -p 'P@ssw0rd' --ssl

# Custom port
python3 ldap_enum.py -H 192.168.1.10 -d corp.local -u jdoe -p 'P@ssw0rd' --port 3268

# Save output to a specific file
python3 ldap_enum.py -H 192.168.1.10 -d corp.local -u jdoe -p 'P@ssw0rd' -o corp_enum.json

# Skip computer enumeration (faster in large environments)
python3 ldap_enum.py -H 192.168.1.10 -d corp.local -u jdoe -p 'P@ssw0rd' --no-computers
```

---

## Authentication

The script tries authentication in this order:

1. **NTLM** — uses `DOMAIN\username` format, preferred for AD environments
2. **SIMPLE BIND** — falls back to `username@domain` UPN format if NTLM fails
3. **Anonymous** — used when no credentials are supplied

---

## Output

### Console

Results are printed to stdout in a structured, readable format. The user section leads with a summary of flagged accounts before listing all users:

```
======================================================================
 USERS (142 total)
======================================================================

  Privileged (adminCount>0) : 7
  Kerberoastable (SPN set)  : 4
  AS-REP Roastable          : 2
  Unconstrained delegation  : 1
  Disabled accounts         : 13
  Password never expires    : 22

----------------------------------------------------------------------
  ALL USERS
----------------------------------------------------------------------

  [svc_sql]  [KERBEROASTABLE, PWD-NEVER-EXPIRES]
    Display Name    : SQL Service Account
    Last Logon      : 2024-11-03 14:22:01 UTC
    Pwd Last Set    : 2021-06-15 09:10:44 UTC
    SPN             : MSSQLSvc/SQLSERVER01.corp.local:1433
    Member Of       : CN=Domain Users,CN=Users,DC=corp,DC=local
```

### JSON

All results are written to a JSON file (default: `ldap_results.json`) with the following structure:

```json
{
  "meta": {
    "host": "192.168.1.10",
    "domain": "corp.local",
    "base_dn": "DC=corp,DC=local",
    "timestamp": "2024-11-10T14:33:00+00:00",
    "ssl": false,
    "port": 389
  },
  "domain": { ... },
  "users":  [ ... ],
  "groups": [ ... ],
  "computers": [ ... ],
  "stats": {
    "total_users": 142,
    "total_groups": 38,
    "total_computers": 55,
    "disabled_users": 13,
    "privileged_users": 7,
    "kerberoastable": 4,
    "asrep_roastable": 2
  }
}
```

The JSON output contains the full attribute set for all objects, including data truncated in the console view (e.g. groups with more than 10 members).

---

## Common Ports

| Port | Protocol | Notes |
|---|---|---|
| 389 | LDAP | Default, unencrypted |
| 636 | LDAPS | TLS encrypted |
| 3268 | Global Catalog | Cross-domain user queries |
| 3269 | Global Catalog over SSL | Encrypted GC queries |

Use port 3268/3269 when querying a Global Catalog server in a multi-domain forest to enumerate objects across all domains.

---

## Notes

- **Large environments** — `size_limit=0` is set on all queries, so there is no server-side cap on returned results. In very large directories (50k+ objects) this may be slow or hit server-side administrative limits. Use `--no-computers` to speed up runs where machine enumeration isn't needed.
- **Windows FILETIME** — `pwdLastSet`, `lastLogon`, and `lastLogonTimestamp` are stored as Windows FILETIME integers. The script converts these to UTC strings automatically. `lastLogonTimestamp` replicates across DCs but is only updated every 14 days by default; `lastLogon` is per-DC and more accurate but does not replicate.
- **SSL certificate validation** — LDAPS connections do not validate the server certificate, which is suitable for internal lab use. For production audits, remove `validate=ssl.CERT_NONE` and supply a CA bundle.
- **Anonymous binds** — many modern AD environments disable anonymous LDAP access. If the script returns no results without credentials, authenticated access is required.

---

## Follow-On Actions

Use the JSON output to feed other tools in the engagement workflow:

```bash
# Extract Kerberoastable SPNs for GetUserSPNs
cat ldap_results.json | python3 -c "
import json,sys
data=json.load(sys.stdin)
for u in data['users']:
    for spn in u.get('servicePrincipalNames',[]):
        print(f\"{u['sAMAccountName']}: {spn}\")
"

# List AS-REP Roastable accounts
cat ldap_results.json | python3 -c "
import json,sys
data=json.load(sys.stdin)
for u in data['users']:
    if u['noPreAuth']:
        print(u['sAMAccountName'])
"

# Extract all privileged usernames
cat ldap_results.json | python3 -c "
import json,sys
data=json.load(sys.stdin)
for u in data['users']:
    if u['adminCount'] and int(str(u['adminCount'])) > 0:
        print(u['sAMAccountName'])
"
```

---

## References

- https://ldap3.readthedocs.io
- https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol
- https://learn.microsoft.com/en-us/windows/win32/adschema/a-lastlogontimestamp
- https://adsecurity.org/?p=2293