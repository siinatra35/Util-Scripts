#!/usr/bin/env python3
"""
LDAP Enumeration Script
Enumerates users and groups from an LDAP/Active Directory server.
Usage: python3 ldap_enum.py -H <host> -d <domain> [-u <user>] [-p <password>] [-o <output>]
"""

import argparse
import json
import sys
from datetime import datetime, timezone

try:
    from ldap3 import (
        Server, Connection, ALL, NTLM, SIMPLE, ANONYMOUS,
        ALL_ATTRIBUTES, ALL_OPERATIONAL_ATTRIBUTES, SUBTREE
    )
    from ldap3.core.exceptions import LDAPException, LDAPBindError, LDAPSocketOpenError
except ImportError:
    print("[!] ldap3 not installed. Run: pip3 install ldap3")
    sys.exit(1)


# ── Windows timestamp helpers ────────────────────────────────────────────────

WINDOWS_EPOCH_DELTA = 11644473600  # seconds between 1601-01-01 and 1970-01-01

def win_ts_to_str(ts):
    """Convert a Windows FILETIME integer or a datetime object to a human-readable string."""
    if not ts or ts in (0, 9223372036854775807):
        return "Never"
    # ldap3 may already parse these attributes into datetime objects
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return ts.strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        unix = int(ts) / 10_000_000 - WINDOWS_EPOCH_DELTA
        return datetime.fromtimestamp(unix, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OSError, OverflowError):
        return str(ts)


def uac_flags(uac):
    """Return a list of meaningful UAC flag names for a given integer."""
    flags = {
        0x0001: "SCRIPT",
        0x0002: "ACCOUNTDISABLE",
        0x0008: "HOMEDIR_REQUIRED",
        0x0010: "LOCKOUT",
        0x0020: "PASSWD_NOTREQD",
        0x0040: "PASSWD_CANT_CHANGE",
        0x0080: "ENCRYPTED_TEXT_PWD_ALLOWED",
        0x0200: "NORMAL_ACCOUNT",
        0x0800: "INTERDOMAIN_TRUST_ACCOUNT",
        0x1000: "WORKSTATION_TRUST_ACCOUNT",
        0x2000: "SERVER_TRUST_ACCOUNT",
        0x10000: "DONT_EXPIRE_PASSWORD",
        0x20000: "MNS_LOGON_ACCOUNT",
        0x40000: "SMARTCARD_REQUIRED",
        0x80000: "TRUSTED_FOR_DELEGATION",
        0x100000: "NOT_DELEGATED",
        0x200000: "USE_DES_KEY_ONLY",
        0x400000: "DONT_REQ_PREAUTH",
        0x800000: "PASSWORD_EXPIRED",
        0x1000000: "TRUSTED_TO_AUTH_FOR_DELEGATION",
    }
    if not uac:
        return []
    return [name for mask, name in flags.items() if int(uac) & mask]


# ── LDAP helpers ─────────────────────────────────────────────────────────────

def domain_to_dn(domain):
    """Convert 'example.com' to 'DC=example,DC=com'."""
    return ",".join(f"DC={part}" for part in domain.split("."))


def attr_val(entry, attr, default="N/A"):
    """Safely extract a scalar attribute value from an ldap3 entry."""
    try:
        val = entry[attr].value
        if val is None:
            return default
        if isinstance(val, list):
            return val[0] if val else default
        return val
    except (KeyError, LDAPException):
        return default


def attr_list(entry, attr):
    """Safely extract a list attribute value from an ldap3 entry."""
    try:
        val = entry[attr].value
        if val is None:
            return []
        return val if isinstance(val, list) else [val]
    except (KeyError, LDAPException):
        return []


# ── Connection ───────────────────────────────────────────────────────────────

def build_connection(host, domain, username, password, use_ssl, port):
    server = Server(host, port=port, use_ssl=use_ssl, get_info=ALL)

    # Determine authentication method
    if username and password:
        # Try NTLM first (AD-friendly), fall back to SIMPLE
        if domain:
            ntlm_user = f"{domain}\\{username}"
            try:
                conn = Connection(server, user=ntlm_user, password=password,
                                  authentication=NTLM, auto_bind=True)
                print(f"[+] Authenticated via NTLM as {ntlm_user}")
                return conn
            except (LDAPBindError, LDAPException):
                pass  # fall through to SIMPLE

        upn = f"{username}@{domain}" if domain else username
        conn = Connection(server, user=upn, password=password,
                          authentication=SIMPLE, auto_bind=True)
        print(f"[+] Authenticated via SIMPLE BIND as {upn}")
        return conn

    # Anonymous bind
    conn = Connection(server, authentication=ANONYMOUS, auto_bind=True)
    print("[+] Connected via anonymous bind")
    return conn


# ── Enumeration ──────────────────────────────────────────────────────────────

USER_ATTRS = [
    "sAMAccountName", "cn", "displayName", "mail", "description",
    "userPrincipalName", "memberOf", "userAccountControl",
    "pwdLastSet", "lastLogon", "lastLogonTimestamp", "whenCreated",
    "whenChanged", "badPwdCount", "logonCount", "distinguishedName",
    "title", "department", "telephoneNumber", "servicePrincipalName",
    "adminCount", "objectSid",
]

GROUP_ATTRS = [
    "sAMAccountName", "cn", "description", "distinguishedName",
    "member", "memberOf", "groupType", "whenCreated", "whenChanged",
    "objectSid", "adminCount", "managedBy",
]

COMPUTER_ATTRS = [
    "sAMAccountName", "cn", "dNSHostName", "operatingSystem",
    "operatingSystemVersion", "distinguishedName", "whenCreated",
    "lastLogonTimestamp", "userAccountControl", "objectSid",
]

GROUP_TYPE_MAP = {
    -2147483646: "Global Security",
    -2147483644: "Domain Local Security",
    -2147483640: "Universal Security",
    2: "Global Distribution",
    4: "Domain Local Distribution",
    8: "Universal Distribution",
}


def enumerate_users(conn, base_dn):
    print("[*] Enumerating users...")
    filt = "(&(objectClass=user)(objectCategory=person))"
    conn.search(base_dn, filt, search_scope=SUBTREE,
                attributes=USER_ATTRS, size_limit=0)

    users = []
    for entry in conn.entries:
        uac = attr_val(entry, "userAccountControl", 0)
        pwd_last_set = attr_val(entry, "pwdLastSet", 0)
        last_logon = attr_val(entry, "lastLogonTimestamp", 0)

        user = {
            "sAMAccountName":      attr_val(entry, "sAMAccountName"),
            "cn":                  attr_val(entry, "cn"),
            "displayName":         attr_val(entry, "displayName"),
            "mail":                attr_val(entry, "mail"),
            "userPrincipalName":   attr_val(entry, "userPrincipalName"),
            "description":         attr_val(entry, "description"),
            "title":               attr_val(entry, "title"),
            "department":          attr_val(entry, "department"),
            "telephoneNumber":     attr_val(entry, "telephoneNumber"),
            "distinguishedName":   attr_val(entry, "distinguishedName"),
            "objectSid":           str(attr_val(entry, "objectSid")),
            "adminCount":          attr_val(entry, "adminCount", 0),
            "userAccountControl":  str(uac),
            "uacFlags":            uac_flags(uac),
            "disabled":            bool(int(uac) & 0x0002) if uac != "N/A" else False,
            "passwordNeverExpires":bool(int(uac) & 0x10000) if uac != "N/A" else False,
            "noPreAuth":           bool(int(uac) & 0x400000) if uac != "N/A" else False,
            "trustedForDelegation":bool(int(uac) & 0x80000) if uac != "N/A" else False,
            "pwdLastSet":          win_ts_to_str(pwd_last_set),
            "lastLogon":           win_ts_to_str(last_logon),
            "whenCreated":         str(attr_val(entry, "whenCreated")),
            "whenChanged":         str(attr_val(entry, "whenChanged")),
            "badPwdCount":         attr_val(entry, "badPwdCount", 0),
            "logonCount":          attr_val(entry, "logonCount", 0),
            "memberOf":            attr_list(entry, "memberOf"),
            "servicePrincipalNames": attr_list(entry, "servicePrincipalName"),
        }
        users.append(user)

    print(f"[+] Found {len(users)} user(s)")
    return users


def enumerate_groups(conn, base_dn):
    print("[*] Enumerating groups...")
    filt = "(objectClass=group)"
    conn.search(base_dn, filt, search_scope=SUBTREE,
                attributes=GROUP_ATTRS, size_limit=0)

    groups = []
    for entry in conn.entries:
        gtype_raw = attr_val(entry, "groupType", None)
        gtype_str = GROUP_TYPE_MAP.get(int(gtype_raw), str(gtype_raw)) if gtype_raw not in (None, "N/A") else "Unknown"

        group = {
            "sAMAccountName":   attr_val(entry, "sAMAccountName"),
            "cn":               attr_val(entry, "cn"),
            "description":      attr_val(entry, "description"),
            "distinguishedName":attr_val(entry, "distinguishedName"),
            "objectSid":        str(attr_val(entry, "objectSid")),
            "groupType":        gtype_str,
            "adminCount":       attr_val(entry, "adminCount", 0),
            "managedBy":        attr_val(entry, "managedBy"),
            "whenCreated":      str(attr_val(entry, "whenCreated")),
            "whenChanged":      str(attr_val(entry, "whenChanged")),
            "memberOf":         attr_list(entry, "memberOf"),
            "members":          attr_list(entry, "member"),
            "memberCount":      len(attr_list(entry, "member")),
        }
        groups.append(group)

    print(f"[+] Found {len(groups)} group(s)")
    return groups


def enumerate_computers(conn, base_dn):
    print("[*] Enumerating computers...")
    filt = "(objectClass=computer)"
    conn.search(base_dn, filt, search_scope=SUBTREE,
                attributes=COMPUTER_ATTRS, size_limit=0)

    computers = []
    for entry in conn.entries:
        uac = attr_val(entry, "userAccountControl", 0)
        last_logon = attr_val(entry, "lastLogonTimestamp", 0)

        comp = {
            "sAMAccountName":       attr_val(entry, "sAMAccountName"),
            "cn":                   attr_val(entry, "cn"),
            "dNSHostName":          attr_val(entry, "dNSHostName"),
            "operatingSystem":      attr_val(entry, "operatingSystem"),
            "operatingSystemVersion": attr_val(entry, "operatingSystemVersion"),
            "distinguishedName":    attr_val(entry, "distinguishedName"),
            "objectSid":            str(attr_val(entry, "objectSid")),
            "uacFlags":             uac_flags(uac),
            "whenCreated":          str(attr_val(entry, "whenCreated")),
            "lastLogon":            win_ts_to_str(last_logon),
        }
        computers.append(comp)

    print(f"[+] Found {len(computers)} computer(s)")
    return computers


def get_domain_info(conn, base_dn):
    print("[*] Fetching domain info...")
    conn.search(base_dn, "(objectClass=domain)",
                attributes=["dc", "distinguishedName", "whenCreated",
                            "minPwdLength", "lockoutThreshold",
                            "maxPwdAge", "pwdHistoryLength",
                            "ms-DS-MachineAccountQuota"],
                size_limit=1)
    if not conn.entries:
        return {}
    e = conn.entries[0]
    return {
        "distinguishedName":       attr_val(e, "distinguishedName"),
        "dc":                      attr_val(e, "dc"),
        "whenCreated":             str(attr_val(e, "whenCreated")),
        "minPwdLength":            attr_val(e, "minPwdLength"),
        "lockoutThreshold":        attr_val(e, "lockoutThreshold"),
        "pwdHistoryLength":        attr_val(e, "pwdHistoryLength"),
        "machineAccountQuota":     attr_val(e, "ms-DS-MachineAccountQuota"),
    }


# ── Display ──────────────────────────────────────────────────────────────────

SEP  = "=" * 70
SEP2 = "-" * 70

def print_domain_summary(info):
    if not info:
        return
    print(f"\n{SEP}")
    print(" DOMAIN INFORMATION")
    print(SEP)
    for k, v in info.items():
        print(f"  {k:<30} {v}")


def print_user_summary(users):
    print(f"\n{SEP}")
    print(f" USERS ({len(users)} total)")
    print(SEP)

    # Interesting accounts first
    privileged   = [u for u in users if u["adminCount"] and int(str(u["adminCount"])) > 0]
    kerberoastable = [u for u in users if u["servicePrincipalNames"]]
    asreproastable = [u for u in users if u["noPreAuth"]]
    unconstrained  = [u for u in users if u["trustedForDelegation"]]
    disabled       = [u for u in users if u["disabled"]]
    pwd_never_exp  = [u for u in users if u["passwordNeverExpires"]]

    print(f"\n  Privileged (adminCount>0) : {len(privileged)}")
    print(f"  Kerberoastable (SPN set)  : {len(kerberoastable)}")
    print(f"  AS-REP Roastable          : {len(asreproastable)}")
    print(f"  Unconstrained delegation  : {len(unconstrained)}")
    print(f"  Disabled accounts         : {len(disabled)}")
    print(f"  Password never expires    : {len(pwd_never_exp)}")

    print(f"\n{SEP2}")
    print("  ALL USERS")
    print(SEP2)
    for u in sorted(users, key=lambda x: x["sAMAccountName"].lower()):
        flags = []
        if u["disabled"]:            flags.append("DISABLED")
        if u["adminCount"] and int(str(u["adminCount"])) > 0: flags.append("ADMIN")
        if u["servicePrincipalNames"]: flags.append("KERBEROASTABLE")
        if u["noPreAuth"]:           flags.append("AS-REP-ROASTABLE")
        if u["trustedForDelegation"]: flags.append("UNCONSTRAINED-DELEG")
        if u["passwordNeverExpires"]: flags.append("PWD-NEVER-EXPIRES")

        flag_str = f"  [{', '.join(flags)}]" if flags else ""
        print(f"\n  [{u['sAMAccountName']}]{flag_str}")
        if u["displayName"] != "N/A":
            print(f"    Display Name    : {u['displayName']}")
        if u["mail"] != "N/A":
            print(f"    Email           : {u['mail']}")
        if u["description"] != "N/A":
            print(f"    Description     : {u['description']}")
        if u["title"] != "N/A":
            print(f"    Title           : {u['title']}")
        if u["department"] != "N/A":
            print(f"    Department      : {u['department']}")
        print(f"    Last Logon      : {u['lastLogon']}")
        print(f"    Pwd Last Set    : {u['pwdLastSet']}")
        print(f"    Logon Count     : {u['logonCount']}")
        if u["servicePrincipalNames"]:
            for spn in u["servicePrincipalNames"]:
                print(f"    SPN             : {spn}")
        if u["memberOf"]:
            for grp in u["memberOf"]:
                print(f"    Member Of       : {grp}")


def print_group_summary(groups):
    print(f"\n{SEP}")
    print(f" GROUPS ({len(groups)} total)")
    print(SEP)
    for g in sorted(groups, key=lambda x: x["sAMAccountName"].lower()):
        flags = []
        if g["adminCount"] and int(str(g["adminCount"])) > 0:
            flags.append("PRIVILEGED")
        flag_str = f"  [{', '.join(flags)}]" if flags else ""
        print(f"\n  [{g['sAMAccountName']}]{flag_str}  ({g['groupType']}, {g['memberCount']} member(s))")
        if g["description"] != "N/A":
            print(f"    Description : {g['description']}")
        if g["managedBy"] != "N/A":
            print(f"    Managed By  : {g['managedBy']}")
        if g["members"]:
            for m in g["members"][:10]:  # cap at 10 for readability
                print(f"    Member      : {m}")
            if len(g["members"]) > 10:
                print(f"    ... and {len(g['members']) - 10} more (see JSON output)")


def print_computer_summary(computers):
    print(f"\n{SEP}")
    print(f" COMPUTERS ({len(computers)} total)")
    print(SEP)
    for c in sorted(computers, key=lambda x: x["cn"].lower()):
        print(f"\n  [{c['cn']}]")
        if c["dNSHostName"] != "N/A":
            print(f"    DNS Name   : {c['dNSHostName']}")
        if c["operatingSystem"] != "N/A":
            print(f"    OS         : {c['operatingSystem']} {c['operatingSystemVersion']}")
        print(f"    Last Logon : {c['lastLogon']}")
        if c["uacFlags"]:
            print(f"    UAC Flags  : {', '.join(c['uacFlags'])}")


# ── Main ─────────────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(
        description="LDAP/AD Enumeration Script",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Anonymous bind
  python3 ldap_enum.py -H 0.0.0.0 -d domain.local

  # Authenticated (NTLM preferred, falls back to SIMPLE)
  python3 ldap_enum.py -H 0.0.0.0 -d domain.local-u ldap -p 'password123'

  # LDAPS (port 636)
  python3 ldap_enum.py -H 0.0.0.0 -d domain.local -u user -p pass --ssl
        """
    )
    p.add_argument("-H", "--host", required=True, help="Target IP or hostname")
    p.add_argument("-d", "--domain", required=True,
                   help="Domain name (e.g. support.htb)")
    p.add_argument("-u", "--username", default="", help="Username (optional)")
    p.add_argument("-p", "--password", default="", help="Password (optional)")
    p.add_argument("--ssl", action="store_true", help="Use LDAPS (port 636)")
    p.add_argument("--port", type=int, default=None,
                   help="Custom port (default: 389 or 636 with --ssl)")
    p.add_argument("-o", "--output", default="ldap_results.json",
                   help="Output JSON file (default: ldap_results.json)")
    p.add_argument("--no-computers", action="store_true",
                   help="Skip computer enumeration")
    return p.parse_args()


def main():
    args = parse_args()

    port = args.port or (636 if args.ssl else 389)
    base_dn = domain_to_dn(args.domain)

    print(f"\n{SEP}")
    print(" LDAP ENUMERATION")
    print(SEP)
    print(f"  Target  : {args.host}:{port}")
    print(f"  Domain  : {args.domain}")
    print(f"  Base DN : {base_dn}")
    print(f"  User    : {args.username or '(anonymous)'}")
    print(f"  SSL     : {args.ssl}")
    print(SEP)

    try:
        conn = build_connection(args.host, args.domain, args.username,
                                args.password, args.ssl, port)
    except LDAPSocketOpenError as e:
        print(f"[!] Cannot connect to {args.host}:{port} — {e}")
        sys.exit(1)
    except LDAPBindError as e:
        print(f"[!] Bind failed — {e}")
        sys.exit(1)
    except LDAPException as e:
        print(f"[!] LDAP error — {e}")
        sys.exit(1)

    domain_info = get_domain_info(conn, base_dn)
    users       = enumerate_users(conn, base_dn)
    groups      = enumerate_groups(conn, base_dn)
    computers   = [] if args.no_computers else enumerate_computers(conn, base_dn)

    conn.unbind()

    # ── Print summaries ──────────────────────────────────────────────────────
    print_domain_summary(domain_info)
    print_user_summary(users)
    print_group_summary(groups)
    if computers:
        print_computer_summary(computers)

    # ── Save JSON ────────────────────────────────────────────────────────────
    results = {
        "meta": {
            "host":      args.host,
            "domain":    args.domain,
            "base_dn":   base_dn,
            "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            "ssl":       args.ssl,
            "port":      port,
        },
        "domain":    domain_info,
        "users":     users,
        "groups":    groups,
        "computers": computers,
        "stats": {
            "total_users":       len(users),
            "total_groups":      len(groups),
            "total_computers":   len(computers),
            "disabled_users":    sum(1 for u in users if u["disabled"]),
            "privileged_users":  sum(1 for u in users if u["adminCount"] and int(str(u["adminCount"])) > 0),
            "kerberoastable":    sum(1 for u in users if u["servicePrincipalNames"]),
            "asrep_roastable":   sum(1 for u in users if u["noPreAuth"]),
        },
    }

    with open(args.output, "w") as fh:
        json.dump(results, fh, indent=2, default=str)

    print(f"\n{SEP}")
    print(f"[+] Results saved to: {args.output}")
    print(SEP)


if __name__ == "__main__":
    main()