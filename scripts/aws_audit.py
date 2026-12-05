#!/usr/bin/env python3
"""
Read-only AWS security audit (boto3).

Checks
  s3     Buckets that are public through ACLs, bucket policy, or a missing public access block;
         buckets without default encryption or versioning.
  sg     Security groups that allow 0.0.0.0/0 or ::/0 to admin and database ports.
  iam    Users with console access but no MFA, access keys older than N days, unused keys,
         and whether the root account has access keys.
  trail  CloudTrail hunting: root activity, failed console sign-ins, and defense-evasion
         API calls (StopLogging, DeleteTrail, DeleteDetector, PutBucketPolicy ...) in the last N hours.

Usage
  python scripts/aws_audit.py --checks s3 sg iam trail --region us-east-1 --format json
  Exit code 2 when any HIGH finding exists, so it can gate a CI pipeline.

Needs read-only permissions only (the AWS-managed SecurityAudit policy is enough).
Each finding carries a MITRE ATT&CK technique and a CIS AWS Foundations reference.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from dataclasses import asdict, dataclass

import boto3
from botocore.exceptions import ClientError

RISKY_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL",
               27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 23: "Telnet", 445: "SMB"}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
EVASION_EVENTS = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
                  "DeleteDetector", "DisableSecurityHub", "DeleteFlowLogs",
                  "StopConfigurationRecorder", "DeleteConfigurationRecorder",
                  "PutBucketPolicy", "DeleteBucketEncryption", "ScheduleKeyDeletion"}


@dataclass
class Finding:
    check: str
    severity: str          # HIGH / MEDIUM / LOW
    resource: str
    issue: str
    mitre: str
    cis: str


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ---------------------------------------------------------------- S3 ----
def audit_s3(session) -> list[Finding]:
    s3 = session.client("s3")
    out: list[Finding] = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            fully_blocked = all(pab.get(k) for k in
                                ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        except ClientError:
            fully_blocked = False
        if not fully_blocked:
            out.append(Finding("s3", "MEDIUM", name, "Bucket-level public access block not fully enabled",
                               "T1530", "CIS AWS 2.1.4"))

        acl = s3.get_bucket_acl(Bucket=name)
        for g in acl.get("Grants", []):
            uri = g.get("Grantee", {}).get("URI", "")
            if uri.endswith("/global/AllUsers") or uri.endswith("/global/AuthenticatedUsers"):
                out.append(Finding("s3", "HIGH", name, f"ACL grants {g['Permission']} to {uri.rsplit('/', 1)[-1]}",
                                   "T1530", "CIS AWS 2.1.4"))
        try:
            if s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]:
                out.append(Finding("s3", "HIGH", name, "Bucket policy makes the bucket public",
                                   "T1530", "CIS AWS 2.1.4"))
        except ClientError:
            pass  # no policy

        try:
            s3.get_bucket_encryption(Bucket=name)
        except ClientError:
            out.append(Finding("s3", "MEDIUM", name, "No default encryption configured",
                               "T1530", "CIS AWS 2.1.1"))
        if s3.get_bucket_versioning(Bucket=name).get("Status") != "Enabled":
            out.append(Finding("s3", "LOW", name, "Versioning disabled (ransomware / deletion recovery)",
                               "T1485", "CIS AWS 2.1.3"))
    return out


# ---------------------------------------------------------------- SG ----
def audit_security_groups(session) -> list[Finding]:
    ec2 = session.client("ec2")
    out: list[Finding] = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            for perm in sg.get("IpPermissions", []):
                cidrs = {r["CidrIp"] for r in perm.get("IpRanges", [])} | \
                        {r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])}
                if not cidrs & OPEN_CIDRS:
                    continue
                proto = perm.get("IpProtocol")
                lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
                if proto == "-1":
                    out.append(Finding("sg", "HIGH", sg["GroupId"], "All traffic open to the internet",
                                       "T1190", "CIS AWS 5.2"))
                    continue
                for port, svc in RISKY_PORTS.items():
                    if lo <= port <= hi:
                        out.append(Finding("sg", "HIGH", sg["GroupId"],
                                           f"{svc} ({port}/{proto}) open to the internet",
                                           "T1133" if port in (22, 3389) else "T1190", "CIS AWS 5.2"))
    return out


# --------------------------------------------------------------- IAM ----
def audit_iam(session, max_key_age_days: int = 90) -> list[Finding]:
    iam = session.client("iam")
    out: list[Finding] = []
    summary = iam.get_account_summary()["SummaryMap"]
    if summary.get("AccountAccessKeysPresent", 0):
        out.append(Finding("iam", "HIGH", "root", "Root account has access keys", "T1078.004", "CIS AWS 1.4"))
    if not summary.get("AccountMFAEnabled", 0):
        out.append(Finding("iam", "HIGH", "root", "Root account has no MFA", "T1078.004", "CIS AWS 1.5"))

    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            try:
                iam.get_login_profile(UserName=name)
                has_console = True
            except ClientError:
                has_console = False
            if has_console and not iam.list_mfa_devices(UserName=name)["MFADevices"]:
                out.append(Finding("iam", "HIGH", name, "Console access without MFA", "T1078", "CIS AWS 1.10"))

            for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                if key["Status"] != "Active":
                    continue
                age = (_now() - key["CreateDate"]).days
                if age > max_key_age_days:
                    out.append(Finding("iam", "MEDIUM", f"{name}/{key['AccessKeyId']}",
                                       f"Active access key is {age} days old (> {max_key_age_days})",
                                       "T1552", "CIS AWS 1.14"))
                last = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])["AccessKeyLastUsed"]
                if "LastUsedDate" not in last and age > 30:
                    out.append(Finding("iam", "LOW", f"{name}/{key['AccessKeyId']}",
                                       "Active access key never used; remove it", "T1552", "CIS AWS 1.12"))
    return out


# ------------------------------------------------------------- Trail ----
def hunt_cloudtrail(session, hours: int = 24) -> list[Finding]:
    ct = session.client("cloudtrail")
    start = _now() - dt.timedelta(hours=hours)
    out: list[Finding] = []
    failed_logins: dict[str, int] = {}

    for page in ct.get_paginator("lookup_events").paginate(StartTime=start, EndTime=_now()):
        for ev in page["Events"]:
            detail = json.loads(ev.get("CloudTrailEvent", "{}"))
            name = ev.get("EventName", "")
            ident = detail.get("userIdentity", {})
            who = ident.get("arn") or ident.get("type", "unknown")
            when = ev["EventTime"].isoformat() if hasattr(ev.get("EventTime"), "isoformat") else str(ev.get("EventTime"))

            if ident.get("type") == "Root" and detail.get("eventType") != "AwsServiceEvent":
                out.append(Finding("trail", "HIGH", who, f"Root activity: {name} at {when}", "T1078.004", "CIS AWS 4.3"))
            if name in EVASION_EVENTS:
                out.append(Finding("trail", "HIGH", who, f"Defense-evasion API call {name} at {when}",
                                   "T1562", "CIS AWS 4.5"))
            if name == "ConsoleLogin" and (detail.get("responseElements") or {}).get("ConsoleLogin") == "Failure":
                ip = detail.get("sourceIPAddress", "?")
                failed_logins[ip] = failed_logins.get(ip, 0) + 1

    for ip, n in failed_logins.items():
        if n >= 5:
            out.append(Finding("trail", "MEDIUM", ip, f"{n} failed console sign-ins in {hours}h (possible brute force)",
                               "T1110", "CIS AWS 4.6"))
    return out


CHECKS = {"s3": audit_s3, "sg": audit_security_groups, "iam": audit_iam, "trail": hunt_cloudtrail}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--checks", nargs="+", choices=list(CHECKS), default=list(CHECKS))
    ap.add_argument("--region", default=None)
    ap.add_argument("--profile", default=None)
    ap.add_argument("--format", choices=["table", "json"], default="table")
    args = ap.parse_args(argv)

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    findings: list[Finding] = []
    for c in args.checks:
        findings += CHECKS[c](session)

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: (order[f.severity], f.check, f.resource))
    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity:<6}] {f.check:<5} {f.resource:<40} {f.issue}  ({f.mitre}, {f.cis})")
        print(f"\n{len(findings)} finding(s)")
    return 2 if any(f.severity == "HIGH" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
