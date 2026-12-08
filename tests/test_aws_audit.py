"""Unit tests for scripts/aws_audit.py against moto's in-memory AWS (no real account needed)."""
import os
import sys

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import aws_audit  # noqa: E402

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def _fake_creds(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)


def issues(findings, check=None):
    return [f.issue for f in findings if check is None or f.check == check]


@mock_aws
def test_public_acl_bucket_is_high_and_private_bucket_is_clean():
    s = boto3.Session(region_name=REGION)
    s3 = s.client("s3")
    s3.create_bucket(Bucket="leaky")
    s3.put_bucket_acl(Bucket="leaky", ACL="public-read")
    s3.create_bucket(Bucket="locked")
    s3.put_public_access_block(Bucket="locked", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_encryption(Bucket="locked", ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_bucket_versioning(Bucket="locked", VersioningConfiguration={"Status": "Enabled"})

    f = aws_audit.audit_s3(s)
    assert any(x.resource == "leaky" and x.severity == "HIGH" and "AllUsers" in x.issue for x in f)
    assert not [x for x in f if x.resource == "locked"]


@mock_aws
def test_open_ssh_and_all_traffic_flagged_private_rule_not():
    s = boto3.Session(region_name=REGION)
    ec2 = s.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    bad = ec2.create_security_group(GroupName="bad", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=bad, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    worse = ec2.create_security_group(GroupName="worse", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=worse, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ok = ec2.create_security_group(GroupName="ok", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=ok, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}])

    f = aws_audit.audit_security_groups(s)
    assert any(x.resource == bad and "SSH" in x.issue and x.mitre == "T1133" for x in f)
    assert any(x.resource == worse and "All traffic" in x.issue for x in f)
    assert not [x for x in f if x.resource == ok]


@mock_aws
def test_console_user_without_mfa_is_flagged():
    s = boto3.Session(region_name=REGION)
    iam = s.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Example-Passw0rd!")
    iam.create_user(UserName="svc-bot")          # no console access
    iam.create_access_key(UserName="svc-bot")

    f = aws_audit.audit_iam(s)
    assert any(x.resource == "alice" and "without MFA" in x.issue for x in f)
    assert not any(x.resource == "svc-bot" and "MFA" in x.issue for x in f)


def test_main_exit_code_gates_on_high(monkeypatch):
    monkeypatch.setattr(aws_audit, "CHECKS", {
        "s3": lambda s: [aws_audit.Finding("s3", "HIGH", "b", "public", "T1530", "CIS AWS 2.1.4")],
        "sg": lambda s: [], "iam": lambda s: [], "trail": lambda s: []})
    assert aws_audit.main(["--checks", "s3", "--region", REGION]) == 2
    assert aws_audit.main(["--checks", "sg", "--region", REGION]) == 0


# --------------------------------------------------------------- S3 ----
@mock_aws
def test_public_bucket_policy_is_high():
    s = boto3.Session(region_name=REGION)
    s3 = s.client("s3")
    s3.create_bucket(Bucket="policy-public")
    s3.put_bucket_policy(Bucket="policy-public", Policy=(
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",'
        '"Action":"s3:GetObject","Resource":"arn:aws:s3:::policy-public/*"}]}'))
    f = aws_audit.audit_s3(s)
    assert any(x.resource == "policy-public" and x.severity == "HIGH" and "policy" in x.issue for x in f)


@mock_aws
def test_bucket_without_encryption_versioning_or_block_gets_medium_and_low():
    s = boto3.Session(region_name=REGION)
    s.client("s3").create_bucket(Bucket="bare")
    found = {(x.severity, x.cis) for x in aws_audit.audit_s3(s) if x.resource == "bare"}
    assert ("MEDIUM", "CIS AWS 2.1.4") in found       # public access block
    assert ("LOW", "CIS AWS 2.1.3") in found          # versioning
    if ("MEDIUM", "CIS AWS 2.1.1") not in found:      # newer moto applies SSE-S3 by default, like AWS
        assert not [x for x in aws_audit.audit_s3(s) if "encryption" in x.issue]


# --------------------------------------------------------------- SG ----
@mock_aws
def test_rdp_ipv6_and_database_ports_flagged():
    s = boto3.Session(region_name=REGION)
    ec2 = s.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    rdp6 = ec2.create_security_group(GroupName="rdp6", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=rdp6, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
    db = ec2.create_security_group(GroupName="db", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=db, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    web = ec2.create_security_group(GroupName="web", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=web, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    f = aws_audit.audit_security_groups(s)
    assert any(x.resource == rdp6 and "3389" in x.issue and x.mitre == "T1133" for x in f)
    assert any(x.resource == db and "3306" in x.issue and x.mitre == "T1190" for x in f)
    assert not [x for x in f if x.resource == web], "HTTPS to the internet is expected, not a finding"


# -------------------------------------------------------------- IAM ----
@mock_aws
def test_root_without_mfa_is_high():
    s = boto3.Session(region_name=REGION)
    f = aws_audit.audit_iam(s)
    assert any(x.resource == "root" and "no MFA" in x.issue and x.severity == "HIGH" for x in f)


@mock_aws
def test_old_and_unused_access_keys(monkeypatch):
    s = boto3.Session(region_name=REGION)
    iam = s.client("iam")
    iam.create_user(UserName="old-bot")
    key = iam.create_access_key(UserName="old-bot")["AccessKey"]["AccessKeyId"]
    import datetime as dt
    monkeypatch.setattr(aws_audit, "_now",
                        lambda: dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=120))
    f = [x for x in aws_audit.audit_iam(s) if x.resource == f"old-bot/{key}"]
    assert any(x.severity == "MEDIUM" and "days old" in x.issue for x in f)
    assert any(x.severity == "LOW" and "never used" in x.issue for x in f)


# ------------------------------------------------------------ Trail ----
class _FakeTrail:
    """Stands in for the CloudTrail client: moto's lookup_events does not return custom events."""

    def __init__(self, events):
        self._events = events

    def get_paginator(self, _name):
        return self

    def paginate(self, **_kw):
        return [{"Events": self._events}]


class _FakeSession:
    def __init__(self, events):
        self._ct = _FakeTrail(events)

    def client(self, _name):
        return self._ct


def _event(name, identity, **detail):
    import datetime as dt
    import json
    body = {"userIdentity": identity, **detail}
    return {"EventName": name, "EventTime": dt.datetime(2026, 12, 1, 12, 0), "CloudTrailEvent": json.dumps(body)}


def test_trail_hunt_finds_root_use_evasion_and_brute_force():
    user = {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/mallory"}
    events = [
        _event("GetCallerIdentity", {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}),
        _event("StopLogging", user),
        *[_event("ConsoleLogin", user, sourceIPAddress="203.0.113.7",
                 responseElements={"ConsoleLogin": "Failure"}) for _ in range(6)],
        _event("ConsoleLogin", user, sourceIPAddress="198.51.100.2",
               responseElements={"ConsoleLogin": "Failure"}),
    ]
    f = aws_audit.hunt_cloudtrail(_FakeSession(events))
    assert any("Root activity" in x.issue for x in f)
    assert any("StopLogging" in x.issue and x.mitre == "T1562" for x in f)
    assert any(x.resource == "203.0.113.7" and x.severity == "MEDIUM" for x in f)
    assert not any(x.resource == "198.51.100.2" for x in f), "one failure is below the threshold"


# -------------------------------------------------------------- CLI ----
def test_json_output_is_machine_readable(monkeypatch, capsys):
    import json
    monkeypatch.setattr(aws_audit, "CHECKS", {
        "s3": lambda s: [aws_audit.Finding("s3", "LOW", "b", "versioning off", "T1485", "CIS AWS 2.1.3")],
        "sg": lambda s: [], "iam": lambda s: [], "trail": lambda s: []})
    assert aws_audit.main(["--checks", "s3", "--region", REGION, "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == [{"check": "s3", "severity": "LOW", "resource": "b", "issue": "versioning off",
                     "mitre": "T1485", "cis": "CIS AWS 2.1.3"}]
