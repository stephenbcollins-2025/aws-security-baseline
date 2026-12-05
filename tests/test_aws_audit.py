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
