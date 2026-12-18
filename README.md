# AWS Security Baseline

[![CI](https://github.com/stephenbcollins-2025/aws-security-baseline/actions/workflows/ci.yml/badge.svg)](https://github.com/stephenbcollins-2025/aws-security-baseline/actions/workflows/ci.yml)

**Terraform that switches on the security fundamentals for an AWS account, plus a read-only Python auditor and incident playbooks for the attacks it detects.**

> Initial version published Dec 2026; development continues in the open through issues and pull requests. Evidence: [docs/evidence](docs/evidence/) holds the Checkov scan now; `scripts/capture_evidence.sh` captures the live-account evidence from a sandbox deploy.

It answers the first question in any cloud security review: *are logging, threat detection, continuous compliance and alerting actually on, and would we notice an attacker?*

## What it deploys

```mermaid
flowchart LR
  subgraph Logging
    CT["CloudTrail<br/>multi-region · log validation<br/>S3 data events"] --> S3[("Audit log bucket<br/>KMS · versioned · TLS-only<br/>public access blocked")]
    CT --> CWL["CloudWatch Logs"]
  end
  subgraph Detection
    GD["GuardDuty<br/>S3 · EKS · malware · RDS"]
    CFG["AWS Config<br/>15 managed rules"]
    MF["7 metric filters + alarms<br/>root use · no-MFA sign-in · trail tampering<br/>IAM / SG / KMS changes"]
  end
  CWL --> MF
  GD -- "EventBridge (sev ≥ 7)" --> SNS["SNS (KMS)<br/>security alerts"]
  MF --> SNS
  CFG --> SNS
  SNS --> E["Email / SOC"]
```

| Area | Resources | Controls |
|---|---|---|
| **Audit logging** | Multi-region CloudTrail with log file validation, KMS encryption, S3 data events, CloudWatch Logs delivery; hardened log bucket (public access blocked, versioning, TLS-only policy, lifecycle, access logging) | NIST CSF DE.CM-09 · CIS v8 8.2, 8.9, 3.11 · CIS AWS 3.1–3.7 |
| **Threat detection** | GuardDuty with S3, EKS audit, EBS malware and RDS login protection | NIST CSF DE.CM · CIS v8 13.1 |
| **Continuous compliance** | AWS Config recorder + 15 managed rules (root MFA, no root keys, console MFA, key rotation, public S3, open SSH, encrypted volumes …) | NIST CSF ID.RA / PR.PS · CIS v8 4.1 |
| **Detection engineering** | 7 CloudWatch metric filters + alarms mapped to MITRE ATT&CK (T1078.004, T1110, T1562.008, T1098, T1562.007, T1485) | CIS AWS 4.x · NIST CSF DE.AE |
| **Identity & data** | Password policy (14+ chars, 24 history), IAM Access Analyzer, account-level S3 public access block, EBS encryption by default | NIST CSF PR.AA / PR.DS · CIS v8 5.2, 3.11 |
| **Alerting** | KMS-encrypted SNS topic; GuardDuty findings routed through EventBridge with a readable message template | NIST CSF RS.MA |

**IaC security:** Checkov reports 134 passed, 0 failed. Nine checks are skipped, each with a written justification inline next to the resource (for example, KMS key policies must use `"*"`, and S3 access-log targets only support SSE-S3). Accepting risk explicitly, with a reason, is how a real team handles scanner findings.

## Read-only auditor: `scripts/aws_audit.py`

```bash
pip install -r requirements.txt
python scripts/aws_audit.py --checks s3 sg iam trail --region us-east-1
# [HIGH  ] s3    leaky-bucket        ACL grants READ to AllUsers  (T1530, CIS AWS 2.1.4)
# [HIGH  ] sg    sg-0abc...          SSH (22/tcp) open to the internet  (T1133, CIS AWS 5.2)
# [HIGH  ] iam   alice               Console access without MFA  (T1078, CIS AWS 1.10)
```

| Check | Finds |
|---|---|
| `s3` | Public ACLs, public bucket policies, missing public access block, no default encryption, no versioning |
| `sg` | 0.0.0.0/0 or ::/0 to SSH, RDP, databases, SMB, Telnet, or all traffic |
| `iam` | Root keys / no root MFA, console users without MFA, keys older than 90 days, never-used keys |
| `trail` | Root activity, defense-evasion calls (StopLogging, DeleteDetector, PutBucketPolicy …), brute-force console sign-ins |

- Needs only the AWS-managed `SecurityAudit` policy, which is read-only.
- Prints JSON with `--format json`.
- Exits with code 2 on any HIGH finding, so it can gate a pipeline.

## Incident playbooks

[docs/incident_playbooks.md](docs/incident_playbooks.md) has four playbooks following the NIST SP 800-61 phases: credential theft, privilege escalation, S3 data exfiltration and cryptomining. Each covers triggers, ATT&CK mapping, and the steps to identify, contain, eradicate and recover, plus lessons learned.

## Deploy

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars   # set alert_email
terraform init && terraform plan && terraform apply
```

Confirm the SNS subscription email afterwards. **Cost note:** GuardDuty, Config and CloudTrail data events are billed. Run it in a sandbox account and `terraform destroy` when done.

To prove it works, run `scripts/capture_evidence.sh` before you destroy it. It creates GuardDuty sample findings, trips the trail-tampering alarm, reads Config compliance and runs the auditor against the account, then writes redacted text files to [docs/evidence](docs/evidence/). Steps and status: [docs/evidence/README.md](docs/evidence/README.md).

## CI

On every push, GitHub Actions runs:
- `terraform fmt` and `terraform validate`
- a Checkov IaC scan
- 11 pytest tests against **moto**, which simulates AWS in memory, so no real account or credentials are needed

## Stack
`Terraform` · `AWS (CloudTrail, GuardDuty, Config, KMS, S3, CloudWatch, EventBridge, SNS, IAM Access Analyzer)` · `Python / boto3` · `moto` · `pytest` · `Checkov` · `GitHub Actions` · `MITRE ATT&CK` · `CIS AWS Foundations` · `NIST CSF 2.0`

---
Stephen Collins · [LinkedIn](https://linkedin.com/in/stephen-b-collins) · MIT License
