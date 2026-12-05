# Cloud incident response playbooks

Four playbooks for the cloud-compromise scenarios this baseline is built to detect. Each follows NIST SP 800-61 phases. **Preserve evidence before you change anything**: CloudTrail, GuardDuty findings, VPC Flow Logs, and resource configuration snapshots.

---

## PB-1: Credential theft (exposed IAM access key)

| | |
|---|---|
| **Triggers** | GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.*`, `Discovery:IAMUser/AnomalousBehavior`; key found in a public repo (GitHub secret scanning, AWS Health "exposed credentials" notice); `aws_audit.py trail` shows API calls from an unfamiliar IP or region |
| **ATT&CK** | T1552.001 Credentials in Files · T1078.004 Valid Cloud Accounts |

1. **Identify:** in CloudTrail, find every event for the key's `accessKeyId`: source IPs, regions, user agents, `eventName`s. Look for `GetCallerIdentity` (attacker checking what the key is), `ListBuckets`, `CreateUser`, `CreateAccessKey`, `RunInstances`.
2. **Contain:** deactivate the key (`aws iam update-access-key --status Inactive`), *don't delete it yet*. Attach an explicit deny-all inline policy to the user. Revoke active role sessions (IAM → Roles → Revoke active sessions) for any role the key could assume.
3. **Eradicate:** delete anything the attacker created (users, keys, roles, Lambda functions, EC2 instances, in **every** region). Remove the leaked secret from source control history and rotate any other secrets in the same file.
4. **Recover:** issue a new key only if one is truly needed; prefer IAM roles / IAM Identity Center short-lived credentials.
5. **Lessons:** enforce pre-commit secret scanning; add a Config rule or SCP blocking long-lived keys for humans.

## PB-2: Privilege escalation

| | |
|---|---|
| **Triggers** | `iam-policy-changes` alarm; GuardDuty `PrivilegeEscalation:IAMUser/AnomalousBehavior`; IAM Access Analyzer finding |
| **ATT&CK** | T1098 Account Manipulation · T1548 Abuse Elevation Control |

1. **Identify:** which principal called `AttachUserPolicy` / `PutRolePolicy` / `CreatePolicyVersion` / `UpdateAssumeRolePolicy` / `PassRole`, and what did the new permissions allow? Use IAM Access Advisor to see what was actually used.
2. **Contain:** remove the added policy or version (`set-default-policy-version` to the prior one), restore the trust policy, revoke sessions on affected roles.
3. **Eradicate / recover:** investigate the original principal as compromised (run PB-1); review permission boundaries.
4. **Lessons:** permission boundaries on delegated admins; SCPs denying `iam:CreatePolicyVersion` outside a pipeline role.

## PB-3: S3 data exfiltration

| | |
|---|---|
| **Triggers** | GuardDuty `Exfiltration:S3/AnomalousBehavior`, `Policy:S3/BucketBlockPublicAccessDisabled`; Config `S3_BUCKET_PUBLIC_READ_PROHIBITED` non-compliant; spike in `GetObject` data events |
| **ATT&CK** | T1530 Data from Cloud Storage · T1537 Transfer Data to Cloud Account |

1. **Identify:** from S3 data events in CloudTrail, list the principal, source IP, object keys and byte counts. Check for `PutBucketPolicy`, `PutBucketAcl`, `PutBucketReplication` to an external account.
2. **Contain:** re-enable the bucket public access block, revert the bucket policy, and add a temporary explicit deny for the suspicious principal or IP.
3. **Assess:** classify the data that left (PII, PCI, PHI). This decides whether breach-notification obligations apply. Bring in legal and compliance.
4. **Recover / lessons:** account-level public access block (this baseline sets it), Macie for data classification, VPC endpoint policies.

## PB-4: Cryptomining

| | |
|---|---|
| **Triggers** | GuardDuty `CryptoCurrency:EC2/BitcoinTool.B!DNS`, `Impact:EC2/BitcoinDomainRequest`; billing anomaly; burst of `RunInstances` for GPU types in unused regions |
| **ATT&CK** | T1496 Resource Hijacking |

1. **Identify:** list instances by launch time across all regions; correlate with the `RunInstances` caller.
2. **Contain:** snapshot the EBS volumes for forensics, then isolate the instances (swap in a no-ingress/no-egress security group) and stop them.
3. **Eradicate:** terminate after evidence capture; run PB-1 on the credential that launched them.
4. **Lessons:** SCP restricting regions and instance families; AWS Budgets alerts; GuardDuty Runtime Monitoring.
