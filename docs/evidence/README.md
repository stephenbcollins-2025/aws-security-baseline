# Deployment evidence

Proof that this baseline works in a real AWS account, captured from a sandbox deployment and torn down afterwards with `terraform destroy`.

| # | What to capture | How to trigger it | File |
|---|---|---|---|
| 1 | `terraform apply` summary (resources created) | Deploy per the main README | `01-apply.png` |
| 2 | Checkov output: 0 failed | `checkov -d terraform` | `02-checkov.png` |
| 3 | GuardDuty sample findings | GuardDuty console → Settings → Generate sample findings | `03-guardduty.png` |
| 4 | SNS alert email for a GuardDuty finding (severity ≥ 7) | Arrives after step 3 | `04-alert-email.png` |
| 5 | CloudWatch alarm: root account use | Sign in as root once (with MFA) | `05-root-alarm.png` |
| 6 | CloudWatch alarm: trail tampering | `aws cloudtrail stop-logging --name <trail>` then `start-logging` | `06-trail-alarm.png` |
| 7 | AWS Config compliance view (15 rules) | Config console → Rules | `07-config.png` |
| 8 | Auditor run against the account | `python scripts/aws_audit.py --format table` | `08-auditor.txt` |

Redact the account ID and email addresses before committing. Note the date of the deployment and the approximate cost.
