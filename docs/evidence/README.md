# Deployment evidence

Proof that this baseline works, captured as text so it can be diffed and checked. The account ID and e-mail addresses are redacted by the capture script.

| # | Evidence | How it is produced | File | Status |
|---|---|---|---|---|
| 1 | Resources Terraform created, and its outputs | `scripts/capture_evidence.sh` after `terraform apply` | `01-apply.txt` | needs a sandbox deploy |
| 2 | Checkov: 134 passed, 0 failed, 9 skipped with reasons | `checkov -d terraform --skip-download` | [`02-checkov.txt`](02-checkov.txt) | **captured 2026-12-18** |
| 3 | GuardDuty sample findings (credential exfiltration, cryptomining) | capture script, `create-sample-findings` | `03-guardduty.txt` | needs a sandbox deploy |
| 4 | SNS alert e-mail for a GuardDuty finding (severity 7 or more) | arrives after step 3; the one screenshot | `04-alert-email.png` | needs a sandbox deploy |
| 5 | CloudWatch alarm: root account use | sign in as root once, with MFA | `05-root-alarm.txt` | needs a sandbox deploy |
| 6 | CloudWatch alarm: trail tampering | capture script stops and restarts logging | `06-trail-alarm.txt` | needs a sandbox deploy |
| 7 | AWS Config compliance for the 15 rules | capture script | `07-config.txt` | needs a sandbox deploy |
| 8 | Auditor run against the live account | capture script | `08-auditor.txt` | needs a sandbox deploy |

## Running the capture (about 30 minutes)

1. Use a throwaway AWS account (an AWS Organizations member account or a fresh account). Set an AWS Budgets alert first.
2. `cd terraform && cp terraform.tfvars.example terraform.tfvars`, set `alert_email`, then `terraform init && terraform apply`.
3. Confirm the SNS subscription e-mail.
4. From the repo root: `AWS_PROFILE=<sandbox> ./scripts/capture_evidence.sh`. It asks you to type `SANDBOX` before it changes anything.
5. Save the alert e-mail as `04-alert-email.png`, read every file for anything private, and commit.
6. `terraform -chdir=terraform destroy`, and note the date and the cost here.

The script stops CloudTrail logging for a few seconds to prove the tampering alarm works. Never run it in a production account.
