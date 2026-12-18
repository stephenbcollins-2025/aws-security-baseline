#!/usr/bin/env bash
# Capture deployment evidence for docs/evidence/ from a SANDBOX account.
#
# Run it after `terraform apply` and after you confirmed the SNS subscription e-mail.
# It triggers safe test events, waits for the alerts, and writes redacted text files.
# Then run `terraform destroy`.
#
#   AWS_PROFILE=sandbox ./scripts/capture_evidence.sh
#
# Needs: aws CLI v2, terraform, jq, python3 with requirements.txt installed, and admin
# rights in a throwaway account. It stops and restarts CloudTrail logging for a few
# seconds on purpose (test 6): never run it in a production account.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT=docs/evidence
TF="terraform -chdir=terraform"
mkdir -p "$OUT"

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
REGION=$($TF output -raw region 2>/dev/null || aws configure get region || echo us-east-1)
PROJECT=$(grep -E '^\s*project\s*=' terraform/terraform.tfvars 2>/dev/null | sed -E 's/.*"(.*)".*/\1/' || true)
PROJECT=${PROJECT:-sec-baseline}
echo "Account $ACCOUNT, region $REGION, project $PROJECT"
read -r -p "This must be a sandbox account. Type SANDBOX to continue: " ok
[ "$ok" = "SANDBOX" ] || { echo "Stopped."; exit 1; }

redact() { sed -E -e "s/$ACCOUNT/XXXXXXXXXXXX/g" -e 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/<email>/g'; }
stamp() { echo "# Captured $(date -u +%Y-%m-%dT%H:%MZ), region $REGION"; }

# 1. What Terraform built
{ stamp; $TF state list | sed -E 's/\[.*\]//' | sort | uniq -c | sort -rn; echo; $TF output; } | redact > "$OUT/01-apply.txt"

# 2. IaC scan
{ stamp; checkov -d terraform --skip-download --compact --quiet || true; } | redact > "$OUT/02-checkov-deployed.txt"

# 3. GuardDuty sample findings
DET=$($TF output -raw guardduty_detector_id)
aws guardduty create-sample-findings --detector-id "$DET" \
  --finding-types "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS" "CryptoCurrency:EC2/BitcoinTool.B!DNS"
sleep 60
{ stamp; aws guardduty list-findings --detector-id "$DET" --max-results 20 --query 'FindingIds' --output json \
  | jq -r '.[]' | head -20 | xargs aws guardduty get-findings --detector-id "$DET" --query 'Findings[].[Type,Severity,Title]' --output table --finding-ids; } \
  | redact > "$OUT/03-guardduty.txt"

# 4. The alert e-mail itself is the one screenshot: save it as 04-alert-email.png (redact the address).

# 5 and 6. Alarms: stop and restart trail logging (tampering), then read alarm history
TRAIL="${PROJECT}-trail"
aws cloudtrail stop-logging --name "$TRAIL"
sleep 5
aws cloudtrail start-logging --name "$TRAIL"
echo "Waiting 6 minutes for CloudTrail delivery and the alarm evaluation..."
sleep 360
{ stamp; aws cloudwatch describe-alarms --alarm-name-prefix "$PROJECT-" \
    --query 'MetricAlarms[].[AlarmName,StateValue,StateUpdatedTimestamp]' --output table;
  echo; aws cloudwatch describe-alarm-history --alarm-name "$PROJECT-cloudtrail-tampering" --history-item-type StateUpdate \
    --max-records 5 --query 'AlarmHistoryItems[].[Timestamp,HistorySummary]' --output table; } | redact > "$OUT/06-trail-alarm.txt"
echo "For 05-root-alarm: sign in once as root (with MFA), then rerun only this block or screenshot the alarm."

# 7. AWS Config compliance
{ stamp; aws configservice describe-compliance-by-config-rule \
    --query 'ComplianceByConfigRules[].[ConfigRuleName,Compliance.ComplianceType]' --output table; } | redact > "$OUT/07-config.txt"

# 8. Auditor against the live account (exit code 2 means HIGH findings; keep going)
{ stamp; python3 scripts/aws_audit.py --checks s3 sg iam trail --region "$REGION" --format table || true; } | redact > "$OUT/08-auditor.txt"

echo "Done. Review every file in $OUT for anything private, commit, then: terraform -chdir=terraform destroy"
