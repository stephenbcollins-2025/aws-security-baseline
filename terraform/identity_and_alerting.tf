# ---------------------------------------------------------------------------
# Identity hardening and alert routing
#   - Account password policy (CIS AWS Foundations 1.8-1.9)
#   - IAM Access Analyzer for external and public access findings
#   - S3 account-level public access block
#   - EBS encryption by default
#   - KMS-encrypted SNS topic fed by GuardDuty (via EventBridge), CloudWatch
#     alarms, Config and CloudTrail
# Controls: NIST CSF PR.AA / PR.DS / RS.MA · CIS v8 5.2, 6.5, 3.11
# ---------------------------------------------------------------------------

resource "aws_iam_account_password_policy" "baseline" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
  max_password_age               = 90
}

resource "aws_accessanalyzer_analyzer" "account" {
  analyzer_name = "${var.project}-access-analyzer"
  type          = "ACCOUNT"
}

resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_ebs_encryption_by_default" "on" {
  enabled = true
}

# ---- Alert routing --------------------------------------------------------

resource "aws_sns_topic" "security_alerts" {
  name              = "${var.project}-security-alerts"
  kms_master_key_id = aws_kms_key.logs.id
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid       = "AllowSecurityServicesPublish"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]
    principals {
      type = "Service"
      identifiers = [
        "events.amazonaws.com",
        "cloudwatch.amazonaws.com",
        "config.amazonaws.com",
        "cloudtrail.amazonaws.com",
      ]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_sns_topic_policy" "security_alerts" {
  arn    = aws_sns_topic.security_alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  name        = "${var.project}-guardduty-findings"
  description = "GuardDuty findings at or above the configured severity"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", var.guardduty_alert_min_severity] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_to_sns" {
  rule      = aws_cloudwatch_event_rule.guardduty_findings.name
  target_id = "sns"
  arn       = aws_sns_topic.security_alerts.arn

  input_transformer {
    input_paths = {
      severity = "$.detail.severity"
      type     = "$.detail.type"
      region   = "$.region"
      account  = "$.account"
      title    = "$.detail.title"
    }
    input_template = "\"GuardDuty <severity> | <type> | account <account> | <region> | <title>\""
  }
}
