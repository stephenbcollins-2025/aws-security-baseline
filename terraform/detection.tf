# ---------------------------------------------------------------------------
# Threat detection and continuous compliance
#   - GuardDuty with S3, EKS audit, malware and runtime protection features
#   - AWS Config recorder + managed rules for the most-abused misconfigurations
#   - CloudWatch metric filters + alarms for CIS AWS Foundations "monitoring"
#     controls (root use, console sign-in without MFA, CloudTrail tampering,
#     IAM policy changes, security group changes)
# Controls: NIST CSF DE.CM / DE.AE · CIS v8 8.11, 13.1 · ISO 27001 8.16
# ---------------------------------------------------------------------------

resource "aws_guardduty_detector" "main" {
  #checkov:skip=CKV2_AWS_3:Single account; org-wide delegated admin is out of scope for this baseline
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "features" {
  for_each    = toset(["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS"])
  detector_id = aws_guardduty_detector.main.id
  name        = each.key
  status      = "ENABLED"
}

# ---- AWS Config ----------------------------------------------------------

data "aws_iam_policy_document" "config_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  name               = "${var.project}-config-recorder"
  assume_role_policy = data.aws_iam_policy_document.config_assume.json
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "main" {
  name     = "${var.project}-recorder"
  role_arn = aws_iam_role.config.arn
  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "${var.project}-delivery"
  s3_bucket_name = aws_s3_bucket.logs.id
  s3_key_prefix  = "config"
  sns_topic_arn  = aws_sns_topic.security_alerts.arn
  depends_on     = [aws_config_configuration_recorder.main, aws_s3_bucket_policy.logs]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

locals {
  # AWS-managed Config rules: identifier => why it matters
  config_rules = {
    ROOT_ACCOUNT_MFA_ENABLED                = "Root account must have MFA"
    IAM_ROOT_ACCESS_KEY_CHECK               = "Root account must have no access keys"
    MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS      = "Console users must use MFA"
    IAM_USER_UNUSED_CREDENTIALS_CHECK       = "Disable credentials unused for 90 days"
    ACCESS_KEYS_ROTATED                     = "Rotate access keys within 90 days"
    IAM_PASSWORD_POLICY                     = "Account password policy meets baseline"
    CLOUD_TRAIL_ENABLED                     = "CloudTrail must stay on"
    CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED = "Trail log files must be tamper-evident"
    S3_BUCKET_PUBLIC_READ_PROHIBITED        = "No publicly readable buckets"
    S3_BUCKET_PUBLIC_WRITE_PROHIBITED       = "No publicly writable buckets"
    S3_BUCKET_SSL_REQUESTS_ONLY             = "Buckets must deny plain HTTP"
    INCOMING_SSH_DISABLED                   = "No 0.0.0.0/0 on port 22"
    RESTRICTED_INCOMING_TRAFFIC             = "No 0.0.0.0/0 on common admin/database ports"
    ENCRYPTED_VOLUMES                       = "EBS volumes must be encrypted"
    GUARDDUTY_ENABLED_CENTRALIZED           = "GuardDuty must stay on"
  }
}

resource "aws_config_config_rule" "managed" {
  for_each    = local.config_rules
  name        = lower(replace(each.key, "_", "-"))
  description = each.value

  source {
    owner             = "AWS"
    source_identifier = each.key
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# ---- CloudWatch metric filters + alarms (CIS AWS Foundations, section 4) ----

locals {
  metric_alarms = {
    root-account-usage = {
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
      description = "Root account used (MITRE T1078.004)"
    }
    console-signin-without-mfa = {
      pattern     = "{ ($.eventName = \"ConsoleLogin\") && ($.additionalEventData.MFAUsed != \"Yes\") && ($.userIdentity.type = \"IAMUser\") && ($.responseElements.ConsoleLogin = \"Success\") }"
      description = "Console sign-in without MFA (T1078)"
    }
    console-signin-failures = {
      pattern     = "{ ($.eventName = \"ConsoleLogin\") && ($.errorMessage = \"Failed authentication\") }"
      description = "Failed console sign-ins (T1110)"
    }
    cloudtrail-tampering = {
      pattern     = "{ ($.eventName = StopLogging) || ($.eventName = DeleteTrail) || ($.eventName = UpdateTrail) || ($.eventName = PutEventSelectors) }"
      description = "CloudTrail stopped or modified (T1562.008)"
    }
    iam-policy-changes = {
      pattern     = "{ ($.eventName = PutUserPolicy) || ($.eventName = PutRolePolicy) || ($.eventName = AttachUserPolicy) || ($.eventName = AttachRolePolicy) || ($.eventName = CreatePolicyVersion) || ($.eventName = CreateAccessKey) }"
      description = "IAM permissions or credentials changed (T1098)"
    }
    security-group-changes = {
      pattern     = "{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) }"
      description = "Security group changed (T1562.007)"
    }
    kms-key-disable-or-delete = {
      pattern     = "{ ($.eventSource = kms.amazonaws.com) && (($.eventName = DisableKey) || ($.eventName = ScheduleKeyDeletion)) }"
      description = "KMS key disabled or scheduled for deletion (T1485)"
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "cis" {
  for_each       = local.metric_alarms
  name           = each.key
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = each.value.pattern

  metric_transformation {
    name      = each.key
    namespace = "${var.project}/SecurityEvents"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "cis" {
  for_each            = local.metric_alarms
  alarm_name          = "${var.project}-${each.key}"
  alarm_description   = each.value.description
  namespace           = "${var.project}/SecurityEvents"
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = each.key == "console-signin-failures" ? 5 : 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.cis]
}
