variable "region" {
  description = "Home region for the baseline."
  type        = string
  default     = "us-east-1"
}

variable "project" {
  description = "Name prefix for every resource."
  type        = string
  default     = "sec-baseline"
}

variable "alert_email" {
  description = "Email address subscribed to high-severity security alerts (confirm the SNS subscription email after apply)."
  type        = string
}

variable "log_retention_days" {
  description = "Days to keep CloudTrail and Config logs before expiry."
  type        = number
  default     = 365
}

variable "guardduty_alert_min_severity" {
  description = "Minimum GuardDuty finding severity that triggers an alert (4 = medium, 7 = high)."
  type        = number
  default     = 7
}
