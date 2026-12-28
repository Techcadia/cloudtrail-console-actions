variable "name" {
  description = "Name of the Lambda, IAM Role and CloudWatch Log Groups"
  type        = string
  default     = "cloudTrailConsole"
}

variable "slack" {
  description = "Slack Settings"
  type        = any
  default = {
    # name    = ""
    # channel = "#aws-console-actions"
    # bot_token = "" # Slack App (preferred); takes precedence over webhook
    # webhook   = ""
    # accounts = {
    #   123456789012 = ":maple_leaf: NON-PRD"
    # }
  }
}

variable "s3" {
  description = "S3 Bucket Settings"
  type        = any
  default = {
    # name = ""
  }
}

variable "sns" {
  description = "SNS Settings"
  type        = any
  default = {
    # example_sns = {
    #   topic_arn = ""
    # }
  }
}

variable "lambda" {
  description = "Lambda Settings"
  type        = any
  default = {
    # **Note**: Raise memory if you have slow/failed s3 loads"
    # memory                         = 256
    # timeout                        = 15
    # reserved_concurrent_executions = 10
    # environment_variables          = {}
    # permissions                    = {}
  }
}

variable "logs" {
  description = "Log group settings"
  type = object({
    create            = optional(bool, false)
    name              = optional(string)
    retention_in_days = optional(number, 30)
    skip_destroy      = optional(bool, false)
    log_group_class   = optional(string, "STANDARD")
    kms_key_id        = optional(string)
  })
  default = {}
}

variable "policy" {
  description = "FilterPolicy YAML replacing the embedded default policy, e.g. file(\"policy.yaml\"). Null keeps the default. Check it first with `bootstrap --config-file policy.yaml --validate-only`."
  type        = string
  default     = null

  validation {
    condition     = var.policy == null || try(yamldecode(var.policy).kind == "FilterPolicy", false)
    error_message = "policy must be a FilterPolicy YAML document (apiVersion: cca/v1, kind: FilterPolicy)."
  }
}

variable "dedupe_window" {
  description = "Opt-in dedupe across log files: repeats of an alert key within a window merge into one alert (edited in place with a Slack App, plus a closing summary with a webhook). Null keeps dedupe per invocation. Set table_name to share an existing table between deployments."
  type = object({
    window        = optional(string, "1h")
    quiet         = optional(string, "10m")
    table_name    = optional(string)
    alarm_actions = optional(list(string), [])
  })
  default = null

  # Go durations such as "1h", "10m" or "1h30m"; the Lambda refuses anything
  # else at startup, which would stop every alert.
  validation {
    condition = try(alltrue([
      for d in [var.dedupe_window.window, var.dedupe_window.quiet] :
      can(regex("^([0-9]+(\\.[0-9]+)?(h|m|s|ms))+$", d))
    ]), true)
    error_message = "dedupe_window.window and quiet must be Go durations such as \"1h\", \"10m\" or \"1h30m\"."
  }
}

variable "tags" {
  description = "A mapping of tags to supply to the resources"
  type        = map(string)
  default     = {}
}
