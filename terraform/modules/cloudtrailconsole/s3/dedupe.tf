# Opt-in dedupe windows across log files: a DynamoDB table holding open
# windows and a one-minute schedule that sends the summaries of closed ones.
locals {
  dedupe       = var.dedupe_window != null
  dedupe_table = local.dedupe ? coalesce(var.dedupe_window.table_name, "${var.name}-dedupe") : null
}

resource "aws_dynamodb_table" "dedupe" {
  count        = local.dedupe && try(var.dedupe_window.table_name, null) == null ? 1 : 0
  name         = local.dedupe_table
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }

  ttl {
    attribute_name = "expires"
    enabled        = true
  }

  tags = merge(var.tags, { Name = local.dedupe_table })
}

data "aws_iam_policy_document" "dedupe" {
  count = local.dedupe ? 1 : 0

  statement {
    actions = [
      "dynamodb:UpdateItem",
      "dynamodb:DeleteItem",
      "dynamodb:Scan",
    ]
    resources = [
      "arn:aws:dynamodb:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:table/${local.dedupe_table}",
    ]
  }
}

resource "aws_iam_role_policy" "dedupe" {
  count  = local.dedupe ? 1 : 0
  name   = "${var.name}-dedupe"
  role   = aws_iam_role.default.id
  policy = data.aws_iam_policy_document.dedupe[0].json
}

resource "aws_cloudwatch_event_rule" "dedupe_flush" {
  count               = local.dedupe ? 1 : 0
  name                = "${var.name}-dedupe-flush"
  description         = "Sends the summaries of closed dedupe windows"
  schedule_expression = "rate(1 minute)"
  tags                = var.tags
}

resource "aws_cloudwatch_event_target" "dedupe_flush" {
  count = local.dedupe ? 1 : 0
  rule  = aws_cloudwatch_event_rule.dedupe_flush[0].name
  arn   = aws_lambda_function.default.arn
  input = jsonencode({ dedupe = "flush" })
}

resource "aws_lambda_permission" "dedupe_flush" {
  count         = local.dedupe ? 1 : 0
  statement_id  = "AllowDedupeFlush"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.default.arn
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.dedupe_flush[0].arn
}

# The metric filter needs the log group to exist, so the alarm comes with
# logs.create.
resource "aws_cloudwatch_log_metric_filter" "dedupe_failed_open" {
  count          = local.dedupe && var.logs["create"] ? 1 : 0
  name           = "${var.name}-dedupe-failed-open"
  log_group_name = aws_cloudwatch_log_group.default[0].name
  pattern        = "{ $.dedupe = \"failed_open\" }"

  metric_transformation {
    name          = "DedupeFailedOpen"
    namespace     = "CloudTrailConsoleActions/${var.name}"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "dedupe_failed_open" {
  count               = local.dedupe && var.logs["create"] ? 1 : 0
  alarm_name          = "${var.name}-dedupe-failed-open"
  alarm_description   = "Alerts were sent without dedupe because the dedupe window table was unavailable"
  namespace           = "CloudTrailConsoleActions/${var.name}"
  metric_name         = "DedupeFailedOpen"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.dedupe_window.alarm_actions
  tags                = var.tags

  depends_on = [aws_cloudwatch_log_metric_filter.dedupe_failed_open]
}
