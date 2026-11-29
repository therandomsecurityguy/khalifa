resource "aws_sqs_queue" "incremental_dlq" {
  name                        = "${local.name}-incremental-dlq.fifo"
  fifo_queue                  = true
  content_based_deduplication = true
  kms_master_key_id           = aws_kms_key.this.arn

  tags = merge(var.tags, { Name = "${local.name}-incremental-dlq" })
}

resource "aws_sqs_queue" "incremental" {
  name                        = "${local.name}-incremental.fifo"
  fifo_queue                  = true
  content_based_deduplication = true
  kms_master_key_id           = aws_kms_key.this.arn
  visibility_timeout_seconds  = 300
  message_retention_seconds   = 345600

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.incremental_dlq.arn
    maxReceiveCount     = 3
  })

  tags = merge(var.tags, { Name = "${local.name}-incremental" })
}

resource "aws_sqs_queue_policy" "incremental" {
  queue_url = aws_sqs_queue.incremental.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyNonServiceSend"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.incremental.arn
        Condition = {
          Bool = { "aws:PrincipalIsAWSService" = "false" }
        }
      },
      {
        Sid       = "AllowEventBridge"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.incremental.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        }
      }
    ]
  })
}

# Event-triggered recompute. No queue policy: only this account's workload
# roles send (incremental collector) and receive (recompute worker).
resource "aws_sqs_queue" "recompute_dlq" {
  name                        = "${local.name}-recompute-dlq.fifo"
  fifo_queue                  = true
  content_based_deduplication = true
  kms_master_key_id           = aws_kms_key.this.arn

  tags = merge(var.tags, { Name = "${local.name}-recompute-dlq" })
}

resource "aws_sqs_queue" "recompute" {
  name       = "${local.name}-recompute.fifo"
  fifo_queue = true
  # The producer sets an explicit deduplication id (one per five-minute
  # window), so bursts collapse to a single message.
  content_based_deduplication = false
  kms_master_key_id           = aws_kms_key.this.arn
  # A policy evaluation can run for minutes; keep messages invisible for it.
  visibility_timeout_seconds = 900
  message_retention_seconds  = 14400

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.recompute_dlq.arn
    maxReceiveCount     = 3
  })

  tags = merge(var.tags, { Name = "${local.name}-recompute" })
}

# Detection ingress (Phase 6 slice 6a-1, shadow mode): operator-wired
# EventBridge rules in the audit account send Security Hub finding events here,
# and the detection-ingress worker validates and counts them. The queue policy
# is fail-closed: sending is possible only from the exact rule ARNs the
# operator names in detection_ingress_event_rule_arns (the ARNs carry the
# audit account and region), and an empty list leaves no way in. The worker's
# role receives and deletes on the same queue via the policy-evaluator role.
resource "aws_sqs_queue" "detection_ingress_dlq" {
  name                        = "${local.name}-detection-ingress-dlq.fifo"
  fifo_queue                  = true
  content_based_deduplication = true
  kms_master_key_id           = aws_kms_key.this.arn

  tags = merge(var.tags, { Name = "${local.name}-detection-ingress-dlq" })
}

resource "aws_sqs_queue" "detection_ingress" {
  name = "${local.name}-detection-ingress.fifo"
  # FIFO because EventBridge requires content-based deduplication on a FIFO
  # target; validation work is idempotent, so a redelivery is harmless.
  fifo_queue                  = true
  content_based_deduplication = true
  kms_master_key_id           = aws_kms_key.this.arn
  visibility_timeout_seconds  = 60
  message_retention_seconds   = 345600

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.detection_ingress_dlq.arn
    maxReceiveCount     = 3
  })

  tags = merge(var.tags, { Name = "${local.name}-detection-ingress" })
}

resource "aws_sqs_queue_policy" "detection_ingress" {
  queue_url = aws_sqs_queue.detection_ingress.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid       = "DenyNonServiceSend"
          Effect    = "Deny"
          Principal = { AWS = "*" }
          Action    = "sqs:SendMessage"
          Resource  = aws_sqs_queue.detection_ingress.arn
          Condition = {
            Bool = { "aws:PrincipalIsAWSService" = "false" }
          }
        }
      ],
      length(var.detection_ingress_event_rule_arns) == 0 ? [] : [
        {
          Sid       = "AllowWiredEventRules"
          Effect    = "Allow"
          Principal = { Service = "events.amazonaws.com" }
          Action    = "sqs:SendMessage"
          Resource  = aws_sqs_queue.detection_ingress.arn
          Condition = {
            ArnEquals = { "aws:SourceArn" = var.detection_ingress_event_rule_arns }
          }
        }
      ]
    )
  })
}

resource "aws_sns_topic" "issues" {
  name              = "${local.name}-issues"
  kms_master_key_id = aws_kms_key.this.arn

  tags = merge(var.tags, { Name = "${local.name}-issues" })
}
