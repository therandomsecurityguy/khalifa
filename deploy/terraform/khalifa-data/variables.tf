variable "name_prefix" {
  description = "Environment-specific prefix for Khalifa data-plane resources."
  type        = string

  validation {
    condition = (
      length(var.name_prefix) <= 32 &&
      can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", var.name_prefix))
    )
    error_message = "name_prefix must be 1-32 lowercase alphanumeric or hyphen characters and cannot end with a hyphen."
  }
}

variable "vpc_id" {
  description = "VPC that hosts Neptune and the EKS cluster."
  type        = string
}

variable "vpc_cidr" {
  description = "VPC CIDR allowed to reach Neptune."
  type        = string

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr))
    error_message = "vpc_cidr must be a valid CIDR block."
  }
}

variable "private_subnet_ids" {
  description = "Private subnets for the Neptune subnet group."
  type        = list(string)

  validation {
    condition     = length(var.private_subnet_ids) >= 2
    error_message = "Neptune requires at least two private subnets."
  }
}

variable "node_security_group_id" {
  description = "EKS node security group allowed to reach Neptune on 8182."
  type        = string
}

variable "oidc_provider_arn" {
  description = "EKS cluster OIDC provider ARN used for IRSA trust."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:oidc-provider/.+", var.oidc_provider_arn))
    error_message = "oidc_provider_arn must be an IAM OIDC provider ARN."
  }
}

variable "namespace" {
  description = "Kubernetes namespace for workload ServiceAccounts."
  type        = string
  default     = "khalifa"

  validation {
    condition     = length(trimspace(var.namespace)) > 0
    error_message = "namespace must not be empty."
  }
}

variable "release_name" {
  description = "Helm release name used to derive ServiceAccount names."
  type        = string
  default     = "khalifa"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", var.release_name))
    error_message = "release_name must be a DNS-1123 label."
  }
}

variable "home_account_id" {
  description = "12-digit AWS account that runs collection."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.home_account_id))
    error_message = "home_account_id must be a 12-digit AWS account ID."
  }
}

variable "securityhub_reader_role_arn" {
  description = "Audit account role the compliance job assumes to read Security Hub for CIS reconciliation (SEC-3254). Empty: no grant."
  type        = string
  default     = ""

  validation {
    condition     = var.securityhub_reader_role_arn == "" || can(regex("^arn:aws:iam::[0-9]{12}:role/.+$", var.securityhub_reader_role_arn))
    error_message = "securityhub_reader_role_arn must be empty or an IAM role ARN."
  }
}

variable "collection_account_ids" {
  description = "Approved member account IDs for organization collection."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for account_id in var.collection_account_ids : can(regex("^[0-9]{12}$", account_id))
    ])
    error_message = "collection_account_ids must contain only 12-digit AWS account IDs."
  }
}

variable "collection_parent_ids" {
  description = "Approved organization parent IDs for collection."
  type        = list(string)
  default     = []
}

variable "collection_regions" {
  description = "Regions the collectors are allowed to scan."
  type        = list(string)
  default     = ["us-west-2"]
}

variable "ui_base_url" {
  description = "Public UI origin used for Cognito callbacks and issue links."
  type        = string

  validation {
    condition     = can(regex("^https://", var.ui_base_url))
    error_message = "ui_base_url must be an https URL."
  }
}

variable "access_trusted_email_domain" {
  description = "Email domain whose verified addresses reach the API's Viewer floor when they carry no Cognito role group. Empty leaves the floor to whatever identity provider admission (Cognito admin creation or the Cloudflare Access policy) allowed in."
  type        = string
  default     = ""

  validation {
    condition     = var.access_trusted_email_domain == "" || can(regex("^[a-z0-9.-]+$", var.access_trusted_email_domain))
    error_message = "access_trusted_email_domain must be a lowercase domain name, or empty."
  }
}

variable "ai_principal_allowlist" {
  description = "Additional IAM user or role ARNs whose Bedrock/SageMaker usage is sanctioned. The home-account collector roles are always included; with none listed, every other principal using those APIs is flagged as shadow AI."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for arn in var.ai_principal_allowlist : can(regex("^arn:aws(-us-gov|-cn)?:iam::[0-9]{12}:(user|role)/[A-Za-z0-9+=,.@_/-]+$", arn))
    ])
    error_message = "ai_principal_allowlist must contain IAM user or role ARNs."
  }
}

variable "dspm_bucket_allowlist" {
  description = "Buckets the DSPM scanner may read object content from. Empty keeps the historical all-buckets grant."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for bucket in var.dspm_bucket_allowlist : can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", bucket))
    ])
    error_message = "dspm_bucket_allowlist must contain valid S3 bucket names."
  }
}

variable "collector_role_name" {
  description = "IAM role name assumed in member accounts."
  type        = string
  default     = "SecurityGraphCollectorRole"
}

variable "analysis_days" {
  description = "CloudTrail lookback window in days for usage telemetry."
  type        = number
  default     = 90

  validation {
    condition     = var.analysis_days >= 1 && var.analysis_days <= 365
    error_message = "analysis_days must be between 1 and 365."
  }
}

variable "cloudtrail_logs_bucket" {
  description = "S3 bucket that receives the organization CloudTrail. Empty leaves the CloudTrail analyzer without Athena resources or permissions."
  type        = string
  default     = ""
}

variable "cloudtrail_logs_prefix" {
  description = "Key prefix the trail writes under, before AWSLogs/. Empty when the trail writes to the bucket root."
  type        = string
  default     = ""
}

variable "cloudtrail_organization_id" {
  description = "Organization id (o-...) that appears in an organization trail's key path. Empty for a single-account trail."
  type        = string
  default     = ""

  validation {
    condition     = var.cloudtrail_organization_id == "" || can(regex("^o-[a-z0-9]{10,32}$", var.cloudtrail_organization_id))
    error_message = "cloudtrail_organization_id must be empty or an AWS Organizations id (o-...)."
  }
}

variable "cloudtrail_logs_kms_key_arn" {
  description = "KMS key that encrypts the trail objects. The analyzer role is allowed kms:Decrypt on it; the key policy in the owning account must allow the role as well."
  type        = string
  default     = ""
}

variable "model_invocation_logs_s3_uri" {
  description = "Optional s3:// URI of the Bedrock model invocation logs folder (for example s3://bucket/AWSLogs/111122223333/BedrockModelInvocationLogs/us-east-1/). Empty keeps the optional model-invocation input off. Requires cloudtrail_logs_bucket: the analyzer reuses the CloudTrail Athena database and workgroup."
  type        = string
  default     = ""

  validation {
    condition     = var.model_invocation_logs_s3_uri == "" || can(regex("^s3://[A-Za-z0-9._-]+(/.*)?$", var.model_invocation_logs_s3_uri))
    error_message = "model_invocation_logs_s3_uri must be empty or an s3:// URI."
  }
}

variable "threat_intel_list_bucket" {
  description = "S3 bucket holding the customer's threat-intel lists. Empty leaves the importer without a bucket grant; the URIs still configure the CronJob."
  type        = string
  default     = ""
}

variable "threat_intel_cve_list_s3_uri" {
  description = "S3 URI of a plain CVE list (known-exploited membership, e.g. a CISA KEV export); empty disables it"
  type        = string
  default     = ""
}

variable "threat_intel_epss_list_s3_uri" {
  description = "S3 URI of an EPSS score list (lines of CVE-YYYY-NNNN,score); empty disables it"
  type        = string
  default     = ""
}

variable "threat_intel_ip_list_s3_uri" {
  description = "s3://bucket/key of the newline-separated IP indicator list. Empty disables that list."
  type        = string
  default     = ""
}

variable "threat_intel_account_list_s3_uri" {
  description = "s3://bucket/key of the newline-separated account-id indicator list. Empty disables that list."
  type        = string
  default     = ""
}

variable "threat_intel_ttl_days" {
  description = "Days an imported indicator stays valid before DynamoDB TTL drops it."
  type        = number
  default     = 90

  validation {
    condition     = var.threat_intel_ttl_days >= 1 && var.threat_intel_ttl_days <= 365
    error_message = "threat_intel_ttl_days must be between 1 and 365."
  }
}

variable "threat_intel_feed_url" {
  description = "HTTPS URL of the scheduled IP threat-intel feed; empty uses the Feodo Tracker C2 blocklist."
  type        = string
  default     = ""

  validation {
    condition     = var.threat_intel_feed_url == "" || can(regex("^https://", var.threat_intel_feed_url))
    error_message = "threat_intel_feed_url must be empty or an https URL."
  }
}

variable "kev_feed_url" {
  description = "HTTPS URL of the CISA KEV catalog or a mirror; empty uses the CISA URL."
  type        = string
  default     = ""

  validation {
    condition     = var.kev_feed_url == "" || can(regex("^https://", var.kev_feed_url))
    error_message = "kev_feed_url must be empty or an https URL."
  }
}

variable "flow_logs_bucket" {
  description = "S3 bucket that receives VPC flow logs. Empty leaves the flow-log analyzer unconfigured. Requires cloudtrail_logs_bucket too: the analyzer reuses the CloudTrail Athena database and workgroup."
  type        = string
  default     = ""
}

variable "flow_logs_prefix" {
  description = "Key prefix the flow logs write under, before AWSLogs/. Empty when they write to the bucket root."
  type        = string
  default     = ""
}

variable "flow_logs_organization_id" {
  description = "Organization id (o-...) that appears in organization flow-log key paths. Empty for single-account delivery."
  type        = string
  default     = ""

  validation {
    condition     = var.flow_logs_organization_id == "" || can(regex("^o-[a-z0-9]{10,32}$", var.flow_logs_organization_id))
    error_message = "flow_logs_organization_id must be empty or an AWS Organizations id (o-...)."
  }
}

variable "flow_logs_kms_key_arn" {
  description = "KMS key that encrypts the flow-log objects. The analyzer role is allowed kms:Decrypt on it; the key policy in the owning account must allow the role as well."
  type        = string
  default     = ""
}

variable "cloudtrail_partition_start" {
  description = "First day (yyyy/MM/dd) the CloudTrail partition projection covers."
  type        = string
  default     = "2025/01/01"

  validation {
    condition     = can(regex("^[0-9]{4}/[0-9]{2}/[0-9]{2}$", var.cloudtrail_partition_start))
    error_message = "cloudtrail_partition_start must be yyyy/MM/dd."
  }
}

variable "allow_public_https_egress" {
  description = "Allow workload pods outbound TCP 443 to the internet. Required for AWS public API endpoints (DynamoDB, SQS, Secrets Manager, Cognito, S3, Athena, Macie) until interface VPC endpoints are provisioned; once endpoints exist, set false and rely on VPC-CIDR egress."
  type        = bool
  default     = true
}

variable "private_route_table_ids" {
  description = "Private route tables for the S3 gateway endpoint. Empty leaves S3 traffic on the default route (weaker isolation)."
  type        = list(string)
  default     = []
}

variable "dspm_scan_mode" {
  description = "DSPM scan mode for the secret scanner: tagged-only samples buckets tagged dspm-scan=true, all samples every bucket, off disables sampling."
  type        = string
  default     = "tagged-only"

  validation {
    condition     = contains(["tagged-only", "all", "off"], var.dspm_scan_mode)
    error_message = "dspm_scan_mode must be one of tagged-only, all, off."
  }
}

variable "macie_enabled" {
  description = "Whether the DSPM scanner consults Macie findings as the primary engine."
  type        = bool
  default     = false
}

variable "neptune_min_capacity" {
  description = "Neptune Serverless minimum NCUs. Measured in production: at 2.5 NCU even a single-vertex write fails with MemoryLimitExceededException or ConcurrentModificationException, and writes also fail for a few minutes during every scale transition, so the floor must hold the capacity the collector bursts need."
  type        = number
  default     = 16

  validation {
    condition     = var.neptune_min_capacity >= 1 && var.neptune_min_capacity <= var.neptune_max_capacity
    error_message = "neptune_min_capacity must be at least 1 and no greater than neptune_max_capacity."
  }
}

variable "neptune_max_capacity" {
  description = "Neptune Serverless maximum NCUs."
  type        = number
  default     = 32
}

variable "response_executor_role_name" {
  description = "Role name of the response executor member role (templates/SecurityGraphResponseExecutorRole.yaml) the hub role may assume in each account. Only used by execute mode of the response executor; the member-role template must be deployed before execution is enabled."
  type        = string
  default     = "SecurityGraphResponseExecutorRole"

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{1,64}$", var.response_executor_role_name))
    error_message = "response_executor_role_name must be a valid IAM role name (1-64 characters)."
  }
}

variable "detection_ingress_event_rule_arns" {
  description = "EventBridge rule ARNs allowed to send detection findings (Security Hub) into the ingress queue. Empty keeps the queue fail-closed: no source can send until the operator names the exact rules (docs/phase6-defend-loop.md §3)."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for arn in var.detection_ingress_event_rule_arns :
      can(regex("^arn:aws[a-z-]*:events:[a-z0-9-]+:[0-9]{12}:rule/[A-Za-z0-9._-]+$", arn))
    ])
    error_message = "Each entry must be an EventBridge rule ARN (arn:aws:events:region:account:rule/name)."
  }
}

variable "tags" {
  description = "Additional tags for Khalifa data-plane resources."
  type        = map(string)
  default     = {}
}
