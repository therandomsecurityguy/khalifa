#!/usr/bin/env bash
# Deploy (or update) the SecurityGraphResponseExecutorRole stack in member
# accounts from templates/SecurityGraphResponseExecutorRole.yaml and verify the
# attached policy against the template's action list.
#
# A first deploy needs the hub values: --trusted-role-arn (the hub
# response-executor IRSA role ARN) plus --hub-profile and --external-id-secret
# to read EXECUTOR_EXTERNAL_ID from Secrets Manager. The value reaches
# CloudFormation only and is never printed. Updates that omit
# --trusted-role-arn reuse the stack's existing parameters.
#
# Usage: scripts/deploy-response-executor-role.sh [--region REGION] [--stack-name NAME]
#          [--role-name NAME] [--trusted-role-arn ARN] [--hub-profile PROFILE]
#          [--external-id-secret NAME] [--verify-only] PROFILE...
# REGION defaults to AWS_REGION (or us-east-1 when unset).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TEMPLATE="$ROOT/templates/SecurityGraphResponseExecutorRole.yaml"
STACK_NAME=SecurityGraphResponseExecutorRole
ROLE_NAME=SecurityGraphResponseExecutorRole
REGION=${AWS_REGION:-us-east-1}
VERIFY_ONLY=false
TRUSTED_ROLE_ARN=''
HUB_PROFILE=''
EXTERNAL_ID_SECRET=''
EXECUTOR_EXTERNAL_ID=''

usage() {
  sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 64
}

while [ $# -gt 0 ]; do
  case $1 in
    --region) REGION=$2; shift 2 ;;
    --stack-name) STACK_NAME=$2; shift 2 ;;
    --role-name) ROLE_NAME=$2; shift 2 ;;
    --trusted-role-arn) TRUSTED_ROLE_ARN=$2; shift 2 ;;
    --hub-profile) HUB_PROFILE=$2; shift 2 ;;
    --external-id-secret) EXTERNAL_ID_SECRET=$2; shift 2 ;;
    --verify-only) VERIFY_ONLY=true; shift ;;
    -h | --help) usage ;;
    --*) echo "Unknown option: $1" >&2; usage ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || usage

expected_actions() {
  LC_ALL=C sed -nE 's/^[[:space:]]+- ([a-z0-9-]+:[A-Za-z*]+)[[:space:]]*$/\1/p' "$TEMPLATE" | LC_ALL=C sort -u
}

# Prints the account ID; opens the SSO login only when the cached token is unusable.
ensure_session() {
  local profile=$1
  if ! aws sts get-caller-identity --profile "$profile" --query Account --output text 2>/dev/null; then
    aws sso login --profile "$profile" >&2
    aws sts get-caller-identity --profile "$profile" --query Account --output text
  fi
}

# The hub ExternalId, read once and never printed. Required only for deploys
# that pass --trusted-role-arn.
load_external_id() {
  if [ -z "$HUB_PROFILE" ] || [ -z "$EXTERNAL_ID_SECRET" ]; then
    echo "A first deploy needs --hub-profile and --external-id-secret (EXECUTOR_EXTERNAL_ID lives in the hub response-executor secret)." >&2
    exit 64
  fi
  EXECUTOR_EXTERNAL_ID=$(aws secretsmanager get-secret-value --profile "$HUB_PROFILE" \
    --secret-id "$EXTERNAL_ID_SECRET" --query SecretString --output text |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["EXECUTOR_EXTERNAL_ID"])')
  if [ "${#EXECUTOR_EXTERNAL_ID}" -lt 16 ]; then
    echo "EXECUTOR_EXTERNAL_ID from $EXTERNAL_ID_SECRET is unusable; refusing." >&2
    exit 1
  fi
}

deploy() {
  local profile=$1
  aws cloudformation describe-stacks --profile "$profile" --region "$REGION" \
    --stack-name "$STACK_NAME" --query 'Stacks[0].StackStatus' --output text >&2
  # Overrides only on a first deploy or a trusted-principal rotation; a plain
  # update keeps the stack's existing parameters (and its ExternalId).
  local deploy_args=(
    deploy --profile "$profile" --region "$REGION"
    --stack-name "$STACK_NAME" --template-file "$TEMPLATE"
    --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset
  )
  if [ -n "$TRUSTED_ROLE_ARN" ]; then
    deploy_args+=(
      --parameter-overrides
      "TrustedPrincipalArn=$TRUSTED_ROLE_ARN"
      "ExternalId=$EXECUTOR_EXTERNAL_ID"
      "RoleName=$ROLE_NAME"
    )
  fi
  aws cloudformation "${deploy_args[@]}" >&2
}

# Prints "OK <policy name>" or the action-level difference from the template.
verify() {
  local profile=$1 policy_arn version actions
  policy_arn=$(aws iam list-attached-role-policies --profile "$profile" --role-name "$ROLE_NAME" \
    --query "AttachedPolicies[?contains(PolicyName, 'ExecutorPolicy')].PolicyArn | [0]" --output text)
  if [ -z "$policy_arn" ] || [ "$policy_arn" = None ]; then
    echo "no ExecutorPolicy attached to $ROLE_NAME"
    return 1
  fi
  version=$(aws iam get-policy --profile "$profile" --policy-arn "$policy_arn" \
    --query Policy.DefaultVersionId --output text)
  actions=$(aws iam get-policy-version --profile "$profile" --policy-arn "$policy_arn" \
    --version-id "$version" --query 'PolicyVersion.Document.Statement[].Action[]' --output text |
    tr '\t' '\n' | LC_ALL=C sort -u)
  if diff <(expected_actions) <(printf '%s\n' "$actions") >/dev/null; then
    echo "OK ${policy_arn##*/}"
  else
    echo "DIFFERS ${policy_arn##*/}: missing [$(LC_ALL=C comm -23 <(expected_actions) <(printf '%s\n' "$actions") | paste -sd, -)] extra [$(LC_ALL=C comm -13 <(expected_actions) <(printf '%s\n' "$actions") | paste -sd, -)]"
    return 1
  fi
}

if [ "$VERIFY_ONLY" = false ] && [ -n "$TRUSTED_ROLE_ARN" ]; then
  load_external_id
fi

failures=0
summary=()
for profile in "$@"; do
  echo "== $profile" >&2
  if ! account=$(ensure_session "$profile"); then
    summary+=("$profile	-	LOGIN FAILED")
    failures=$((failures + 1))
    continue
  fi
  if [ "$VERIFY_ONLY" = false ] && ! deploy "$profile"; then
    summary+=("$profile	$account	DEPLOY FAILED")
    failures=$((failures + 1))
    continue
  fi
  if result=$(verify "$profile"); then
    summary+=("$profile	$account	$result")
  else
    summary+=("$profile	$account	$result")
    failures=$((failures + 1))
  fi
done

printf '\n%s\n' "PROFILE	ACCOUNT	RESULT"
printf '%s\n' "${summary[@]}"
[ "$failures" -eq 0 ]
