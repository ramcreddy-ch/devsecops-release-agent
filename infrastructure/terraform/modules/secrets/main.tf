# Application-facing secrets, consumed by the pod via the External Secrets
# pattern referenced in infrastructure/helm/release-gate/templates/secret.yaml.
# The RDS master password itself lives in its own secret (module.rds); this
# module holds the app-level credentials the FastAPI service reads directly:
# the scanner/VCS API tokens, the JWT signing secret for RBAC, and the Slack
# webhook URL for waiver-approval notifications.

resource "aws_secretsmanager_secret" "anthropic_api_key" {
  name = "${var.name_prefix}-anthropic-api-key"
}

resource "aws_secretsmanager_secret" "jwt_signing_secret" {
  name = "${var.name_prefix}-jwt-signing-secret"
}

resource "random_password" "jwt_signing_secret" {
  length  = 48
  special = false
}

resource "aws_secretsmanager_secret_version" "jwt_signing_secret" {
  secret_id     = aws_secretsmanager_secret.jwt_signing_secret.id
  secret_string = random_password.jwt_signing_secret.result
}

resource "aws_secretsmanager_secret" "vcs_api_token" {
  name = "${var.name_prefix}-vcs-api-token"
}

resource "aws_secretsmanager_secret" "vcs_webhook_secret" {
  name = "${var.name_prefix}-vcs-webhook-secret"
}

resource "random_password" "vcs_webhook_secret" {
  length  = 48
  special = false
}

resource "aws_secretsmanager_secret_version" "vcs_webhook_secret" {
  secret_id     = aws_secretsmanager_secret.vcs_webhook_secret.id
  secret_string = random_password.vcs_webhook_secret.result
}

resource "aws_secretsmanager_secret" "slack_webhook_url" {
  name = "${var.name_prefix}-slack-webhook-url"

  lifecycle {
    ignore_changes = [name]
  }
}

resource "aws_secretsmanager_secret" "scanner_api_tokens" {
  # Single JSON secret holding SAST/SCA/secret-scan/container-scan vendor
  # API tokens together, since they're provisioned and rotated as a set by
  # the security tooling team in this reference deployment.
  name = "${var.name_prefix}-scanner-api-tokens"
}
