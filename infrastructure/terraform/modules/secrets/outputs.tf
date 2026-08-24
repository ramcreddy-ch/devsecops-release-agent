output "secret_arns" {
  value = [
    aws_secretsmanager_secret.anthropic_api_key.arn,
    aws_secretsmanager_secret.jwt_signing_secret.arn,
    aws_secretsmanager_secret.vcs_api_token.arn,
    aws_secretsmanager_secret.vcs_webhook_secret.arn,
    aws_secretsmanager_secret.slack_webhook_url.arn,
    aws_secretsmanager_secret.scanner_api_tokens.arn,
    var.rds_secret_arn,
  ]
}
