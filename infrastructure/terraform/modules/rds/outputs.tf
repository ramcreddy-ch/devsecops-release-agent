output "endpoint" {
  value     = aws_db_instance.this.address
  sensitive = true
}

output "master_password_secret_arn" {
  value = aws_secretsmanager_secret.master_password.arn
}
