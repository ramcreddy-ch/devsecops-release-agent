output "eks_cluster_name" {
  value = module.eks.cluster_name
}

output "eks_cluster_endpoint" {
  value = module.eks.cluster_endpoint
}

output "rds_endpoint" {
  value     = module.rds.endpoint
  sensitive = true
}

output "app_iam_role_arn" {
  description = "IRSA role ARN for the release-gate ServiceAccount."
  value       = module.iam.app_role_arn
}

output "secrets_manager_arns" {
  value = module.secrets.secret_arns
}
