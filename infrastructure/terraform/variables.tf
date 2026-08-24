variable "aws_region" {
  description = "AWS region for all resources."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment name (dev | staging | production)."
  type        = string
  default     = "dev"
}

variable "vpc_id" {
  description = "VPC ID to deploy into."
  type        = string
}

variable "private_subnet_ids" {
  description = "Private subnet IDs for EKS nodes and RDS."
  type        = list(string)
}

variable "eks_cluster_version" {
  description = "Kubernetes version for the EKS control plane."
  type        = string
  default     = "1.30"
}

variable "eks_node_instance_types" {
  description = "Instance types for the EKS managed node group."
  type        = list(string)
  default     = ["m6i.large"]
}

variable "eks_node_min_size" {
  type    = number
  default = 2
}

variable "eks_node_max_size" {
  type    = number
  default = 8
}

variable "eks_node_desired_size" {
  type    = number
  default = 3
}

variable "rds_instance_class" {
  description = "RDS instance class for the checkpointer / pgvector policy-precedent store / audit-log Postgres database."
  type        = string
  default     = "db.r6g.large"
}

variable "rds_allocated_storage_gb" {
  type    = number
  default = 100
}

variable "rds_multi_az" {
  type    = bool
  default = true
}
