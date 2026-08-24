variable "name_prefix" {
  type = string
}

variable "environment" {
  type = string
}

variable "rds_endpoint" {
  type      = string
  sensitive = true
}

variable "rds_secret_arn" {
  type = string
}
