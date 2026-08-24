resource "random_password" "master" {
  length  = 32
  special = false # RDS master password character-set restrictions
}

resource "aws_db_subnet_group" "this" {
  name       = "${var.name_prefix}-db-subnets"
  subnet_ids = var.private_subnet_ids
}

resource "aws_security_group" "rds" {
  name_prefix = "${var.name_prefix}-rds-"
  vpc_id      = var.vpc_id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = var.allowed_sg_ids
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# One Postgres 16 instance, four logical uses (see main.tf header comment):
# (1) the LangGraph checkpointer schema for gate-evaluation and
# waiver-expiry-sweep workflow state, (2) the pgvector extension backing the
# policy/waiver-precedent RAG store, (3) the gate-evaluation store, (4) the
# append-only audit_log table. The pgvector extension is enabled
# post-provision via `CREATE EXTENSION vector` (see rag/ingest.py's
# production entry point note).
resource "aws_db_instance" "this" {
  identifier     = "${var.name_prefix}-postgres"
  engine         = "postgres"
  engine_version = "16.4"

  instance_class         = var.instance_class
  allocated_storage      = var.allocated_storage
  storage_type            = "gp3"
  storage_encrypted       = true
  db_subnet_group_name    = aws_db_subnet_group.this.name
  vpc_security_group_ids  = [aws_security_group.rds.id]
  multi_az                = var.multi_az

  db_name  = "devsecops_release_agent"
  username = "release_gate_app"
  password = random_password.master.result

  backup_retention_period = 7
  deletion_protection     = var.environment == "production"
  skip_final_snapshot     = var.environment != "production"

  performance_insights_enabled = true
}

resource "aws_secretsmanager_secret" "master_password" {
  name = "${var.name_prefix}-postgres-master-password"
}

resource "aws_secretsmanager_secret_version" "master_password" {
  secret_id = aws_secretsmanager_secret.master_password.id
  secret_string = jsonencode({
    username = aws_db_instance.this.username
    password = random_password.master.result
    dsn      = "postgresql://${aws_db_instance.this.username}:${random_password.master.result}@${aws_db_instance.this.address}:5432/${aws_db_instance.this.db_name}"
  })
}
