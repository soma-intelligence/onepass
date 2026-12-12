# Guarded Kit realm on AWS: Nitro Enclave on a Graviton parent, KMS key
# whose policy requires the enclave's image measurement, DynamoDB table
# for the rollback anchor. NOT APPLIED.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region
}

data "aws_caller_identity" "me" {}

data "aws_ssm_parameter" "al2023_arm" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_vpc" "realm" {
  cidr_block           = "10.30.0.0/24"
  enable_dns_hostnames = true
  tags                 = { Name = "${var.name}-vpc" }
}

resource "aws_internet_gateway" "realm" {
  vpc_id = aws_vpc.realm.id
}

resource "aws_subnet" "realm" {
  vpc_id                  = aws_vpc.realm.id
  cidr_block              = "10.30.0.0/26"
  map_public_ip_on_launch = false
}

resource "aws_route_table" "realm" {
  vpc_id = aws_vpc.realm.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.realm.id
  }
}

resource "aws_route_table_association" "realm" {
  subnet_id      = aws_subnet.realm.id
  route_table_id = aws_route_table.realm.id
}

resource "aws_security_group" "realm" {
  name   = "${var.name}-sg"
  vpc_id = aws_vpc.realm.id

  ingress {
    description = "clients"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    description = "KMS and DynamoDB endpoints, image registry"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# The master secret of the realm is encrypted under this key. Decrypt is
# allowed to the instance role only with an attestation document whose
# PCR0 (image measurement) matches the published release.
resource "aws_kms_key" "realm" {
  description             = "Guarded Kit realm master secret"
  enable_key_rotation     = false # rotation would need a re-wrap step, see README
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "Admin"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }
        Action    = ["kms:Describe*", "kms:List*", "kms:Get*", "kms:Create*", "kms:Put*", "kms:Update*", "kms:Enable*", "kms:Disable*", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:TagResource", "kms:UntagResource", "kms:Encrypt"]
        Resource  = "*"
      },
      {
        Sid       = "DecryptOnlyInTheEnclave"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.realm.arn }
        Action    = ["kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEqualsIgnoreCase = {
            "kms:RecipientAttestation:ImageSha384" = var.enclave_pcr0
          }
        }
      },
    ]
  })
}

resource "aws_dynamodb_table" "anchor" {
  name         = "${var.name}-anchor"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "k"

  attribute {
    name = "k"
    type = "S"
  }

  # No point-in-time recovery on purpose: restoring this table is exactly
  # the rollback the anchor exists to detect.
  point_in_time_recovery {
    enabled = false
  }
  deletion_protection_enabled = true
}

resource "aws_iam_role" "realm" {
  name = "${var.name}-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "realm" {
  role = aws_iam_role.realm.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
      Resource = aws_dynamodb_table.anchor.arn
    }]
  })
}

resource "aws_iam_instance_profile" "realm" {
  name = "${var.name}-profile"
  role = aws_iam_role.realm.name
}

resource "aws_instance" "realm" {
  ami                    = data.aws_ssm_parameter.al2023_arm.value
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.realm.id
  vpc_security_group_ids = [aws_security_group.realm.id]
  iam_instance_profile   = aws_iam_instance_profile.realm.name

  enclave_options {
    enabled = true
  }
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  root_block_device {
    volume_size = 20
    volume_type = "gp3"
    encrypted   = true
  }

  user_data = templatefile("${path.module}/user-data.sh", {
    eif_url  = var.eif_url
    realm_id = var.realm_id
    table    = aws_dynamodb_table.anchor.name
    key_id   = aws_kms_key.realm.key_id
  })

  tags = { Name = "${var.name}-parent" }
}

resource "aws_eip" "realm" {
  instance = aws_instance.realm.id
  domain   = "vpc"
}
