variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name" {
  type    = string
  default = "realm-aws"
}

variable "instance_type" {
  description = "Smallest Graviton size Nitro Enclaves accepts (c6g.medium is excluded)."
  type        = string
  default     = "c6g.large"
}

variable "enclave_pcr0" {
  description = "SHA-384 PCR0 of the released EIF (nitro-cli describe-eif), hex."
  type        = string
}

variable "eif_url" {
  type = string
}

variable "realm_id" {
  type = string
}

output "public_ip" {
  value = aws_eip.realm.public_ip
}

output "kms_key_id" {
  value = aws_kms_key.realm.key_id
}
