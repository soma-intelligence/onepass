variable "subscription_id" {
  type = string
}

variable "name" {
  type    = string
  default = "realm-az"
}

variable "location" {
  type    = string
  default = "eastus"
}

variable "vm_size" {
  description = "Smallest AMD SEV-SNP confidential size (see guarded-kit-cost.md)."
  type        = string
  default     = "Standard_DC2as_v6"
}

variable "image" {
  description = "Container image, pinned by digest: registry/onepass-realm@sha256:..."
  type        = string
}

variable "realm_id" {
  description = "16 bytes in hex, as in the pinned realm list."
  type        = string
}

variable "hostname" {
  type = string
}

variable "break_glass_ssh_public_key" {
  type = string
}

output "public_ip" {
  value = azurerm_public_ip.realm.ip_address
}

output "key_vault_url" {
  value = azurerm_key_vault.realm.vault_uri
}
