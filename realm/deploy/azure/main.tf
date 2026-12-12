# Guarded Kit realm on Azure: confidential VM (AMD SEV-SNP), Key Vault
# Premium (HSM-backed key), a Table for the rollback anchor.
# NOT APPLIED. Review, then `tofu plan` from a clean checkout.

terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

locals {
  tags = { app = "guarded-kit-realm" }
}

resource "azurerm_resource_group" "realm" {
  name     = "${var.name}-rg"
  location = var.location
  tags     = local.tags
}

resource "azurerm_virtual_network" "realm" {
  name                = "${var.name}-vnet"
  address_space       = ["10.20.0.0/24"]
  location            = azurerm_resource_group.realm.location
  resource_group_name = azurerm_resource_group.realm.name
}

resource "azurerm_subnet" "realm" {
  name                 = "realm"
  resource_group_name  = azurerm_resource_group.realm.name
  virtual_network_name = azurerm_virtual_network.realm.name
  address_prefixes     = ["10.20.0.0/26"]
}

resource "azurerm_public_ip" "realm" {
  name                = "${var.name}-ip"
  location            = azurerm_resource_group.realm.location
  resource_group_name = azurerm_resource_group.realm.name
  allocation_method   = "Static"
  sku                 = "Standard"
}

# 443 from anywhere (clients are every device on earth); nothing else in.
resource "azurerm_network_security_group" "realm" {
  name                = "${var.name}-nsg"
  location            = azurerm_resource_group.realm.location
  resource_group_name = azurerm_resource_group.realm.name

  security_rule {
    name                       = "https"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_network_interface" "realm" {
  name                = "${var.name}-nic"
  location            = azurerm_resource_group.realm.location
  resource_group_name = azurerm_resource_group.realm.name

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.realm.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.realm.id
  }
}

resource "azurerm_network_interface_security_group_association" "realm" {
  network_interface_id      = azurerm_network_interface.realm.id
  network_security_group_id = azurerm_network_security_group.realm.id
}

resource "azurerm_user_assigned_identity" "realm" {
  name                = "${var.name}-id"
  location            = azurerm_resource_group.realm.location
  resource_group_name = azurerm_resource_group.realm.name
}

data "azurerm_client_config" "current" {}

# Premium SKU: keys are HSM-protected. The master secret of the realm is
# wrapped by an exportable HSM key whose release policy requires the
# SEV-SNP attestation of this image (see ../../README.md, "Secret release").
resource "azurerm_key_vault" "realm" {
  name                       = "${var.name}-kv"
  location                   = azurerm_resource_group.realm.location
  resource_group_name        = azurerm_resource_group.realm.name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "premium"
  purge_protection_enabled   = true
  soft_delete_retention_days = 90
  rbac_authorization_enabled = true
}

resource "azurerm_role_assignment" "kv_release" {
  scope                = azurerm_key_vault.realm.id
  role_definition_name = "Key Vault Crypto Service Release User"
  principal_id         = azurerm_user_assigned_identity.realm.principal_id
}

# The rollback anchor (requirement R1): one entity holding the highest
# generation, written with If-Match (ETag) conditional updates by the
# realm's identity only.
resource "azurerm_storage_account" "anchor" {
  name                            = replace("${var.name}anchor", "-", "")
  location                        = azurerm_resource_group.realm.location
  resource_group_name             = azurerm_resource_group.realm.name
  account_tier                    = "Standard"
  account_replication_type        = "ZRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false
}

resource "azurerm_storage_table" "anchor" {
  name                 = "anchor"
  storage_account_name = azurerm_storage_account.anchor.name
}

resource "azurerm_role_assignment" "anchor_writer" {
  scope                = azurerm_storage_account.anchor.id
  role_definition_name = "Storage Table Data Contributor"
  principal_id         = azurerm_user_assigned_identity.realm.principal_id
}

resource "azurerm_linux_virtual_machine" "realm" {
  name                  = "${var.name}-vm"
  location              = azurerm_resource_group.realm.location
  resource_group_name   = azurerm_resource_group.realm.name
  size                  = var.vm_size
  admin_username        = "realmadmin"
  network_interface_ids = [azurerm_network_interface.realm.id]

  # No interactive access by design: a key is required by the API but is
  # a throwaway. Operators use the serial console and redeploy.
  admin_ssh_key {
    username   = "realmadmin"
    public_key = var.break_glass_ssh_public_key
  }

  secure_boot_enabled = true
  vtpm_enabled        = true

  os_disk {
    caching                  = "ReadWrite"
    storage_account_type     = "Premium_LRS"
    disk_size_gb             = 32
    security_encryption_type = "VMGuestStateOnly"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-confidential-vm-jammy"
    sku       = "22_04-lts-cvm"
    version   = "latest"
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.realm.id]
  }

  custom_data = base64encode(templatefile("${path.module}/cloud-init.yaml", {
    image         = var.image
    realm_id      = var.realm_id
    key_vault_url = azurerm_key_vault.realm.vault_uri
    anchor_table  = "${azurerm_storage_account.anchor.primary_table_endpoint}anchor"
    hostname      = var.hostname
  }))

  tags = local.tags
}
