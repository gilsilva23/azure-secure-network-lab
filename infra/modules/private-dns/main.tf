# Private connectivity: Private DNS Resolver, Private DNS zones, and
# private endpoints for Key Vault, Storage, and SQL.
#
# Every PaaS resource here has public network access disabled. The only
# data-plane path is the private endpoint IP in a spoke subnet, resolved
# through the privatelink Private DNS zones linked to hub + both spokes.
# If DNS ever returns the public IP instead, connections fail closed —
# that failure mode is in docs/troubleshooting-runbook.md.

locals {
  zones = {
    key_vault = "privatelink.vaultcore.azure.net"
    storage   = "privatelink.blob.core.windows.net"
    sql       = "privatelink.database.windows.net"
  }

  vnet_links = {
    hub      = var.hub_vnet_id
    workload = var.workload_vnet_id
    data     = var.data_vnet_id
  }

  # zone key -> vnet key pairs for zone links
  zone_link_pairs = merge([
    for zone_key, zone_name in local.zones : {
      for vnet_key, vnet_id in local.vnet_links : "${zone_key}-${vnet_key}" => {
        zone_key = zone_key
        vnet_id  = vnet_id
      }
    }
  ]...)
}

# ---------------------------------------------------------------------------
# Private DNS Resolver (hub): inbound endpoint answers on-premises
# conditional forwarders for privatelink zones; outbound endpoint + ruleset
# forwards the simulated on-premises domain to on-premises DNS.
# ---------------------------------------------------------------------------

resource "azurerm_private_dns_resolver" "hub" {
  name                = "dnsr-hub-${var.environment}"
  resource_group_name = var.resource_group_name
  location            = var.location
  virtual_network_id  = var.hub_vnet_id
  tags                = var.tags
}

resource "azurerm_private_dns_resolver_inbound_endpoint" "hub" {
  name                    = "inbound-${var.environment}"
  private_dns_resolver_id = azurerm_private_dns_resolver.hub.id
  location                = var.location
  tags                    = var.tags

  ip_configurations {
    private_ip_allocation_method = "Dynamic"
    subnet_id                    = var.dns_inbound_subnet_id
  }
}

resource "azurerm_private_dns_resolver_outbound_endpoint" "hub" {
  name                    = "outbound-${var.environment}"
  private_dns_resolver_id = azurerm_private_dns_resolver.hub.id
  location                = var.location
  subnet_id               = var.dns_outbound_subnet_id
  tags                    = var.tags
}

resource "azurerm_private_dns_resolver_dns_forwarding_ruleset" "onprem" {
  name                                       = "ruleset-onprem-${var.environment}"
  resource_group_name                        = var.resource_group_name
  location                                   = var.location
  private_dns_resolver_outbound_endpoint_ids = [azurerm_private_dns_resolver_outbound_endpoint.hub.id]
  tags                                       = var.tags
}

resource "azurerm_private_dns_resolver_forwarding_rule" "onprem_domain" {
  name                      = "forward-corp-example"
  dns_forwarding_ruleset_id = azurerm_private_dns_resolver_dns_forwarding_ruleset.onprem.id
  domain_name               = "corp.example."
  enabled                   = true

  target_dns_servers {
    ip_address = "192.168.1.10"
    port       = 53
  }
}

resource "azurerm_private_dns_resolver_virtual_network_link" "ruleset" {
  for_each = local.vnet_links

  name                      = "link-ruleset-${each.key}"
  dns_forwarding_ruleset_id = azurerm_private_dns_resolver_dns_forwarding_ruleset.onprem.id
  virtual_network_id        = each.value
}

# ---------------------------------------------------------------------------
# Private DNS zones + VNet links (hub and both spokes, so resolution works
# identically everywhere; registration stays off — records come from the
# private endpoints' DNS zone groups, not from VM auto-registration).
# ---------------------------------------------------------------------------

resource "azurerm_private_dns_zone" "lab" {
  for_each = local.zones

  name                = each.value
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "lab" {
  for_each = local.zone_link_pairs

  name                  = "link-${each.key}"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.lab[each.value.zone_key].name
  virtual_network_id    = each.value.vnet_id
  registration_enabled  = false
  tags                  = var.tags
}

# ---------------------------------------------------------------------------
# Key Vault (private endpoint in workload spoke)
# ---------------------------------------------------------------------------

resource "azurerm_key_vault" "lab" {
  name                          = var.key_vault_name
  location                      = var.location
  resource_group_name           = var.resource_group_name
  tenant_id                     = var.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = true
  soft_delete_retention_days    = 90
  public_network_access_enabled = false
  tags                          = var.tags

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
  }
}

resource "azurerm_private_endpoint" "key_vault" {
  name                = "pe-keyvault-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.workload_private_endpoint_subnet_id
  tags                = var.tags

  private_service_connection {
    name                           = "psc-keyvault"
    private_connection_resource_id = azurerm_key_vault.lab.id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "keyvault-dns"
    private_dns_zone_ids = [azurerm_private_dns_zone.lab["key_vault"].id]
  }
}

# ---------------------------------------------------------------------------
# Storage account (private endpoint in workload spoke)
# ---------------------------------------------------------------------------

resource "azurerm_storage_account" "lab" {
  #checkov:skip=CKV_AZURE_33:Queue logging is enabled via the azurerm_storage_account_queue_properties resource below; Checkov does not yet recognise the separate resource
  #checkov:skip=CKV2_AZURE_1:Customer-managed keys need a Key Vault key and managed identity beyond lab scope; platform-managed keys plus infrastructure (double) encryption are enabled and public access is disabled
  name                              = var.storage_account_name
  resource_group_name               = var.resource_group_name
  location                          = var.location
  account_tier                      = "Standard"
  account_replication_type          = "GRS"
  account_kind                      = "StorageV2"
  access_tier                       = "Hot"
  https_traffic_only_enabled        = true
  min_tls_version                   = "TLS1_2"
  allow_nested_items_to_be_public   = false
  public_network_access_enabled     = false
  shared_access_key_enabled         = false
  infrastructure_encryption_enabled = true
  tags                              = var.tags

  blob_properties {
    delete_retention_policy {
      days = 7
    }
    container_delete_retention_policy {
      days = 7
    }
  }


  sas_policy {
    expiration_period = "1.00:00:00"
    expiration_action = "Log"
  }

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
  }
}

resource "azurerm_private_endpoint" "storage_blob" {
  name                = "pe-storage-blob-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.workload_private_endpoint_subnet_id
  tags                = var.tags

  private_service_connection {
    name                           = "psc-storage-blob"
    private_connection_resource_id = azurerm_storage_account.lab.id
    subresource_names              = ["blob"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "storage-dns"
    private_dns_zone_ids = [azurerm_private_dns_zone.lab["storage"].id]
  }
}

# ---------------------------------------------------------------------------
# Azure SQL logical server (private endpoint in data spoke).
# Entra-only authentication: no SQL admin password exists in this lab.
# No database is created — the network path is the subject, and a database
# would add cost without adding network evidence.
# ---------------------------------------------------------------------------

resource "azurerm_mssql_server" "lab" {
  #checkov:skip=CKV_AZURE_23:SQL auditing needs a storage/Log Analytics destination decision beyond the network lab scope; enable before any real data
  #checkov:skip=CKV_AZURE_24:SQL auditing retention follows the auditing destination decision above; enable before any real data
  #checkov:skip=CKV2_AZURE_2:Vulnerability assessment needs a storage account and recurring-scan ownership beyond lab scope; enable before any real data
  name                          = var.sql_server_name
  resource_group_name           = var.resource_group_name
  location                      = var.location
  version                       = "12.0"
  public_network_access_enabled = false
  minimum_tls_version           = "1.2"
  tags                          = var.tags

  azuread_administrator {
    login_username              = var.sql_aad_admin_login
    object_id                   = var.sql_aad_admin_object_id
    azuread_authentication_only = true
  }

  identity {
    type = "SystemAssigned"
  }
}

resource "azurerm_private_endpoint" "sql" {
  name                = "pe-sql-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.data_private_endpoint_subnet_id
  tags                = var.tags

  private_service_connection {
    name                           = "psc-sql"
    private_connection_resource_id = azurerm_mssql_server.lab.id
    subresource_names              = ["sqlServer"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "sql-dns"
    private_dns_zone_ids = [azurerm_private_dns_zone.lab["sql"].id]
  }
}

# Queue-service logging as its own resource (the inline queue_properties
# block on the storage account is deprecated in azurerm 4.x).
resource "azurerm_storage_account_queue_properties" "lab" {
  storage_account_id = azurerm_storage_account.lab.id

  logging {
    delete                = true
    read                  = true
    write                 = true
    version               = "1.0"
    retention_policy_days = 10
  }
}
