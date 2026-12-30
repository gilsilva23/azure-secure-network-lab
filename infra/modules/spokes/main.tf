# Spoke VNets. Spokes never peer to each other: all spoke-to-spoke and
# spoke-to-internet traffic hairpins through the hub firewall via UDRs
# (see the udr module), so segmentation is enforced in one place.
#
# IP plan:
#   10.1.0.0/16    workload spoke
#   10.1.0.0/20    snet-aks          (Azure CNI: node + pod IPs, sized for growth)
#   10.1.16.0/24   snet-app          (app-tier VMs / internal load balancer)
#   10.1.17.0/24   snet-pe-workload  (private endpoints: Key Vault, Storage)
#   10.2.0.0/16    data spoke
#   10.2.0.0/24    snet-db-delegated (delegated to PostgreSQL Flexible Server)
#   10.2.1.0/24    snet-pe-data      (private endpoints: SQL)
#
# Subnets are explicit resources (not for_each) so every subnet, its NSG
# association in the root module, and its route table are individually
# traceable in code review and in security scanning.

resource "azurerm_virtual_network" "workload" {
  #checkov:skip=CKV_AZURE_182:DDoS Network Protection plan is variable-gated off for cost; decision documented in docs/ddos-waf-decisions.md
  name                = "vnet-spoke-workload-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  address_space       = ["10.1.0.0/16"]
  tags                = var.tags

  dynamic "ddos_protection_plan" {
    for_each = var.ddos_plan_id == null ? [] : [var.ddos_plan_id]
    content {
      id     = ddos_protection_plan.value
      enable = true
    }
  }
}

resource "azurerm_virtual_network" "data" {
  #checkov:skip=CKV_AZURE_182:DDoS Network Protection plan is variable-gated off for cost; decision documented in docs/ddos-waf-decisions.md
  name                = "vnet-spoke-data-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  address_space       = ["10.2.0.0/16"]
  tags                = var.tags

  dynamic "ddos_protection_plan" {
    for_each = var.ddos_plan_id == null ? [] : [var.ddos_plan_id]
    content {
      id     = ddos_protection_plan.value
      enable = true
    }
  }
}

resource "azurerm_subnet" "aks" {
  name                 = "snet-aks"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.workload.name
  address_prefixes     = ["10.1.0.0/20"]
  service_endpoints    = ["Microsoft.Storage", "Microsoft.KeyVault"]
}

resource "azurerm_subnet" "app" {
  name                 = "snet-app"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.workload.name
  address_prefixes     = ["10.1.16.0/24"]
  service_endpoints    = ["Microsoft.Storage", "Microsoft.KeyVault"]
}

resource "azurerm_subnet" "pe_workload" {
  name                 = "snet-pe-workload"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.workload.name
  address_prefixes     = ["10.1.17.0/24"]
  service_endpoints    = ["Microsoft.Storage", "Microsoft.KeyVault"]
  # NSG rules must apply to private-endpoint traffic, so this subnet opts
  # in to NSG network policies for private endpoints.
  private_endpoint_network_policies = "NetworkSecurityGroupEnabled"
}

resource "azurerm_subnet" "db_delegated" {
  name                 = "snet-db-delegated"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.data.name
  address_prefixes     = ["10.2.0.0/24"]
  service_endpoints    = ["Microsoft.Sql"]

  delegation {
    name = "postgresql-flexible-server"
    service_delegation {
      name = "Microsoft.DBforPostgreSQL/flexibleServers"
      actions = [
        "Microsoft.Network/virtualNetworks/subnets/join/action",
      ]
    }
  }
}

resource "azurerm_subnet" "pe_data" {
  name                              = "snet-pe-data"
  resource_group_name               = var.resource_group_name
  virtual_network_name              = azurerm_virtual_network.data.name
  address_prefixes                  = ["10.2.1.0/24"]
  service_endpoints                 = ["Microsoft.Sql"]
  private_endpoint_network_policies = "NetworkSecurityGroupEnabled"
}
