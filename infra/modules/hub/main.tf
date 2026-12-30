# Hub VNet: shared network services only. No workloads live here.
#
# IP plan (see docs/architecture.md for the full table):
#   10.0.0.0/16   hub VNet
#   10.0.1.0/26   AzureFirewallSubnet      (Azure requires this exact name, min /26)
#   10.0.2.0/27   GatewaySubnet            (Azure requires this exact name, min /27)
#   10.0.3.0/26   AzureBastionSubnet       (Azure requires this exact name, min /26)
#   10.0.4.0/24   snet-shared-services     (App Gateway / WAF placement, jump tooling)
#   10.0.5.0/28   snet-dns-resolver-inbound  (delegated, min /28)
#   10.0.5.16/28  snet-dns-resolver-outbound (delegated, min /28)
#   10.0.6.0/24   snet-mgmt                (Bastion-reachable management hosts)
#
# Subnets are explicit resources (not for_each) so each one and its NSG /
# route-table associations are individually traceable.

resource "azurerm_virtual_network" "hub" {
  #checkov:skip=CKV_AZURE_182:DDoS Network Protection plan is variable-gated off for cost; decision documented in docs/ddos-waf-decisions.md
  name                = "vnet-hub-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  address_space       = ["10.0.0.0/16"]
  tags                = var.tags

  # Custom DNS is deliberately not set on the VNets: Azure-provided DNS
  # (168.63.129.16) resolves the linked Private DNS zones, and the Private
  # DNS Resolver inbound endpoint serves on-premises forwarders. Pointing
  # VNets at the resolver would add a dependency without changing answers.
  # See the DNS flow in docs/architecture.md.

  dynamic "ddos_protection_plan" {
    for_each = var.ddos_plan_id == null ? [] : [var.ddos_plan_id]
    content {
      id     = ddos_protection_plan.value
      enable = true
    }
  }
}

resource "azurerm_subnet" "firewall" {
  #checkov:skip=CKV2_AZURE_31:AzureFirewallSubnet must not carry a user NSG; Azure Firewall is the inspected path itself
  name                 = "AzureFirewallSubnet"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.1.0/26"]
}

resource "azurerm_subnet" "gateway" {
  #checkov:skip=CKV2_AZURE_31:GatewaySubnet must not carry a user NSG; it would break the VPN/ExpressRoute gateway
  name                 = "GatewaySubnet"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.2.0/27"]
}

resource "azurerm_subnet" "bastion" {
  #checkov:skip=CKV2_AZURE_31:AzureBastionSubnet is Azure-managed in this lab; a user NSG would need the full Bastion rule set and adds no control over Bastion itself
  name                 = "AzureBastionSubnet"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.3.0/26"]
}

resource "azurerm_subnet" "shared_services" {
  name                 = "snet-shared-services"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.4.0/24"]
}

resource "azurerm_subnet" "dns_resolver_inbound" {
  #checkov:skip=CKV2_AZURE_31:Delegated Private DNS Resolver subnet; NSGs are not supported on resolver endpoint subnets
  name                 = "snet-dns-resolver-inbound"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.5.0/28"]

  delegation {
    name = "dns-resolver"
    service_delegation {
      name = "Microsoft.Network/dnsResolvers"
      actions = [
        "Microsoft.Network/virtualNetworks/subnets/join/action",
      ]
    }
  }
}

resource "azurerm_subnet" "dns_resolver_outbound" {
  #checkov:skip=CKV2_AZURE_31:Delegated Private DNS Resolver subnet; NSGs are not supported on resolver endpoint subnets
  name                 = "snet-dns-resolver-outbound"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.5.16/28"]

  delegation {
    name = "dns-resolver"
    service_delegation {
      name = "Microsoft.Network/dnsResolvers"
      actions = [
        "Microsoft.Network/virtualNetworks/subnets/join/action",
      ]
    }
  }
}

resource "azurerm_subnet" "mgmt" {
  name                 = "snet-mgmt"
  resource_group_name  = var.resource_group_name
  virtual_network_name = azurerm_virtual_network.hub.name
  address_prefixes     = ["10.0.6.0/24"]
}

# Bastion is the only administrative entry point. Workload VMs get no public
# IPs and no inbound SSH/RDP from the internet; operators reach snet-mgmt
# (and, through peering, spoke hosts) only through Bastion. Standard SKU is
# used for native-client tunneling and file-transfer controls; Basic would
# be cheaper for a throwaway lab. Bastion is billable by the hour.
resource "azurerm_public_ip" "bastion" {
  name                = "pip-bastion-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  allocation_method   = "Static"
  sku                 = "Standard"
  zones               = ["1", "2", "3"]
  tags                = var.tags
}

resource "azurerm_bastion_host" "hub" {
  name                   = "bas-hub-${var.environment}"
  location               = var.location
  resource_group_name    = var.resource_group_name
  sku                    = "Standard"
  copy_paste_enabled     = false
  file_copy_enabled      = false
  shareable_link_enabled = false
  tunneling_enabled      = true
  tags                   = var.tags

  ip_configuration {
    name                 = "bastion-ipconfig"
    subnet_id            = azurerm_subnet.bastion.id
    public_ip_address_id = azurerm_public_ip.bastion.id
  }
}
