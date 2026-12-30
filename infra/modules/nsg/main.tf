# Network security groups + application security groups.
#
# Model: deny-by-default with explicit allows. Every NSG ends in an explicit
# DenyAllInbound / DenyAllOutbound at priority 4096 so the intent is visible
# in code and does not silently depend on Azure's default rules (65000+).
# There is no allow-any inbound rule and no SSH/RDP from the internet:
# administration is Bastion-only (source 10.0.3.0/26, AzureBastionSubnet).
#
# ASGs group NICs by role (app / aks / data / mgmt / shared) so rules follow
# the workload when IPs change. When VMs or AKS node pools are added, attach
# their NICs to the matching ASG; subnet-prefix rules below cover the
# private-endpoint subnets, which have no NICs to group.
#
# Subnets with no NSG, deliberately: AzureFirewallSubnet and GatewaySubnet
# (Azure forbids / breaks with a user NSG), AzureBastionSubnet (would need
# the full Bastion rule set; Bastion is Azure-managed), and the delegated
# DNS Resolver subnets. Every other subnet is associated below.

locals {
  # subnet name -> NSG key
  associations = {
    snet-shared-services = "shared"
    snet-mgmt            = "mgmt"
    snet-aks             = "aks"
    snet-app             = "app"
    snet-pe-workload     = "pe_workload"
    snet-db-delegated    = "db"
    snet-pe-data         = "pe_data"
  }

  asgs = ["app", "aks", "data", "mgmt", "shared"]
}

resource "azurerm_application_security_group" "app" {
  name                = "asg-app-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_application_security_group" "aks" {
  name                = "asg-aks-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_application_security_group" "data" {
  name                = "asg-data-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_application_security_group" "mgmt" {
  name                = "asg-mgmt-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_application_security_group" "shared" {
  name                = "asg-shared-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_network_security_group" "shared" {
  name                = "nsg-shared-services-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_network_security_group" "mgmt" {
  name                = "nsg-mgmt-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_network_security_group" "aks" {
  name                = "nsg-aks-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_network_security_group" "app" {
  name                = "nsg-app-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_network_security_group" "pe_workload" {
  name                = "nsg-pe-workload-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_network_security_group" "db" {
  name                = "nsg-db-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_network_security_group" "pe_data" {
  name                = "nsg-pe-data-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

locals {
  nsg_ids = {
    shared      = azurerm_network_security_group.shared.id
    mgmt        = azurerm_network_security_group.mgmt.id
    aks         = azurerm_network_security_group.aks.id
    app         = azurerm_network_security_group.app.id
    pe_workload = azurerm_network_security_group.pe_workload.id
    db          = azurerm_network_security_group.db.id
    pe_data     = azurerm_network_security_group.pe_data.id
  }
}


# Subnet associations live in the root module (infra/main.tf) so each
# subnet -> NSG link is an explicit reference.
#
# NSG flow logs (version 2) to a storage account, with Traffic Analytics
# into Log Analytics for flow visualization and anomaly notes. Variable-gated
# off by default because it needs a pre-existing Network Watcher and storage
# account and it adds cost; the wiring is complete so enabling it is one
# variable plus the watcher/storage identifiers. Flow-log records are the
# first place to look in docs/troubleshooting-runbook.md.
resource "azurerm_network_watcher_flow_log" "lab" {
  for_each = var.enable_flow_logs ? local.nsg_ids : {}

  name                 = "flowlog-${each.key}-${var.environment}"
  network_watcher_name = var.network_watcher_name
  resource_group_name  = var.network_watcher_resource_group_name
  target_resource_id   = each.value
  storage_account_id   = var.flow_log_storage_account_id
  enabled              = true
  version              = 2
  tags                 = var.tags

  retention_policy {
    enabled = true
    days    = 365
  }

  traffic_analytics {
    enabled               = true
    workspace_id          = var.log_analytics_workspace_id
    workspace_region      = var.location
    workspace_resource_id = var.log_analytics_workspace_resource_id
    interval_in_minutes   = 10
  }
}

resource "azurerm_network_security_rule" "shared_allowhttpsfromworkloadspoke" {
  name                                       = "AllowHttpsFromWorkloadSpoke"
  priority                                   = 100
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "443"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.shared.name
  description                                = "Workload spoke reaches shared services over HTTPS."
  source_address_prefix                      = "10.1.0.0/16"
  destination_application_security_group_ids = [azurerm_application_security_group.shared.id]
}

resource "azurerm_network_security_rule" "shared_allowhttpsfromdataspoke" {
  name                                       = "AllowHttpsFromDataSpoke"
  priority                                   = 110
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "443"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.shared.name
  description                                = "Data spoke reaches shared services over HTTPS."
  source_address_prefix                      = "10.2.0.0/16"
  destination_application_security_group_ids = [azurerm_application_security_group.shared.id]
}

resource "azurerm_network_security_rule" "shared_denyallinbound" {
  name                        = "DenyAllInbound"
  priority                    = 4096
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.shared.name
  description                 = "Explicit deny-by-default inbound; overrides Azure default allows."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "shared_allowhttpstoapptier" {
  name                                  = "AllowHttpsToAppTier"
  priority                              = 100
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "443"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.shared.name
  description                           = "North-south entry (App Gateway/WAF placement) forwards to the app tier."
  source_application_security_group_ids = [azurerm_application_security_group.shared.id]
  destination_address_prefix            = "10.1.16.0/24"
}

resource "azurerm_network_security_rule" "shared_allowhttpstoaks" {
  name                                  = "AllowHttpsToAks"
  priority                              = 110
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "443"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.shared.name
  description                           = "North-south entry forwards to AKS ingress."
  source_application_security_group_ids = [azurerm_application_security_group.shared.id]
  destination_address_prefix            = "10.1.0.0/20"
}

resource "azurerm_network_security_rule" "shared_allowdnsoutbound" {
  name                        = "AllowDnsOutbound"
  priority                    = 120
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "53"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.shared.name
  description                 = "DNS to Azure-provided resolver."
  source_address_prefix       = "VirtualNetwork"
  destination_address_prefix  = "168.63.129.16/32"
}

resource "azurerm_network_security_rule" "shared_denyalloutbound" {
  name                        = "DenyAllOutbound"
  priority                    = 4096
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.shared.name
  description                 = "Explicit deny-by-default outbound."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "mgmt_allowsshfrombastion" {
  name                                       = "AllowSshFromBastion"
  priority                                   = 100
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "22"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.mgmt.name
  description                                = "SSH only from AzureBastionSubnet. No internet SSH anywhere in this design."
  source_address_prefix                      = "10.0.3.0/26"
  destination_application_security_group_ids = [azurerm_application_security_group.mgmt.id]
}

resource "azurerm_network_security_rule" "mgmt_allowrdpfrombastion" {
  name                                       = "AllowRdpFromBastion"
  priority                                   = 110
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "3389"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.mgmt.name
  description                                = "RDP only from AzureBastionSubnet."
  source_address_prefix                      = "10.0.3.0/26"
  destination_application_security_group_ids = [azurerm_application_security_group.mgmt.id]
}

resource "azurerm_network_security_rule" "mgmt_denyallinbound" {
  name                        = "DenyAllInbound"
  priority                    = 4096
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.mgmt.name
  description                 = "Explicit deny-by-default inbound."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "mgmt_allowsshtovirtualnetwork" {
  name                                  = "AllowSshToVirtualNetwork"
  priority                              = 100
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "22"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.mgmt.name
  description                           = "Management hosts administer spoke hosts over SSH via peering/firewall."
  source_application_security_group_ids = [azurerm_application_security_group.mgmt.id]
  destination_address_prefix            = "VirtualNetwork"
}

resource "azurerm_network_security_rule" "mgmt_allowrdptovirtualnetwork" {
  name                                  = "AllowRdpToVirtualNetwork"
  priority                              = 110
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "3389"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.mgmt.name
  description                           = "Management hosts administer spoke hosts over RDP."
  source_application_security_group_ids = [azurerm_application_security_group.mgmt.id]
  destination_address_prefix            = "VirtualNetwork"
}

resource "azurerm_network_security_rule" "mgmt_allowhttpsegressviafirewall" {
  name                                  = "AllowHttpsEgressViaFirewall"
  priority                              = 120
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "443"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.mgmt.name
  description                           = "Patching/tooling egress; UDR forces this through Azure Firewall FQDN rules."
  source_application_security_group_ids = [azurerm_application_security_group.mgmt.id]
  destination_address_prefix            = "Internet"
}

resource "azurerm_network_security_rule" "mgmt_allowdnsoutbound" {
  name                        = "AllowDnsOutbound"
  priority                    = 130
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "53"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.mgmt.name
  description                 = "DNS to Azure-provided resolver."
  source_address_prefix       = "VirtualNetwork"
  destination_address_prefix  = "168.63.129.16/32"
}

resource "azurerm_network_security_rule" "mgmt_denyalloutbound" {
  name                        = "DenyAllOutbound"
  priority                    = 4096
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.mgmt.name
  description                 = "Explicit deny-by-default outbound."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "aks_allowhttpsfromsharedservices" {
  name                                       = "AllowHttpsFromSharedServices"
  priority                                   = 100
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "443"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.aks.name
  description                                = "Ingress from hub shared services (App Gateway/WAF placement)."
  source_address_prefix                      = "10.0.4.0/24"
  destination_application_security_group_ids = [azurerm_application_security_group.aks.id]
}

resource "azurerm_network_security_rule" "aks_allowhttpsfromapptier" {
  name                                       = "AllowHttpsFromAppTier"
  priority                                   = 110
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "443"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.aks.name
  description                                = "App tier calls AKS services over HTTPS."
  source_address_prefix                      = "10.1.16.0/24"
  destination_application_security_group_ids = [azurerm_application_security_group.aks.id]
}

resource "azurerm_network_security_rule" "aks_denyallinbound" {
  name                        = "DenyAllInbound"
  priority                    = 4096
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.aks.name
  description                 = "Explicit deny-by-default inbound. Pod-level rules are AKS NetworkPolicies, see README."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "aks_allowpostgrestodataspoke" {
  name                                  = "AllowPostgresToDataSpoke"
  priority                              = 100
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "5432"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.aks.name
  description                           = "East-west to delegated database subnet; UDR hairpins via hub firewall."
  source_application_security_group_ids = [azurerm_application_security_group.aks.id]
  destination_address_prefix            = "10.2.0.0/24"
}

resource "azurerm_network_security_rule" "aks_allowsqltodataprivateendpoints" {
  name                                  = "AllowSqlToDataPrivateEndpoints"
  priority                              = 110
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "1433"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.aks.name
  description                           = "East-west to SQL private endpoint; UDR hairpins via hub firewall."
  source_application_security_group_ids = [azurerm_application_security_group.aks.id]
  destination_address_prefix            = "10.2.1.0/24"
}

resource "azurerm_network_security_rule" "aks_allowhttpstoprivateendpoints" {
  name                                  = "AllowHttpsToPrivateEndpoints"
  priority                              = 120
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "443"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.aks.name
  description                           = "Key Vault / Storage private endpoints in the workload spoke."
  source_application_security_group_ids = [azurerm_application_security_group.aks.id]
  destination_address_prefix            = "10.1.17.0/24"
}

resource "azurerm_network_security_rule" "aks_allowhttpsegressviafirewall" {
  name                                  = "AllowHttpsEgressViaFirewall"
  priority                              = 130
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "443"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.aks.name
  description                           = "Image pulls and Azure APIs; UDR forces egress through Azure Firewall FQDN allow-list."
  source_application_security_group_ids = [azurerm_application_security_group.aks.id]
  destination_address_prefix            = "Internet"
}

resource "azurerm_network_security_rule" "aks_allowdnsoutbound" {
  name                        = "AllowDnsOutbound"
  priority                    = 140
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "53"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.aks.name
  description                 = "DNS to Azure-provided resolver (resolves Private DNS zones)."
  source_address_prefix       = "VirtualNetwork"
  destination_address_prefix  = "168.63.129.16/32"
}

resource "azurerm_network_security_rule" "aks_allowntpoutbound" {
  name                                  = "AllowNtpOutbound"
  priority                              = 150
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Udp"
  source_port_range                     = "*"
  destination_port_range                = "123"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.aks.name
  description                           = "NTP time sync."
  source_application_security_group_ids = [azurerm_application_security_group.aks.id]
  destination_address_prefix            = "Internet"
}

resource "azurerm_network_security_rule" "aks_denyalloutbound" {
  name                        = "DenyAllOutbound"
  priority                    = 4096
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.aks.name
  description                 = "Explicit deny-by-default outbound."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "app_allowhttpsfromsharedservices" {
  name                                       = "AllowHttpsFromSharedServices"
  priority                                   = 100
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "443"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.app.name
  description                                = "North-south HTTPS from hub shared services (App Gateway/WAF placement)."
  source_address_prefix                      = "10.0.4.0/24"
  destination_application_security_group_ids = [azurerm_application_security_group.app.id]
}

resource "azurerm_network_security_rule" "app_allowsshfrombastion" {
  name                                       = "AllowSshFromBastion"
  priority                                   = 110
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "22"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.app.name
  description                                = "SSH only from AzureBastionSubnet."
  source_address_prefix                      = "10.0.3.0/26"
  destination_application_security_group_ids = [azurerm_application_security_group.app.id]
}

resource "azurerm_network_security_rule" "app_allowrdpfrombastion" {
  name                                       = "AllowRdpFromBastion"
  priority                                   = 120
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "3389"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.app.name
  description                                = "RDP only from AzureBastionSubnet."
  source_address_prefix                      = "10.0.3.0/26"
  destination_application_security_group_ids = [azurerm_application_security_group.app.id]
}

resource "azurerm_network_security_rule" "app_denyallinbound" {
  name                        = "DenyAllInbound"
  priority                    = 4096
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.app.name
  description                 = "Explicit deny-by-default inbound."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "app_allowpostgrestodataspoke" {
  name                                  = "AllowPostgresToDataSpoke"
  priority                              = 100
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "5432"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.app.name
  description                           = "East-west to delegated database subnet via hub firewall."
  source_application_security_group_ids = [azurerm_application_security_group.app.id]
  destination_address_prefix            = "10.2.0.0/24"
}

resource "azurerm_network_security_rule" "app_allowsqltodataprivateendpoints" {
  name                                  = "AllowSqlToDataPrivateEndpoints"
  priority                              = 110
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "1433"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.app.name
  description                           = "East-west to SQL private endpoint via hub firewall."
  source_application_security_group_ids = [azurerm_application_security_group.app.id]
  destination_address_prefix            = "10.2.1.0/24"
}

resource "azurerm_network_security_rule" "app_allowhttpstoprivateendpoints" {
  name                                  = "AllowHttpsToPrivateEndpoints"
  priority                              = 120
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "443"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.app.name
  description                           = "Key Vault / Storage private endpoints."
  source_application_security_group_ids = [azurerm_application_security_group.app.id]
  destination_address_prefix            = "10.1.17.0/24"
}

resource "azurerm_network_security_rule" "app_allowhttpstoaks" {
  name                                  = "AllowHttpsToAks"
  priority                              = 130
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "443"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.app.name
  description                           = "App tier calls AKS services."
  source_application_security_group_ids = [azurerm_application_security_group.app.id]
  destination_address_prefix            = "10.1.0.0/20"
}

resource "azurerm_network_security_rule" "app_allowhttpsegressviafirewall" {
  name                                  = "AllowHttpsEgressViaFirewall"
  priority                              = 140
  direction                             = "Outbound"
  access                                = "Allow"
  protocol                              = "Tcp"
  source_port_range                     = "*"
  destination_port_range                = "443"
  resource_group_name                   = var.resource_group_name
  network_security_group_name           = azurerm_network_security_group.app.name
  description                           = "Egress forced through Azure Firewall by UDR; FQDN allow-list applies there."
  source_application_security_group_ids = [azurerm_application_security_group.app.id]
  destination_address_prefix            = "Internet"
}

resource "azurerm_network_security_rule" "app_allowdnsoutbound" {
  name                        = "AllowDnsOutbound"
  priority                    = 150
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "53"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.app.name
  description                 = "DNS to Azure-provided resolver."
  source_address_prefix       = "VirtualNetwork"
  destination_address_prefix  = "168.63.129.16/32"
}

resource "azurerm_network_security_rule" "app_denyalloutbound" {
  name                        = "DenyAllOutbound"
  priority                    = 4096
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.app.name
  description                 = "Explicit deny-by-default outbound."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "pe_workload_allowhttpsfromaks" {
  name                        = "AllowHttpsFromAks"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "443"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.pe_workload.name
  description                 = "AKS reaches Key Vault / Storage private endpoints."
  source_address_prefix       = "10.1.0.0/20"
  destination_address_prefix  = "10.1.17.0/24"
}

resource "azurerm_network_security_rule" "pe_workload_allowhttpsfromapptier" {
  name                        = "AllowHttpsFromAppTier"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "443"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.pe_workload.name
  description                 = "App tier reaches Key Vault / Storage private endpoints."
  source_address_prefix       = "10.1.16.0/24"
  destination_address_prefix  = "10.1.17.0/24"
}

resource "azurerm_network_security_rule" "pe_workload_denyallinbound" {
  name                        = "DenyAllInbound"
  priority                    = 4096
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.pe_workload.name
  description                 = "Explicit deny-by-default inbound to private endpoints."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "pe_workload_denyalloutbound" {
  name                        = "DenyAllOutbound"
  priority                    = 4096
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.pe_workload.name
  description                 = "Private endpoints initiate no outbound connections; replies are stateful."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "db_allowpostgresfromaks" {
  name                                       = "AllowPostgresFromAks"
  priority                                   = 100
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "5432"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.db.name
  description                                = "AKS to PostgreSQL Flexible Server (delegated subnet)."
  source_address_prefix                      = "10.1.0.0/20"
  destination_application_security_group_ids = [azurerm_application_security_group.data.id]
}

resource "azurerm_network_security_rule" "db_allowpostgresfromapptier" {
  name                                       = "AllowPostgresFromAppTier"
  priority                                   = 110
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "5432"
  resource_group_name                        = var.resource_group_name
  network_security_group_name                = azurerm_network_security_group.db.name
  description                                = "App tier to PostgreSQL Flexible Server."
  source_address_prefix                      = "10.1.16.0/24"
  destination_application_security_group_ids = [azurerm_application_security_group.data.id]
}

resource "azurerm_network_security_rule" "db_denyallinbound" {
  name                        = "DenyAllInbound"
  priority                    = 4096
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.db.name
  description                 = "Explicit deny-by-default inbound to the data tier."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "db_allowdnsoutbound" {
  name                        = "AllowDnsOutbound"
  priority                    = 100
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "53"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.db.name
  description                 = "DNS to Azure-provided resolver."
  source_address_prefix       = "VirtualNetwork"
  destination_address_prefix  = "168.63.129.16/32"
}

resource "azurerm_network_security_rule" "db_denyalloutbound" {
  name                        = "DenyAllOutbound"
  priority                    = 4096
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.db.name
  description                 = "Data tier initiates no other outbound connections."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "pe_data_allowsqlfromaks" {
  name                        = "AllowSqlFromAks"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "1433"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.pe_data.name
  description                 = "AKS to SQL private endpoint."
  source_address_prefix       = "10.1.0.0/20"
  destination_address_prefix  = "10.2.1.0/24"
}

resource "azurerm_network_security_rule" "pe_data_allowsqlfromapptier" {
  name                        = "AllowSqlFromAppTier"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "1433"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.pe_data.name
  description                 = "App tier to SQL private endpoint."
  source_address_prefix       = "10.1.16.0/24"
  destination_address_prefix  = "10.2.1.0/24"
}

resource "azurerm_network_security_rule" "pe_data_denyallinbound" {
  name                        = "DenyAllInbound"
  priority                    = 4096
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.pe_data.name
  description                 = "Explicit deny-by-default inbound to the SQL private endpoint."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "pe_data_denyalloutbound" {
  name                        = "DenyAllOutbound"
  priority                    = 4096
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  resource_group_name         = var.resource_group_name
  network_security_group_name = azurerm_network_security_group.pe_data.name
  description                 = "Private endpoints initiate no outbound connections; replies are stateful."
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}
