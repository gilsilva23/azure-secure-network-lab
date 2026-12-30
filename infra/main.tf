# azure-secure-network-lab
#
# Hub-and-spoke Azure network in Terraform. This configuration is published
# as code and is NOT deployed: Azure Firewall, Bastion, and a VPN gateway are
# billable by the hour, so `terraform apply` is a deliberate, costed decision
# (see the cost table in README.md). CI runs fmt/validate/scan only.

resource "azurerm_resource_group" "lab" {
  name     = var.resource_group_name
  location = var.location
  tags     = var.tags
}

resource "azurerm_log_analytics_workspace" "lab" {
  name                = "law-secure-network-${var.environment}"
  location            = var.location
  resource_group_name = azurerm_resource_group.lab.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = var.tags
}

# DDoS Network Protection is a large fixed monthly cost. The plan and its
# VNet attachments are variable-gated off; the decision is documented in
# docs/ddos-waf-decisions.md.
resource "azurerm_network_ddos_protection_plan" "lab" {
  count = var.enable_ddos_protection ? 1 : 0

  name                = "ddos-secure-network-${var.environment}"
  location            = var.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = var.tags
}

locals {
  ddos_plan_id = var.enable_ddos_protection ? azurerm_network_ddos_protection_plan.lab[0].id : null
}

module "hub" {
  source = "./modules/hub"

  location            = var.location
  resource_group_name = azurerm_resource_group.lab.name
  environment         = var.environment
  tags                = var.tags
  ddos_plan_id        = local.ddos_plan_id
}

module "spokes" {
  source = "./modules/spokes"

  location            = var.location
  resource_group_name = azurerm_resource_group.lab.name
  environment         = var.environment
  tags                = var.tags
  ddos_plan_id        = local.ddos_plan_id
}

module "firewall" {
  source = "./modules/firewall"

  location                   = var.location
  resource_group_name        = azurerm_resource_group.lab.name
  environment                = var.environment
  tags                       = var.tags
  firewall_subnet_id         = module.hub.firewall_subnet_id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.lab.id
  allowed_egress_fqdns       = var.allowed_egress_fqdns
}

module "peering" {
  source = "./modules/peering"

  location            = var.location
  resource_group_name = azurerm_resource_group.lab.name
  environment         = var.environment
  tags                = var.tags

  hub_vnet_id       = module.hub.vnet_id
  hub_vnet_name     = module.hub.vnet_name
  gateway_subnet_id = module.hub.gateway_subnet_id

  spoke_vnet_ids = {
    workload = module.spokes.workload_vnet_id
    data     = module.spokes.data_vnet_id
  }
  spoke_vnet_names = {
    workload = module.spokes.workload_vnet_name
    data     = module.spokes.data_vnet_name
  }

  enable_vpn_gateway       = var.enable_vpn_gateway
  onprem_gateway_public_ip = var.onprem_gateway_public_ip
  onprem_address_space     = var.onprem_address_space
  onprem_bgp_asn           = var.onprem_bgp_asn
  vpn_shared_key           = var.vpn_shared_key
}

module "nsg" {
  source = "./modules/nsg"

  location            = var.location
  resource_group_name = azurerm_resource_group.lab.name
  environment         = var.environment
  tags                = var.tags

  subnet_ids = merge(module.hub.subnet_ids, module.spokes.subnet_ids)

  enable_flow_logs                    = var.enable_flow_logs
  network_watcher_name                = var.network_watcher_name
  network_watcher_resource_group_name = var.network_watcher_resource_group_name
  flow_log_storage_account_id         = var.flow_log_storage_account_id
  log_analytics_workspace_id          = azurerm_log_analytics_workspace.lab.id
  log_analytics_workspace_resource_id = azurerm_log_analytics_workspace.lab.id
}


# Explicit subnet -> NSG associations. AzureFirewallSubnet, GatewaySubnet,
# AzureBastionSubnet, and the delegated DNS Resolver subnets intentionally
# have no NSG (see modules/nsg/main.tf). Every other subnet is listed here.
resource "azurerm_subnet_network_security_group_association" "shared" {
  subnet_id                 = module.hub.shared_services_subnet_id
  network_security_group_id = module.nsg.nsg_ids["shared"]
}

resource "azurerm_subnet_network_security_group_association" "mgmt" {
  subnet_id                 = module.hub.mgmt_subnet_id
  network_security_group_id = module.nsg.nsg_ids["mgmt"]
}

resource "azurerm_subnet_network_security_group_association" "aks" {
  subnet_id                 = module.spokes.aks_subnet_id
  network_security_group_id = module.nsg.nsg_ids["aks"]
}

resource "azurerm_subnet_network_security_group_association" "app" {
  subnet_id                 = module.spokes.app_subnet_id
  network_security_group_id = module.nsg.nsg_ids["app"]
}

resource "azurerm_subnet_network_security_group_association" "pe_workload" {
  subnet_id                 = module.spokes.pe_workload_subnet_id
  network_security_group_id = module.nsg.nsg_ids["pe_workload"]
}

resource "azurerm_subnet_network_security_group_association" "db" {
  subnet_id                 = module.spokes.db_delegated_subnet_id
  network_security_group_id = module.nsg.nsg_ids["db"]
}

resource "azurerm_subnet_network_security_group_association" "pe_data" {
  subnet_id                 = module.spokes.pe_data_subnet_id
  network_security_group_id = module.nsg.nsg_ids["pe_data"]
}

module "udr" {
  source = "./modules/udr"

  location            = var.location
  resource_group_name = azurerm_resource_group.lab.name
  environment         = var.environment
  tags                = var.tags

  firewall_private_ip = module.firewall.private_ip_address
  subnet_ids          = merge(module.hub.subnet_ids, module.spokes.subnet_ids)
}

module "private_dns" {
  source = "./modules/private-dns"

  location            = var.location
  resource_group_name = azurerm_resource_group.lab.name
  environment         = var.environment
  tags                = var.tags
  tenant_id           = data.azurerm_client_config.current.tenant_id

  hub_vnet_id      = module.hub.vnet_id
  workload_vnet_id = module.spokes.workload_vnet_id
  data_vnet_id     = module.spokes.data_vnet_id

  dns_inbound_subnet_id  = module.hub.dns_inbound_subnet_id
  dns_outbound_subnet_id = module.hub.dns_outbound_subnet_id

  workload_private_endpoint_subnet_id = module.spokes.pe_workload_subnet_id
  data_private_endpoint_subnet_id     = module.spokes.pe_data_subnet_id

  key_vault_name          = var.key_vault_name
  storage_account_name    = var.storage_account_name
  sql_server_name         = var.sql_server_name
  sql_aad_admin_login     = var.sql_aad_admin_login
  sql_aad_admin_object_id = var.sql_aad_admin_object_id
}

# WAF policy for the north-south entry point (Application Gateway in the hub
# shared-services subnet, or Front Door). The gateway is billable and out of
# lab scope, so the policy is variable-gated; placement reasoning is in
# docs/ddos-waf-decisions.md.
resource "azurerm_web_application_firewall_policy" "lab" {
  count = var.enable_waf_policy ? 1 : 0

  name                = "waf-secure-network-${var.environment}"
  location            = var.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = var.tags

  policy_settings {
    enabled                     = true
    mode                        = "Prevention"
    request_body_check          = true
    file_upload_limit_in_mb     = 10
    max_request_body_size_in_kb = 128
  }

  managed_rules {
    managed_rule_set {
      type    = "OWASP"
      version = "3.2"
    }
    managed_rule_set {
      type    = "Microsoft_BotManagerRuleSet"
      version = "1.0"
    }
  }
}
