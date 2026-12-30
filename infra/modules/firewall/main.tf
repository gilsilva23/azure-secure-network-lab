# Azure Firewall (Premium) + Firewall Policy in the hub.
#
# Premium is chosen deliberately: IDPS in Deny mode and TLS inspection are
# Premium-only features. TLS inspection itself needs a CA certificate in Key
# Vault and client trust distribution, so it is documented (docs/architecture.md)
# but not switched on in code; IDPS runs in Deny mode and threat intelligence
# in Deny mode. The firewall is billable by the hour plus data processed.
#
# Rule model: default-deny. Network rules cover east-west and hybrid flows
# by IP/port; application rules cover internet egress by FQDN on 443 only.
# Every flow in the architecture diagrams maps to a rule here or in the NSGs.

resource "azurerm_public_ip" "firewall" {
  name                = "pip-firewall-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  allocation_method   = "Static"
  sku                 = "Standard"
  zones               = ["1", "2", "3"]
  tags                = var.tags
}

resource "azurerm_firewall_policy" "hub" {
  #checkov:skip=CKV_AZURE_121:TLS inspection needs a Key Vault CA certificate and client trust rollout, documented in docs/architecture.md and intentionally not enabled in lab code
  name                     = "fwpol-hub-${var.environment}"
  location                 = var.location
  resource_group_name      = var.resource_group_name
  sku                      = "Premium"
  threat_intelligence_mode = "Deny"
  tags                     = var.tags

  dns {
    proxy_enabled = true
  }

  intrusion_detection {
    mode = "Deny"
  }
}

resource "azurerm_firewall_policy_rule_collection_group" "hub" {
  name               = "rcg-hub-${var.environment}"
  firewall_policy_id = azurerm_firewall_policy.hub.id
  priority           = 100

  network_rule_collection {
    name     = "east-west-and-hybrid"
    priority = 100
    action   = "Allow"

    rule {
      name                  = "workload-to-postgres"
      protocols             = ["TCP"]
      source_addresses      = ["10.1.0.0/16"]
      destination_addresses = ["10.2.0.0/24"]
      destination_ports     = ["5432"]
    }

    rule {
      name                  = "workload-to-sql-private-endpoint"
      protocols             = ["TCP"]
      source_addresses      = ["10.1.0.0/16"]
      destination_addresses = ["10.2.1.0/24"]
      destination_ports     = ["1433"]
    }

    rule {
      name                  = "spokes-to-dns-resolver"
      protocols             = ["UDP", "TCP"]
      source_addresses      = ["10.1.0.0/16", "10.2.0.0/16"]
      destination_addresses = ["10.0.5.0/28"]
      destination_ports     = ["53"]
    }

    rule {
      name                  = "onprem-to-workload-https"
      protocols             = ["TCP"]
      source_addresses      = ["192.168.0.0/16"]
      destination_addresses = ["10.1.16.0/24"]
      destination_ports     = ["443"]
    }

    rule {
      name                  = "workload-to-onprem-https"
      protocols             = ["TCP"]
      source_addresses      = ["10.1.0.0/16"]
      destination_addresses = ["192.168.0.0/16"]
      destination_ports     = ["443"]
    }

    rule {
      name                  = "mgmt-to-spokes-admin"
      protocols             = ["TCP"]
      source_addresses      = ["10.0.6.0/24"]
      destination_addresses = ["10.1.0.0/16", "10.2.0.0/16"]
      destination_ports     = ["22", "3389"]
    }

    rule {
      name                  = "spokes-ntp"
      protocols             = ["UDP"]
      source_addresses      = ["10.1.0.0/16", "10.2.0.0/16"]
      destination_addresses = ["*"]
      destination_ports     = ["123"]
    }
  }

  application_rule_collection {
    name     = "fqdn-egress-allowlist"
    priority = 200
    action   = "Allow"

    rule {
      name = "allowed-egress-fqdns"
      protocols {
        type = "Https"
        port = 443
      }
      source_addresses  = ["10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16"]
      destination_fqdns = var.allowed_egress_fqdns
    }
  }
}

resource "azurerm_firewall" "hub" {
  name                = "afw-hub-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  sku_name            = "AZFW_VNet"
  sku_tier            = "Premium"
  firewall_policy_id  = azurerm_firewall_policy.hub.id
  threat_intel_mode   = "Deny"
  zones               = ["1", "2", "3"]
  tags                = var.tags

  ip_configuration {
    name                 = "firewall-ipconfig"
    subnet_id            = var.firewall_subnet_id
    public_ip_address_id = azurerm_public_ip.firewall.id
  }
}

# Firewall logs to Log Analytics: network/application rule hits, DNS queries,
# threat-intel and IDPS signatures. KQL for these tables is in the runbook.
resource "azurerm_monitor_diagnostic_setting" "firewall" {
  name                       = "diag-firewall-${var.environment}"
  target_resource_id         = azurerm_firewall.hub.id
  log_analytics_workspace_id = var.log_analytics_workspace_id

  enabled_log { category = "AZFWNetworkRule" }
  enabled_log { category = "AZFWApplicationRule" }
  enabled_log { category = "AZFWNatRule" }
  enabled_log { category = "AZFWDnsQuery" }
  enabled_log { category = "AZFWThreatIntel" }
  enabled_log { category = "AZFWIdpsSignature" }
  enabled_log { category = "AZFWFatFlow" }
  enabled_log { category = "AZFWFlowTrace" }

  enabled_metric { category = "AllMetrics" }
}
