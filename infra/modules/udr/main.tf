# User-defined routes: forced tunneling through the hub firewall.
#
# Without UDRs, Azure system routes would send spoke internet traffic
# straight out and spoke-to-spoke traffic would fail (peering is
# non-transitive). Each spoke subnet gets:
#   0.0.0.0/0        -> firewall   (internet egress, FQDN-filtered)
#   <other spoke>/16 -> firewall   (east-west inspection)
#   192.168.0.0/16   -> firewall   (hybrid traffic inspected before gateway)
# BGP route propagation is disabled on these tables so gateway-learned
# routes cannot silently bypass the firewall; the explicit on-prem UDR is
# the inspected path. Hub shared/mgmt subnets egress via the firewall too.
# No UDR on AzureFirewallSubnet, GatewaySubnet, AzureBastionSubnet, or the
# delegated DNS Resolver subnets: routing those through the firewall would
# break the services themselves.

locals {
  route_tables = {
    workload = {
      subnets = ["snet-aks", "snet-app", "snet-pe-workload"]
      routes = {
        default-to-firewall     = "0.0.0.0/0"
        data-spoke-via-firewall = "10.2.0.0/16"
        onprem-via-firewall     = "192.168.0.0/16"
      }
    }
    data = {
      subnets = ["snet-db-delegated", "snet-pe-data"]
      routes = {
        default-to-firewall         = "0.0.0.0/0"
        workload-spoke-via-firewall = "10.1.0.0/16"
        onprem-via-firewall         = "192.168.0.0/16"
      }
    }
    hub = {
      subnets = ["snet-shared-services", "snet-mgmt"]
      routes = {
        default-to-firewall = "0.0.0.0/0"
        onprem-via-firewall = "192.168.0.0/16"
      }
    }
  }

  associations = merge([
    for table, cfg in local.route_tables : {
      for subnet in cfg.subnets : subnet => table
    }
  ]...)
}

resource "azurerm_route_table" "lab" {
  for_each = local.route_tables

  name                          = "rt-${each.key}-${var.environment}"
  location                      = var.location
  resource_group_name           = var.resource_group_name
  bgp_route_propagation_enabled = false
  tags                          = var.tags
}

resource "azurerm_route" "lab" {
  for_each = merge([
    for table, cfg in local.route_tables : {
      for route_name, prefix in cfg.routes : "${table}/${route_name}" => {
        table  = table
        name   = route_name
        prefix = prefix
      }
    }
  ]...)

  name                   = each.value.name
  resource_group_name    = var.resource_group_name
  route_table_name       = azurerm_route_table.lab[each.value.table].name
  address_prefix         = each.value.prefix
  next_hop_type          = "VirtualAppliance"
  next_hop_in_ip_address = var.firewall_private_ip
}

resource "azurerm_subnet_route_table_association" "lab" {
  for_each = local.associations

  subnet_id      = var.subnet_ids[each.key]
  route_table_id = azurerm_route_table.lab[each.value].id
}
