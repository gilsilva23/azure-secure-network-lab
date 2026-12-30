output "vnet_id" {
  description = "Hub VNet resource ID."
  value       = azurerm_virtual_network.hub.id
}

output "vnet_name" {
  description = "Hub VNet name."
  value       = azurerm_virtual_network.hub.name
}

output "subnet_ids" {
  description = "Map of hub subnet name to resource ID."
  value = {
    AzureFirewallSubnet        = azurerm_subnet.firewall.id
    GatewaySubnet              = azurerm_subnet.gateway.id
    AzureBastionSubnet         = azurerm_subnet.bastion.id
    snet-shared-services       = azurerm_subnet.shared_services.id
    snet-dns-resolver-inbound  = azurerm_subnet.dns_resolver_inbound.id
    snet-dns-resolver-outbound = azurerm_subnet.dns_resolver_outbound.id
    snet-mgmt                  = azurerm_subnet.mgmt.id
  }
}

output "firewall_subnet_id" {
  description = "AzureFirewallSubnet resource ID."
  value       = azurerm_subnet.firewall.id
}

output "gateway_subnet_id" {
  description = "GatewaySubnet resource ID."
  value       = azurerm_subnet.gateway.id
}

output "shared_services_subnet_id" {
  description = "Shared-services subnet resource ID."
  value       = azurerm_subnet.shared_services.id
}

output "mgmt_subnet_id" {
  description = "Management subnet resource ID."
  value       = azurerm_subnet.mgmt.id
}

output "dns_inbound_subnet_id" {
  description = "Private DNS Resolver inbound subnet resource ID."
  value       = azurerm_subnet.dns_resolver_inbound.id
}

output "dns_outbound_subnet_id" {
  description = "Private DNS Resolver outbound subnet resource ID."
  value       = azurerm_subnet.dns_resolver_outbound.id
}
