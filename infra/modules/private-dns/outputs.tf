output "resolver_inbound_ip" {
  description = "Private DNS Resolver inbound endpoint IP for on-premises conditional forwarders."
  value       = azurerm_private_dns_resolver_inbound_endpoint.hub.ip_configurations[0].private_ip_address
}

output "private_dns_zone_names" {
  description = "Private DNS zone names created for the private endpoints."
  value       = [for zone in azurerm_private_dns_zone.lab : zone.name]
}
