output "hub_vnet_id" {
  description = "Resource ID of the hub VNet (10.0.0.0/16)."
  value       = module.hub.vnet_id
}

output "workload_spoke_vnet_id" {
  description = "Resource ID of the workload spoke VNet (10.1.0.0/16)."
  value       = module.spokes.workload_vnet_id
}

output "data_spoke_vnet_id" {
  description = "Resource ID of the data spoke VNet (10.2.0.0/16)."
  value       = module.spokes.data_vnet_id
}

output "firewall_private_ip" {
  description = "Private IP of Azure Firewall; the next hop for every forced-tunneling UDR."
  value       = module.firewall.private_ip_address
}

output "dns_resolver_inbound_ip" {
  description = "Private DNS Resolver inbound endpoint IP. Point on-premises conditional forwarders for privatelink zones here."
  value       = module.private_dns.resolver_inbound_ip
}

output "private_dns_zone_names" {
  description = "Private DNS zones created for Key Vault, Storage, and SQL private endpoints."
  value       = module.private_dns.private_dns_zone_names
}
