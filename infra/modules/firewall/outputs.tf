output "private_ip_address" {
  description = "Firewall private IP; next hop for forced-tunneling UDRs."
  value       = azurerm_firewall.hub.ip_configuration[0].private_ip_address
}

output "firewall_id" {
  description = "Azure Firewall resource ID."
  value       = azurerm_firewall.hub.id
}
