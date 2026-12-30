output "vpn_gateway_id" {
  description = "VPN gateway resource ID, or null when the hybrid link is not deployed."
  value       = var.enable_vpn_gateway ? azurerm_virtual_network_gateway.hub[0].id : null
}
