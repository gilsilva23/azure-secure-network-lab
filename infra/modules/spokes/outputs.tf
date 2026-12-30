output "workload_vnet_id" {
  description = "Workload spoke VNet resource ID."
  value       = azurerm_virtual_network.workload.id
}

output "workload_vnet_name" {
  description = "Workload spoke VNet name."
  value       = azurerm_virtual_network.workload.name
}

output "data_vnet_id" {
  description = "Data spoke VNet resource ID."
  value       = azurerm_virtual_network.data.id
}

output "data_vnet_name" {
  description = "Data spoke VNet name."
  value       = azurerm_virtual_network.data.name
}

output "subnet_ids" {
  description = "Map of spoke subnet name to resource ID (both spokes)."
  value = {
    snet-aks          = azurerm_subnet.aks.id
    snet-app          = azurerm_subnet.app.id
    snet-pe-workload  = azurerm_subnet.pe_workload.id
    snet-db-delegated = azurerm_subnet.db_delegated.id
    snet-pe-data      = azurerm_subnet.pe_data.id
  }
}

output "aks_subnet_id" {
  description = "AKS subnet resource ID."
  value       = azurerm_subnet.aks.id
}

output "app_subnet_id" {
  description = "App-tier subnet resource ID."
  value       = azurerm_subnet.app.id
}

output "pe_workload_subnet_id" {
  description = "Workload private-endpoint subnet resource ID."
  value       = azurerm_subnet.pe_workload.id
}

output "db_delegated_subnet_id" {
  description = "Delegated database subnet resource ID."
  value       = azurerm_subnet.db_delegated.id
}

output "pe_data_subnet_id" {
  description = "Data private-endpoint subnet resource ID."
  value       = azurerm_subnet.pe_data.id
}
