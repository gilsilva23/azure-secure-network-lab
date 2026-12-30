output "route_table_ids" {
  description = "Map of route table key to resource ID."
  value       = { for key, table in azurerm_route_table.lab : key => table.id }
}
