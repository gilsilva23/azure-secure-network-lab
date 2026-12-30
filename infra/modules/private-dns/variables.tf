variable "location" { type = string }
variable "resource_group_name" { type = string }
variable "environment" { type = string }
variable "tags" { type = map(string) }

variable "tenant_id" { type = string }
variable "hub_vnet_id" { type = string }
variable "workload_vnet_id" { type = string }
variable "data_vnet_id" { type = string }
variable "dns_inbound_subnet_id" { type = string }
variable "dns_outbound_subnet_id" { type = string }
variable "workload_private_endpoint_subnet_id" { type = string }
variable "data_private_endpoint_subnet_id" { type = string }
variable "key_vault_name" { type = string }
variable "storage_account_name" { type = string }
variable "sql_server_name" { type = string }
variable "sql_aad_admin_login" { type = string }
variable "sql_aad_admin_object_id" { type = string }
