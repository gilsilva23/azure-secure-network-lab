variable "location" { type = string }
variable "resource_group_name" { type = string }
variable "environment" { type = string }
variable "tags" { type = map(string) }

variable "subnet_ids" {
  description = "Map of subnet name to resource ID across hub and spokes."
  type        = map(string)
}

variable "enable_flow_logs" {
  description = "Enable NSG flow logs + Traffic Analytics. Off by default: requires a pre-existing Network Watcher and flow-log storage account and adds cost."
  type        = bool
  default     = false
}

variable "network_watcher_name" {
  type    = string
  default = ""
}

variable "network_watcher_resource_group_name" {
  type    = string
  default = ""
}

variable "flow_log_storage_account_id" {
  type    = string
  default = ""
}

variable "log_analytics_workspace_id" {
  description = "Log Analytics workspace GUID for Traffic Analytics."
  type        = string
}

variable "log_analytics_workspace_resource_id" {
  description = "Log Analytics workspace resource ID for Traffic Analytics."
  type        = string
}
