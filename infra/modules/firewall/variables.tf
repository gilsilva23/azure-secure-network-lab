variable "location" { type = string }
variable "resource_group_name" { type = string }
variable "environment" { type = string }
variable "tags" { type = map(string) }

variable "firewall_subnet_id" { type = string }
variable "log_analytics_workspace_id" { type = string }
variable "allowed_egress_fqdns" { type = list(string) }
