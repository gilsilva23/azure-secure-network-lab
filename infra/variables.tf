variable "location" {
  description = "Azure region for all resources. Choose a region that supports Azure Firewall Premium, Bastion, and Private DNS Resolver."
  type        = string
  default     = "eastus2"
}

variable "resource_group_name" {
  description = "Resource group that will contain the lab. Created by this configuration."
  type        = string
  default     = "rg-azure-secure-network-lab"
}

variable "environment" {
  description = "Short environment label used in resource names and tags."
  type        = string
  default     = "lab"

  validation {
    condition     = can(regex("^[a-z0-9-]{2,12}$", var.environment))
    error_message = "environment must be 2-12 lowercase letters, digits, or hyphens."
  }
}

variable "tags" {
  description = "Tags applied to every resource that supports them."
  type        = map(string)
  default = {
    project     = "azure-secure-network-lab"
    environment = "lab"
    managed_by  = "terraform"
  }
}

variable "enable_vpn_gateway" {
  description = "Deploy the hub VPN gateway, local network gateway, and IPsec connection. Billable by the hour; off by default so the lab stays at $0 until deliberately deployed. See docs/hybrid-connectivity.md."
  type        = bool
  default     = false
}

variable "onprem_gateway_public_ip" {
  description = "Public IP of the simulated on-premises VPN device. Required only when enable_vpn_gateway is true. Use a documentation-range placeholder in examples, never a real address in committed code."
  type        = string
  default     = ""
}

variable "onprem_address_space" {
  description = "Simulated on-premises RFC1918 address space routed over the hybrid link."
  type        = list(string)
  default     = ["192.168.0.0/16"]
}

variable "onprem_bgp_asn" {
  description = "BGP autonomous system number for the simulated on-premises device. 65001 is a private ASN."
  type        = number
  default     = 65001
}

variable "vpn_shared_key" {
  description = "IPsec pre-shared key for the site-to-site VPN. Supply via TF_VAR_vpn_shared_key or a secret store at deploy time; never commit a real value."
  type        = string
  default     = ""
  sensitive   = true
}

variable "enable_flow_logs" {
  description = "Enable NSG flow logs with Traffic Analytics. Off by default because it requires a pre-existing Network Watcher and a flow-log storage account and it adds storage/analytics cost. See docs/architecture.md."
  type        = bool
  default     = false
}

variable "network_watcher_name" {
  description = "Name of the existing Network Watcher in the target region (for example NetworkWatcher_eastus2). Required only when enable_flow_logs is true."
  type        = string
  default     = ""
}

variable "network_watcher_resource_group_name" {
  description = "Resource group of the existing Network Watcher (usually NetworkWatcherRG). Required only when enable_flow_logs is true."
  type        = string
  default     = ""
}

variable "flow_log_storage_account_id" {
  description = "Resource ID of the storage account that receives NSG flow logs. Required only when enable_flow_logs is true."
  type        = string
  default     = ""
}

variable "enable_ddos_protection" {
  description = "Create and attach a DDoS Network Protection plan. The plan is a large fixed monthly cost, so it is off by default; see docs/ddos-waf-decisions.md for the placement decision."
  type        = bool
  default     = false
}

variable "enable_waf_policy" {
  description = "Create the WAF policy intended for an Application Gateway or Front Door in front of the workload spoke. Off by default because the gateway itself is billable and out of lab scope; see docs/ddos-waf-decisions.md."
  type        = bool
  default     = false
}

variable "key_vault_name" {
  description = "Globally unique Key Vault name (3-24 chars, letters/digits/hyphens). Change the example before deploying."
  type        = string
  default     = "kv-secure-net-lab-001"

  validation {
    condition     = can(regex("^[a-zA-Z][a-zA-Z0-9-]{1,22}[a-zA-Z0-9]$", var.key_vault_name))
    error_message = "key_vault_name must be 3-24 characters, start with a letter, and contain only letters, digits, and hyphens."
  }
}

variable "storage_account_name" {
  description = "Globally unique storage account name (3-24 lowercase letters/digits). Change the example before deploying."
  type        = string
  default     = "stsecurenetlab001"

  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.storage_account_name))
    error_message = "storage_account_name must be 3-24 lowercase letters or digits."
  }
}

variable "sql_server_name" {
  description = "Globally unique Azure SQL logical server name. Change the example before deploying."
  type        = string
  default     = "sql-secure-net-lab-001"
}

variable "sql_aad_admin_login" {
  description = "Display name of the Microsoft Entra administrator for the SQL server. Entra-only authentication is enforced; there is no SQL password in this lab."
  type        = string
  default     = "sql-admins"
}

variable "sql_aad_admin_object_id" {
  description = "Object ID (GUID) of the Entra user or group that administers the SQL server. The all-zero GUID is a placeholder and must be replaced before deploying."
  type        = string
  default     = "00000000-0000-0000-0000-000000000000"
}

variable "allowed_egress_fqdns" {
  description = "FQDNs allowed outbound through Azure Firewall application rules. Everything else is denied by the firewall policy default."
  type        = list(string)
  default = [
    "login.microsoftonline.com",
    "management.azure.com",
    "mcr.microsoft.com",
    "*.data.mcr.microsoft.com",
    "packages.microsoft.com",
    "archive.ubuntu.com",
    "security.ubuntu.com",
  ]
}
