variable "location" { type = string }
variable "resource_group_name" { type = string }
variable "environment" { type = string }
variable "tags" { type = map(string) }

variable "hub_vnet_id" { type = string }
variable "hub_vnet_name" { type = string }
variable "gateway_subnet_id" { type = string }
variable "spoke_vnet_ids" { type = map(string) }
variable "spoke_vnet_names" { type = map(string) }

variable "enable_vpn_gateway" {
  description = "Deploy the VPN gateway and IPsec connection. Billable; off by default."
  type        = bool
  default     = false
}

variable "onprem_gateway_public_ip" {
  type    = string
  default = ""
}

variable "onprem_address_space" {
  type    = list(string)
  default = ["192.168.0.0/16"]
}

variable "onprem_bgp_asn" {
  type    = number
  default = 65001
}

variable "vpn_shared_key" {
  type      = string
  default   = ""
  sensitive = true
}
