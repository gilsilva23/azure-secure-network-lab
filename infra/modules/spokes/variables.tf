variable "location" { type = string }
variable "resource_group_name" { type = string }
variable "environment" { type = string }
variable "tags" { type = map(string) }

variable "ddos_plan_id" {
  description = "Optional DDoS Network Protection plan ID. Null (default) leaves the VNets on Basic DDoS protection; see docs/ddos-waf-decisions.md."
  type        = string
  default     = null
}
