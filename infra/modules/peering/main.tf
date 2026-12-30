# VNet peering + optional hybrid link.
#
# Peering flags are the part people get wrong, so they are explicit:
#   hub -> spoke : allow_gateway_transit = true  (spokes may use hub gateway)
#   spoke -> hub : use_remote_gateways   = true  (only valid once a gateway
#                  exists in the hub, hence tied to enable_vpn_gateway)
#   both sides   : allow_forwarded_traffic = true (firewall-forwarded packets
#                  keep their original source IP and must be accepted)
# Peering is non-transitive: spokes cannot reach each other through the hub
# by peering alone. The UDRs in the udr module send spoke-to-spoke traffic
# to the firewall, which forwards it into the destination spoke.

resource "azurerm_virtual_network_peering" "hub_to_spoke" {
  for_each = var.spoke_vnet_ids

  name                         = "peer-hub-to-${each.key}"
  resource_group_name          = var.resource_group_name
  virtual_network_name         = var.hub_vnet_name
  remote_virtual_network_id    = each.value
  allow_virtual_network_access = true
  allow_forwarded_traffic      = true
  allow_gateway_transit        = true
  use_remote_gateways          = false
}

resource "azurerm_virtual_network_peering" "spoke_to_hub" {
  for_each = var.spoke_vnet_names

  name                         = "peer-${each.key}-to-hub"
  resource_group_name          = var.resource_group_name
  virtual_network_name         = each.value
  remote_virtual_network_id    = var.hub_vnet_id
  allow_virtual_network_access = true
  allow_forwarded_traffic      = true
  allow_gateway_transit        = false
  # A spoke cannot set use_remote_gateways until the hub actually has a
  # gateway, so this follows the same switch that creates the gateway.
  use_remote_gateways = var.enable_vpn_gateway

  depends_on = [azurerm_virtual_network_gateway.hub]
}

# ---------------------------------------------------------------------------
# Hybrid link (design in docs/hybrid-connectivity.md). Everything below is
# variable-gated off: a VPN gateway bills by the hour even when idle.
# ---------------------------------------------------------------------------

resource "azurerm_public_ip" "vpn_gateway" {
  count = var.enable_vpn_gateway ? 1 : 0

  name                = "pip-vpn-gateway-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  allocation_method   = "Static"
  sku                 = "Standard"
  zones               = ["1", "2", "3"]
  tags                = var.tags
}

resource "azurerm_virtual_network_gateway" "hub" {
  count = var.enable_vpn_gateway ? 1 : 0

  name                = "vgw-hub-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  type                = "Vpn"
  vpn_type            = "RouteBased"
  # VpnGw2AZ: zone-redundant, BGP-capable, IKEv2. Generation2 for throughput
  # headroom. A Basic SKU cannot do BGP or active-active and is not used.
  sku           = "VpnGw2AZ"
  generation    = "Generation2"
  active_active = false
  bgp_enabled   = true
  tags          = var.tags

  bgp_settings {
    asn = 65515
    peering_addresses {
      ip_configuration_name = "vnetGatewayConfig"
    }
  }

  ip_configuration {
    name                          = "vnetGatewayConfig"
    public_ip_address_id          = azurerm_public_ip.vpn_gateway[0].id
    private_ip_address_allocation = "Dynamic"
    subnet_id                     = var.gateway_subnet_id
  }
}

resource "azurerm_local_network_gateway" "onprem" {
  count = var.enable_vpn_gateway ? 1 : 0

  name                = "lng-onprem-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  gateway_address     = var.onprem_gateway_public_ip
  address_space       = var.onprem_address_space
  tags                = var.tags

  bgp_settings {
    asn                 = var.onprem_bgp_asn
    bgp_peering_address = "192.168.255.1"
  }
}

resource "azurerm_virtual_network_gateway_connection" "onprem" {
  count = var.enable_vpn_gateway ? 1 : 0

  name                = "conn-hub-to-onprem-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  type                = "IPsec"
  connection_protocol = "IKEv2"
  # The shared key comes from TF_VAR_vpn_shared_key / a secret store at
  # deploy time. It is sensitive and never committed.
  shared_key                 = var.vpn_shared_key
  virtual_network_gateway_id = azurerm_virtual_network_gateway.hub[0].id
  local_network_gateway_id   = azurerm_local_network_gateway.onprem[0].id
  bgp_enabled                = true
  tags                       = var.tags

  ipsec_policy {
    ike_encryption   = "AES256"
    ike_integrity    = "SHA256"
    dh_group         = "DHGroup14"
    ipsec_encryption = "AES256"
    ipsec_integrity  = "SHA256"
    pfs_group        = "PFS14"
    sa_lifetime      = 3600
  }
}
