# Hybrid connectivity design (simulated on-premises)

Simulated on-premises network: `192.168.0.0/16`, VPN device with BGP
ASN 65001 (private ASN), DNS at `192.168.1.10` for `corp.example`.
Nothing here is deployed: the VPN gateway, local network gateway, and IPsec
connection are variable-gated Terraform (`enable_vpn_gateway`, default off)
because a gateway bills by the hour. The example gateway address in
`terraform.tfvars.example` is `203.0.113.10`, a TEST-NET-3 documentation
address (RFC 5737) — not a real device.

## Option A: Site-to-site VPN (what the code builds)

- Route-based VPN gateway `VpnGw2AZ` (zone-redundant, Generation2) in
  `GatewaySubnet 10.0.2.0/27`, Azure-side BGP ASN 65515.
- IKEv2, AES-256/SHA-256, DH group 14, PFS group 14 (see
  `modules/peering/main.tf` IPsec policy). IKEv1 and weak DH groups are not
  offered.
- BGP over the tunnel: on-premises advertises `192.168.0.0/16` (or more
  specific prefixes), Azure advertises the hub/spoke /16s. BGP avoids
  static-route drift when spokes are added.
- Spokes reach on-premises through **gateway transit**: hub peering
  `allow_gateway_transit = true`, spoke peering `use_remote_gateways = true`
  (tied to the same variable, because Azure rejects `use_remote_gateways`
  before a gateway exists).
- Spoke UDRs send `192.168.0.0/16` to the firewall first, and BGP route
  propagation is disabled on spoke route tables, so hybrid traffic is
  inspected instead of taking a gateway-learned shortcut.
- Shared key comes from `TF_VAR_vpn_shared_key` / a secret store at deploy
  time. It is a sensitive variable with no committed value.

## Option B: ExpressRoute (design comparison, not in code)

| Dimension | S2S VPN (IKEv2 + BGP) | ExpressRoute |
|---|---|---|
| Path | Encrypted over public internet | Private circuit via connectivity provider |
| Typical bandwidth | Up to ~1–2 Gbps per gateway SKU class | 50 Mbps – 100 Gbps circuits |
| Latency/jitter | Internet-dependent | Predictable, SLA-backed |
| Encryption | IPsec built in | Not encrypted by default; add IPsec/MACsec if required |
| Cost shape | Gateway hourly + egress | Circuit + gateway + provider fees; large fixed cost |
| Lead time | Minutes | Days to weeks (provider provisioning) |
| Best for | Lab, branch, backup path, moderate throughput | Production hybrid with latency/throughput/compliance needs |

## Recommendation for this design

Start with VPN. It is the only option that fits a lab budget and it proves
the routing design (BGP, gateway transit, inspected hybrid flows) that
ExpressRoute would reuse unchanged. Move to ExpressRoute when measured
throughput/latency or a compliance requirement demands it — the VNet,
peering, UDR, and firewall design does not change, only the gateway type
in `GatewaySubnet` and the circuit.

## Failover design

1. **Tunnel failure:** BGP withdraws on-premises prefixes; spoke UDRs still
   point `192.168.0.0/16` at the firewall, which drops/logs rather than
   leaking traffic to the internet. Fail closed, alert on BGP session state
   and firewall deny logs.
2. **Gateway instance failure:** `VpnGw2AZ` is zone-redundant; for
   active-active, deploy a second gateway IP configuration and a second
   tunnel from the on-premises device, with BGP AS-path/AS prepending to
   prefer one path. Active-active is a cost/availability decision, not a
   lab default.
3. **VPN + ExpressRoute coexistence (production pattern):** ExpressRoute
   primary, VPN as backup. Prefer ExpressRoute by advertising more-specific
   prefixes or adjusting BGP local preference/AS path on-premises; verify
   with effective routes on a spoke NIC (runbook), not by assumption.
4. **DNS during outage:** `corp.example` forwarding fails if on-premises DNS
   is unreachable; Azure privatelink resolution is unaffected because zones
   are Azure-hosted. Workloads must not fall back to public DNS for
   privatelink names — public access is disabled, so fallback fails closed.
5. **What to monitor:** BGP peer state, tunnel bytes/packets, gateway CPU/
   bandwidth, firewall deny rate for `192.168.0.0/16`, DNS resolver
   forwarding errors. Alert thresholds belong to the deployment, not the
   lab; no metrics are claimed here because nothing is deployed.
