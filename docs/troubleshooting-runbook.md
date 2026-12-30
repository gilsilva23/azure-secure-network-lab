# Network troubleshooting runbook

For the hub-and-spoke design in `architecture.md`. Order matters: check
routing first, then NSG/firewall policy, then DNS. Most "the firewall is
blocking it" reports are routing or DNS.

## 1. Effective routes (is the packet going where you think?)

Portal: VM → Networking → NIC → **Effective routes**. CLI:

```bash
az network nic show-effective-route-table \
  --resource-group <rg> --name <nic-name> --output table
```

What to verify for a spoke NIC:

- `0.0.0.0/0` → VirtualAppliance (firewall private IP), source `User`.
  If it says `Internet` / source `Default`, the UDR association is missing
  (failure scenario B).
- Other-spoke `/16` and `192.168.0.0/16` → VirtualAppliance, source `User`.
- Hub/spoke `/16`s → VNet peering routes.
- No unexpected BGP-learned routes bypassing the firewall: spoke route
  tables have `bgp_route_propagation_enabled = false` on purpose.

## 2. NSG effective rules (is policy allowing it?)

Portal: VM → Networking → **Effective security rules** (shows subnet NSG +
NIC NSG merged, with the winning rule). CLI:

```bash
az network nic list-effective-nsg \
  --resource-group <rg> --name <nic-name> --output json
```

Remember the model: explicit allows at low priority numbers, explicit
`DenyAllInbound`/`DenyAllOutbound` at 4096, Azure defaults at 65000+.
If traffic is denied, find the first matching rule — usually a missing
allow for a new port, or an ASG that the NIC was never added to.

## 3. Network Watcher

Requires Network Watcher enabled in the region (the same prerequisite as
NSG flow logs in this repo).

```bash
# IP flow verify: would this packet be allowed, and by which rule?
az network watcher test-ip-flow \
  --resource-group <rg> --vm <vm-name> --direction Inbound \
  --protocol TCP --local 10.1.16.4:443 --remote 10.0.4.10:50000

# Next hop: where does Azure send traffic to this destination?
az network watcher show-next-hop \
  --resource-group <rg> --vm <vm-name> \
  --source-ip 10.1.16.4 --dest-ip 10.2.0.10

# Packet capture (bounded: always set a time/byte limit)
az network watcher packet-capture create \
  --resource-group <rg> --vm <vm-name> --name capture-001 \
  --storage-account <storage-account-id> --time-limit 300
```

- `test-ip-flow` answers NSG questions without generating traffic.
- `show-next-hop` answers UDR questions: expect `VirtualAppliance` with the
  firewall IP for internet, other-spoke, and on-premises destinations.
- Packet capture is the last resort and the ground truth for asymmetric
  routing: capture on both ends and compare flows.

## 4. Firewall logs (KQL)

Firewall diagnostics go to Log Analytics (`AZFWNetworkRule`,
`AZFWApplicationRule`, `AZFWThreatIntel`, `AZFWIdpsSignature`,
`AZFWDnsQuery`). Resource-specific tables:

```kusto
// Denied network-rule traffic in the last hour, by source/destination
AZFWNetworkRule
| where TimeGenerated > ago(1h)
| where Action == "Deny"
| summarize DenyCount = count() by SourceIp, DestinationIp, DestinationPort
| order by DenyCount desc
```

```kusto
// FQDN egress denials: what is trying to phone home outside the allow-list?
AZFWApplicationRule
| where TimeGenerated > ago(1h)
| where Action == "Deny"
| summarize DenyCount = count() by SourceIp, Fqdn
| order by DenyCount desc
```

```kusto
// IDPS + threat-intel hits
union AZFWIdpsSignature, AZFWThreatIntel
| where TimeGenerated > ago(24h)
| project TimeGenerated, SourceIp, DestinationIp, DestinationPort, Action, Message
| order by TimeGenerated desc
```

NSG flow logs (when `enable_flow_logs` is on) land in the flow-log storage
account with Traffic Analytics in Log Analytics; query `AzureNetworkAnalytics_CL`
for denied flows by NSG rule.

## 5. Failure scenarios

### A. Asymmetric routing (works one way, times out on reply)

Symptoms: SYN leaves, no SYN-ACK; firewall logs show one direction only.
Cause: one spoke has the UDR to the firewall, the other routes directly
(or via system peering route), so the firewall never sees the full flow
and drops the return as out-of-state.
Diagnosis: effective routes on **both** NICs; next-hop from both sides;
packet capture both ends.
Fix: mirror UDRs (`10.1.0.0/16` and `10.2.0.0/16` via firewall on the
opposite spokes — already in `modules/udr`), re-check effective routes.

### B. Missing UDR (egress bypasses the firewall)

Symptoms: internet works but nothing appears in firewall logs; FQDN
allow-list seems to have no effect.
Cause: route table not associated with the subnet (new subnet added
without association), so `0.0.0.0/0` follows the Azure default to Internet.
Diagnosis: effective routes show `0.0.0.0/0` source `Default`; next-hop
to a public IP returns `Internet`, not `VirtualAppliance`.
Fix: associate the correct route table; add the subnet to the UDR module
and to the Python UDR-coverage test so CI catches the next omission.

### C. DNS returns the public IP (private endpoint unreachable)

Symptoms: `nslookup <resource>.vaultcore.azure.net` returns a public IP;
connection fails (public access disabled) or, worse, succeeds publicly on a
resource where someone re-enabled it.
Cause: Private DNS zone not linked to the client's VNet, DNS zone group
missing on the private endpoint, or client using a custom DNS server that
does not forward to Azure DNS / the resolver inbound endpoint.
Diagnosis:

```bash
nslookup <keyvault-name>.vaultcore.azure.net        # expect CNAME to privatelink.*, A = 10.1.17.x
az network private-dns zone list --resource-group <rg> --output table
az network private-endpoint show --resource-group <rg> --name <pe-name> \
  --query "customDnsConfigs" --output json
```

Fix: link all three privatelink zones to hub + both spokes (in code),
confirm the endpoint's DNS zone group, point on-premises conditional
forwarders at the resolver inbound IP. Never "fix" this by enabling public
network access.

### D. Peering without gateway transit (on-premises unreachable from spokes)

Symptoms: hub reaches on-premises, spokes do not; no route to
`192.168.0.0/16` in spoke effective routes beyond the UDR to the firewall.
Cause: hub peering missing `allow_gateway_transit`, spoke peering missing
`use_remote_gateways`, or `use_remote_gateways` set before the gateway
existed and the peering is in a failed state.
Diagnosis:

```bash
az network vnet peering list --resource-group <rg> --vnet-name <hub-vnet> \
  --query "[].{name:name, transit:allowGatewayTransit, forwarded:allowForwardedTraffic, state:peeringState}" --output table
az network vnet peering list --resource-group <rg> --vnet-name <spoke-vnet> \
  --query "[].{name:name, useRemote:useRemoteGateways, state:peeringState}" --output table
```

Fix: set both flags (in code: hub `allow_gateway_transit = true`, spoke
`use_remote_gateways` follows `enable_vpn_gateway`), then confirm BGP
session state on the gateway and effective routes on a spoke NIC.

### E. NSG denies what the firewall allows (or vice versa)

Symptoms: firewall log shows Allow, traffic still fails — or NSG effective
rules allow, firewall denies.
Cause: both layers must allow. NSG outbound 443 to `Internet` plus
firewall FQDN deny is the designed egress behavior, not a bug.
Diagnosis: IP flow verify (NSG layer) + firewall KQL above (firewall
layer). Fix the layer that is actually denying, and only widen the
allow-list with a named FQDN/port, never `*`.
