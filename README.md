# azure-secure-network-lab

A hub-and-spoke Azure network built in **Terraform**: IP design,
segmentation with NSGs/ASGs, forced-tunneling egress through Azure
Firewall, private endpoints with Private DNS, Bastion-only administration,
and a hybrid VPN/BGP design — plus a troubleshooting runbook and tests that
verify the design against the actual code.

**Status: published as code, not deployed.** Azure Firewall, Bastion, and a
VPN gateway bill by the hour, so deploying is a deliberate, costed decision
(see the cost table). CI proves what can be proven for $0:
`terraform fmt -check`, `terraform validate` (`init -backend=false`),
Checkov scanning, and Python design tests. No performance or uptime metrics
are claimed, because nothing is running.

This project uses Terraform by design: the companion
[aks-secure-baseline](https://github.com/gilsilva23/aks-secure-baseline)
project uses Bicep, so the portfolio shows both IaC tools applied to Azure
security problems. Pod-level micro-segmentation inside the AKS subnet is
covered by NetworkPolicies in
[kubernetes-security-lab](https://github.com/gilsilva23/kubernetes-security-lab);
this repo segments everything around the cluster.

## Architecture at a glance

| VNet | Range | Contents |
|---|---|---|
| Hub | `10.0.0.0/16` | Azure Firewall (`10.0.1.0/26`), GatewaySubnet (`10.0.2.0/27`), Bastion (`10.0.3.0/26`), shared services/WAF placement (`10.0.4.0/24`), Private DNS Resolver in/out (`10.0.5.0/28`, `10.0.5.16/28`), management (`10.0.6.0/24`) |
| Workload spoke | `10.1.0.0/16` | AKS (`10.1.0.0/20`), app tier (`10.1.16.0/24`), private endpoints (`10.1.17.0/24`) |
| Data spoke | `10.2.0.0/16` | Delegated DB subnet (`10.2.0.0/24`), SQL private endpoint (`10.2.1.0/24`) |
| Simulated on-premises | `192.168.0.0/16` | IKEv2 + BGP design; VPN vs ExpressRoute in `docs/hybrid-connectivity.md` |

Full diagrams (topology, east-west, north-south, egress, hybrid, DNS) and
the IP-plan rationale — RFC1918, summarization, growth headroom, Azure's 5
reserved addresses per subnet — are in
[`docs/architecture.md`](docs/architecture.md).

## Design decisions and trade-offs

- **Hub-and-spoke with forced tunneling.** Spokes never peer directly;
  UDRs send spoke-to-spoke, internet, and on-premises traffic through the
  hub firewall. Cost: hairpin latency and firewall throughput become the
  bottleneck. Benefit: one inspection/logging point, no bypass.
- **Deny-by-default NSGs with ASGs.** Explicit allows by role, explicit
  `DenyAllInbound`/`DenyAllOutbound` at priority 4096, no allow-any inbound,
  SSH/RDP only from `AzureBastionSubnet`. ASGs follow NICs when IPs change.
- **Firewall Premium, IDPS Deny, threat-intel Deny.** Premium is required
  for IDPS/TLS inspection. TLS inspection is *not* enabled in code: it
  needs a Key Vault CA and client trust rollout, which is a deployment
  decision (documented, with the Checkov skip justified inline).
- **Private endpoints everywhere, public access disabled.** Key Vault,
  Storage, and SQL are reachable only at private IPs resolved through
  `privatelink.*` Private DNS zones linked to hub + spokes. DNS failures
  fail closed. SQL uses Entra-only authentication — no SQL password exists.
- **Bastion-only administration.** No public IPs on workloads, no inbound
  SSH/RDP from the internet, Bastion copy/paste and file copy disabled.
- **Hybrid: VPN first.** IKEv2 + BGP, gateway transit to spokes, hybrid
  traffic inspected by the firewall. ExpressRoute is compared in the design
  doc; the VNet design is identical either way.
- **Expensive controls are gated, not faked.** VPN gateway, DDoS Network
  Protection, WAF policy, and NSG flow logs/Traffic Analytics are complete
  code behind variables that default off, each with the reason documented
  (`docs/ddos-waf-decisions.md`, module comments). Turning them on is a
  budget decision, not a code change.
- **Terraform modules mirror the network layers:** `hub`, `spokes`,
  `peering`, `nsg`, `udr`, `firewall`, `private-dns` under `infra/modules/`.
  Provider pinned (`azurerm ~> 4.0`, lock file committed), remote-state
  backend provided as a commented example (`infra/backend.tf.example`).

## Cost table (if deployed)

Approximate list-price shape for planning only — verify in the Azure
pricing calculator for your region before deploying. Nothing here is
running, so current cost is **$0**.

| Resource | Billing shape | Approx. monthly (730 h) |
|---|---|---:|
| Azure Firewall Premium | per hour + per GB processed | ~$1,300 + data |
| Azure Bastion Standard | per hour | ~$210 |
| VPN gateway VpnGw2AZ (gated) | per hour | ~$260–360 |
| Private DNS Resolver (2 endpoints) | per endpoint-hour | ~$150 |
| Private endpoints (3) + Private DNS zones | per endpoint-hour + queries | ~$25 |
| Log Analytics | per GB ingested | usage-based |
| DDoS Network Protection (gated) | large fixed monthly per plan | see `docs/ddos-waf-decisions.md` |
| VNets, subnets, peering, NSGs, UDRs, ASGs | no hourly charge (peering data transfer applies) | ~$0 |

Destroy guidance: `terraform destroy` removes everything in the resource
group; do it the same day for a lab session, because Firewall/Bastion/
gateway charges accrue while idle. Key Vault purge protection means the
vault name stays reserved through soft-delete retention after destroy.

## Repository layout

```
infra/                  Terraform root: providers, variables, module wiring
  modules/hub/          Hub VNet, service subnets, Bastion
  modules/spokes/       Workload + data spoke VNets and subnets
  modules/peering/      Peering flags, gated VPN gateway + IPsec/BGP
  modules/nsg/          NSGs, ASGs, gated flow logs + Traffic Analytics
  modules/udr/          Forced-tunneling route tables
  modules/firewall/     Firewall Premium, policy, FQDN/network rules, logs
  modules/private-dns/  DNS Resolver, Private DNS zones, private endpoints
docs/                   Architecture, hybrid design, DDoS/WAF, runbook
tests/                  Python design tests (stdlib unittest, no dependencies)
.github/workflows/      CI: fmt, validate, Checkov, Python tests
```

## Validate it yourself

```bash
cd infra
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
cd ..
python3 -m unittest discover -s tests -v
checkov -d infra --framework terraform   # optional, if installed
```

Deploying (optional, billable): copy `infra/terraform.tfvars.example` to
`terraform.tfvars`, replace the globally-unique names and the Entra admin
object ID, supply `TF_VAR_vpn_shared_key` from a secret store if enabling
the VPN, then `terraform plan` and review the cost before `apply`.

## Author

Gil Silva, Cloud Security Engineer, Cybersecurity Consultant and Author.
Network Engineering certification (Montgomery College).
