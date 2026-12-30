# Architecture

Hub-and-spoke Azure network, defined in Terraform under `infra/`. This is a
design-and-code lab: it is **not deployed** to Azure, because Azure Firewall,
Bastion, and a VPN gateway bill by the hour. CI validates the code
(`terraform fmt`, `terraform validate`, Checkov, Python design tests) so the
design is proven as far as it can be without spending money.

## Topology

```mermaid
flowchart TB
    subgraph onprem["Simulated on-premises 192.168.0.0/16"]
        vpndev["VPN device<br/>IKEv2 + BGP ASN 65001"]
        onpremdns["DNS 192.168.1.10<br/>corp.example"]
    end

    subgraph hub["Hub VNet 10.0.0.0/16"]
        fw["Azure Firewall Premium<br/>AzureFirewallSubnet 10.0.1.0/26"]
        gw["VPN Gateway (gated off)<br/>GatewaySubnet 10.0.2.0/27"]
        bas["Azure Bastion<br/>AzureBastionSubnet 10.0.3.0/26"]
        shared["Shared services / WAF placement<br/>snet-shared-services 10.0.4.0/24"]
        dnsin["DNS Resolver inbound<br/>10.0.5.0/28"]
        dnsout["DNS Resolver outbound<br/>10.0.5.16/28"]
        mgmt["Management hosts<br/>snet-mgmt 10.0.6.0/24"]
    end

    subgraph workload["Workload spoke 10.1.0.0/16"]
        aks["AKS<br/>snet-aks 10.1.0.0/20"]
        app["App tier<br/>snet-app 10.1.16.0/24"]
        pew["Private endpoints<br/>snet-pe-workload 10.1.17.0/24<br/>Key Vault, Storage"]
    end

    subgraph data["Data spoke 10.2.0.0/16"]
        db["Delegated DB subnet<br/>snet-db-delegated 10.2.0.0/24<br/>PostgreSQL Flexible Server"]
        ped["Private endpoints<br/>snet-pe-data 10.2.1.0/24<br/>SQL"]
    end

    vpndev -. "IPsec IKEv2 + BGP (design)" .-> gw
    hub <-->|"peering: gateway transit,<br/>forwarded traffic"| workload
    hub <-->|"peering: gateway transit,<br/>forwarded traffic"| data
    bas --> mgmt
    dnsout -. "forward corp.example" .-> onpremdns
```

Spokes do not peer with each other. VNet peering is non-transitive, so
spoke-to-spoke traffic only works because UDRs send it to the firewall in
the hub, which forwards it into the destination spoke
(`allow_forwarded_traffic = true` on both peering sides). That hairpin is
the point: one inspection point for east-west, north-south egress, and
hybrid traffic.

## IP plan

| Range | Purpose | Size | Usable* | Notes |
|---|---|---:|---:|---|
| `10.0.0.0/16` | Hub VNet | 65,536 | — | Summarizes as one route toward spokes/on-prem |
| `10.0.1.0/26` | `AzureFirewallSubnet` | 64 | 59 | Azure minimum /26, exact name required |
| `10.0.2.0/27` | `GatewaySubnet` | 32 | 27 | Azure minimum /27 for VPN/ExpressRoute gateways |
| `10.0.3.0/26` | `AzureBastionSubnet` | 64 | 59 | Azure minimum /26, exact name required |
| `10.0.4.0/24` | `snet-shared-services` | 256 | 251 | App Gateway/WAF placement, shared tooling |
| `10.0.5.0/28` | `snet-dns-resolver-inbound` | 16 | 11 | Delegated to `Microsoft.Network/dnsResolvers`, minimum /28 |
| `10.0.5.16/28` | `snet-dns-resolver-outbound` | 16 | 11 | Delegated, minimum /28 |
| `10.0.6.0/24` | `snet-mgmt` | 256 | 251 | Bastion-reachable management hosts |
| `10.1.0.0/16` | Workload spoke VNet | 65,536 | — | |
| `10.1.0.0/20` | `snet-aks` | 4,096 | 4,091 | Azure CNI consumes node + pod IPs; sized for node-pool growth |
| `10.1.16.0/24` | `snet-app` | 256 | 251 | App-tier VMs / internal load balancer |
| `10.1.17.0/24` | `snet-pe-workload` | 256 | 251 | Private endpoints: Key Vault, Storage |
| `10.2.0.0/16` | Data spoke VNet | 65,536 | — | |
| `10.2.0.0/24` | `snet-db-delegated` | 256 | 251 | Delegated to `Microsoft.DBforPostgreSQL/flexibleServers` |
| `10.2.1.0/24` | `snet-pe-data` | 256 | 251 | Private endpoints: SQL |
| `192.168.0.0/16` | Simulated on-premises | 65,536 | — | Design only; see `hybrid-connectivity.md` |

\* Azure reserves 5 addresses in every subnet (`.0` network, `.1` default
gateway, `.2`/`.3` Azure DNS mapping, last address broadcast), so usable =
size − 5. The Python tests in `tests/` verify this math against the actual
Terraform.

Design rationale:

- **RFC1918 only, no overlap.** All ranges are private (`10.0.0.0/8` in
  Azure, `192.168.0.0/16` on-premises) and disjoint, so BGP/UDR routing
  never has to disambiguate. The on-premises range deliberately sits in a
  different RFC1918 block than Azure to make route origin obvious in tables.
- **One /16 per VNet, second octet = role.** Hub `10.0`, workload `10.1`,
  data `10.2`. Each VNet summarizes to a single /16 route, and the whole
  Azure estate summarizes to `10.0.0.0/14`-adjacent space with room for
  future spokes at `10.3.0.0/16`, `10.4.0.0/16`, … without renumbering.
- **Growth headroom where it matters.** AKS gets a /20 because Azure CNI
  assigns pod IPs from the subnet; the rest of the workload /16 stays free
  for additional node pools or a second app subnet. Hub service subnets are
  at Azure minimums because Firewall/Bastion/gateway scale inside their
  subnets, not by consuming many addresses.
- **Free space is a feature.** Most of each /16 is unallocated. Carving
  tiny subnets everywhere would save addresses nobody is short of and cost
  flexibility later.

## Traffic flows

Every flow below maps to an NSG rule, a UDR, and/or a firewall rule in code.

### East-west (spoke to spoke, via hub firewall)

```mermaid
sequenceDiagram
    participant A as App/AKS 10.1.x
    participant U as UDR (workload RT)
    participant F as Azure Firewall 10.0.1.x
    participant D as Data spoke 10.2.x
    A->>U: packet to 10.2.0.0/24:5432
    U->>F: next hop VirtualAppliance (10.2.0.0/16 route)
    F->>F: network rule workload-to-postgres + IDPS
    F->>D: forwarded into data spoke (peering, forwarded traffic)
    D-->>A: reply via data RT 10.1.0.0/16 -> firewall (symmetric)
```

Symmetry is deliberate: the data spoke has the mirror UDR
(`10.1.0.0/16` → firewall), so return traffic is inspected too and the
firewall sees both halves of the flow. Asymmetric routing is failure
scenario #1 in the runbook.

### North-south inbound (internet to app)

```mermaid
flowchart LR
    internet["Internet"] --> waf["WAF placement:<br/>App Gateway in snet-shared-services<br/>or Front Door (see ddos-waf-decisions.md)"]
    waf -->|"443, NSG AllowHttpsFromSharedServices"| app["App tier / AKS ingress<br/>10.1.16.0/24, 10.1.0.0/20"]
    app --> pew["Key Vault / Storage PE<br/>10.1.17.0/24"]
    app --> ped["SQL PE 10.2.1.0/24<br/>via firewall"]
```

No workload has a public IP. The only inbound internet path in a deployed
version is the WAF in the hub; the WAF policy is variable-gated code
(`enable_waf_policy`) and the gateway itself is out of lab scope. Inbound
443 from the internet is **not** opened in any NSG in this repo — that rule
belongs to the gateway subnet decision at deploy time, not to a lab default.

### Egress (spoke to internet, forced tunneling)

```mermaid
flowchart LR
    spoke["Spoke subnet"] -->|"UDR 0.0.0.0/0"| fw["Azure Firewall"]
    fw -->|"application rule: FQDN allow-list, 443 only"| internet["Internet"]
    fw -.->|"everything else: default deny + IDPS + threat intel"| drop["Dropped / logged"]
```

NSGs allow outbound 443 to `Internet`, but the UDR means the packet
actually goes to the firewall first, where FQDN application rules decide.
NSG = coarse port control, firewall = FQDN/IDPS control, UDR = the thing
that makes bypass impossible. Removing any one of the three weakens the
model; the runbook covers the missing-UDR failure.

### Hybrid (on-premises)

```mermaid
flowchart LR
    onprem["On-prem 192.168.0.0/16"] -->|"IPsec IKEv2 + BGP"| gw["Hub VPN gateway<br/>GatewaySubnet"]
    gw --> fw["Azure Firewall<br/>(spoke UDRs send 192.168.0.0/16 via firewall)"]
    fw --> spokes["Spokes 10.1/10.2"]
    spokes -->|"use_remote_gateways<br/>(gateway transit)"| gw
```

See `hybrid-connectivity.md` for VPN vs ExpressRoute and failover.

### Administration

```mermaid
flowchart LR
    operator["Operator"] -->|"TLS 443"| bas["Azure Bastion<br/>10.0.3.0/26"]
    bas -->|"SSH 22 / RDP 3389<br/>NSG source = 10.0.3.0/26 only"| mgmt["snet-mgmt / app tier"]
```

There is no SSH/RDP from the internet anywhere in the NSGs. Bastion copy/
paste, file copy, and shareable links are disabled in code.

## DNS flow

```mermaid
sequenceDiagram
    participant VM as Workload VM/Pod
    participant AZ as Azure DNS 168.63.129.16
    participant Z as Private DNS zone<br/>privatelink.* (linked hub+spokes)
    participant PE as Private endpoint 10.1.17.x / 10.2.1.x
    VM->>AZ: query kv-....vaultcore.azure.net
    AZ->>Z: CNAME to privatelink.vaultcore.azure.net, zone lookup
    Z-->>VM: A record = private endpoint IP
    VM->>PE: TLS 443 to private IP (NSG + UDR apply)
    Note over VM,PE: Public network access on the PaaS resource is disabled,<br/>so a public-IP answer would fail closed, not leak traffic.
```

- VNets use Azure-provided DNS; the three `privatelink.*` zones are linked
  to hub and both spokes, so resolution is identical everywhere.
- On-premises clients resolve privatelink names by conditional forwarding
  to the Private DNS Resolver **inbound** endpoint in the hub.
- Azure clients resolve `corp.example` through the resolver **outbound**
  endpoint and forwarding ruleset to on-premises DNS (`192.168.1.10`).
- Firewall DNS proxy is enabled in the policy so FQDN rules and client
  resolution can be correlated in logs when clients are pointed at the
  firewall; it is not forced on VNets in this lab.

## Segmentation model

| Layer | Control | Where |
|---|---|---|
| VNet | Hub-and-spoke, no spoke-spoke peering | `modules/hub`, `modules/spokes`, `modules/peering` |
| Subnet | NSG deny-by-default, explicit allows, ASGs by role | `modules/nsg` |
| Routing | UDR forced tunneling, BGP propagation off on spoke tables | `modules/udr` |
| Egress/east-west | Firewall network + FQDN rules, IDPS Deny, threat-intel Deny | `modules/firewall` |
| PaaS data plane | Private endpoints, public access disabled, Private DNS | `modules/private-dns` |
| Admin | Bastion only, no public IPs on workloads | `modules/hub`, NSG rules |
| Pod (AKS) | Kubernetes NetworkPolicies inside the cluster | Companion repo `kubernetes-security-lab` |

Micro-segmentation note: NSGs segment subnets; they cannot see pod-to-pod
traffic inside `snet-aks`. That layer belongs to AKS NetworkPolicies (and,
in the companion `aks-secure-baseline`, Azure CNI + policy). Defense in
depth means both, not either/or.

## Firewall policy notes

- **Premium SKU** because IDPS (signature inspection, Deny mode) and TLS
  inspection are Premium-only. Standard would be cheaper and is the right
  call if IDPS is not required — that trade-off is priced in the README.
- **TLS inspection is not enabled in code.** It needs a CA certificate in
  Key Vault, client trust distribution to every workload, and an explicit
  privacy/compliance decision about decrypting egress. The policy is
  Premium-ready; enabling it is a deployment decision, not a lab default.
  Checkov `CKV_AZURE_121` is skipped inline with this justification.
- **Threat intelligence: Deny** on both policy and firewall.
- **Flow logs:** NSG flow logs (v2) + Traffic Analytics to Log Analytics
  are fully wired but variable-gated (`enable_flow_logs`) because they
  need a pre-existing Network Watcher and storage account and add cost.
  Firewall diagnostic logs to Log Analytics are always on in code.
