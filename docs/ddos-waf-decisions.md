# DDoS and WAF placement decisions

## DDoS Protection

Azure includes **Basic** DDoS protection on every VNet at no extra cost:
always-on volumetric mitigation at the platform edge, no configuration, no
telemetry. **Network Protection** (the paid plan) adds adaptive tuning,
attack analytics/alerts, cost-protection guarantees, and WAF discounting —
at a large fixed monthly cost per plan.

Decision in this lab:

- The DDoS Network Protection plan and VNet attachments are in code but
  variable-gated off (`enable_ddos_protection`, default `false`).
- Rationale: the lab has exactly two public IPs (Firewall, Bastion) and no
  public workload. Paying a large fixed plan cost to protect a
  not-deployed design would be dishonest budgeting. Checkov `CKV_AZURE_182`
  is skipped inline on each VNet with this justification.
- When to turn it on: before any production workload with a public entry
  point goes live behind the WAF, attach the plan to the hub VNet (and
  spokes if they ever get public IPs — they should not). One plan can
  cover many VNets in a subscription, so the cost decision is per-estate,
  not per-VNet.
- IP Protection (per-public-IP) is the middle option if only the WAF/
  firewall IPs need the enhanced telemetry.

## WAF placement

Two sane placements for north-south HTTP(S):

| Option | Placement | Strengths | Trade-offs |
|---|---|---|---|
| Application Gateway + WAF v2 | Hub `snet-shared-services 10.0.4.0/24` | Regional, TLS termination near workloads, private backend pools to spokes, integrates with hub routing/firewall | Regional only; gateway is billable; needs its own subnet sizing and NSG care |
| Azure Front Door + WAF | Global edge, outside the VNet | Global anycast, caching, DDoS absorption at edge, managed rules | Traffic enters Azure globally then to origin; origin must be locked to Front Door (Private Link origin or header/IP allow-list) or the WAF can be bypassed |

Decision in this lab:

- The WAF **policy** is in code (OWASP 3.2 + Bot Manager 1.0, Prevention
  mode) but variable-gated (`enable_waf_policy`), because either gateway
  is billable and out of lab scope.
- Recommended default for a single-region deployment: Application Gateway
  in the hub shared-services subnet, backends in the workload spoke over
  peering, NSG `AllowHttpsFromSharedServices` already permits exactly that
  path. Choose Front Door when multi-region/global users justify it, and
  use Private Link origin so the app tier is never directly reachable.
- Never both by accident, and never a WAF that can be bypassed by hitting
  the origin directly: the origin accepts traffic only from the WAF path.
  That is why no NSG in this repo allows inbound 443 from the internet.
