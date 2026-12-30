"""Design tests for azure-secure-network-lab.

These tests parse the actual Terraform and docs in this repo (stdlib only,
no dependencies) and verify the network design invariants:

- CIDR math: no overlaps, subnets inside their VNet, Azure minimum sizes
  for the named service subnets, 5 reserved addresses per subnet.
- NSG sanity: no allow-any inbound, SSH/RDP only from AzureBastionSubnet,
  explicit deny-by-default at priority 4096 in every NSG.
- UDR coverage: every workload/data/hub-service subnet is forced through
  the firewall, including a default route per route table.
- Private connectivity, peering flags, firewall policy, and honest docs.

Run: python3 -m unittest discover -s tests -v
"""

import ipaddress
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
INFRA = ROOT / "infra"


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def tf_files():
    return sorted(INFRA.rglob("*.tf"))


def all_tf():
    return "\n".join(p.read_text(encoding="utf-8") for p in tf_files())


def resource_blocks(text, resource_type):
    """Yield (label, body) for each resource block of the given type."""
    pattern = re.compile(
        r'resource\s+"' + re.escape(resource_type) + r'"\s+"([^"]+)"\s*\{'
    )
    for match in pattern.finditer(text):
        depth = 1
        i = match.end()
        while i < len(text) and depth:
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
            i += 1
        yield match.group(1), text[match.end():i - 1]


def attr(body, name):
    match = re.search(r"(?m)^\s*" + re.escape(name) + r'\s*=\s*"([^"]*)"', body)
    return match.group(1) if match else None


def cidr_list(body, name):
    match = re.search(re.escape(name) + r"\s*=\s*\[([^\]]*)\]", body)
    if not match:
        return []
    return re.findall(r'"(\d+\.\d+\.\d+\.\d+/\d+)"', match.group(1))


def collect_subnets():
    """Map subnet name -> (network, parent vnet label)."""
    subnets = {}
    for path in tf_files():
        text = path.read_text(encoding="utf-8")
        for _label, body in resource_blocks(text, "azurerm_subnet"):
            name = attr(body, "name")
            prefixes = cidr_list(body, "address_prefixes")
            vnet_ref = re.search(
                r"virtual_network_name\s*=\s*azurerm_virtual_network\.(\w+)\.name",
                body,
            )
            assert name and prefixes and vnet_ref, f"unparsable subnet in {path}"
            subnets[name] = (
                ipaddress.ip_network(prefixes[0]),
                vnet_ref.group(1),
            )
    return subnets


def collect_vnets():
    vnets = {}
    for path in tf_files():
        text = path.read_text(encoding="utf-8")
        for label, body in resource_blocks(text, "azurerm_virtual_network"):
            spaces = cidr_list(body, "address_space")
            assert spaces, f"VNet {label} has no address_space"
            vnets[label] = ipaddress.ip_network(spaces[0])
    return vnets


EXPECTED_SUBNETS = {
    "AzureFirewallSubnet": "10.0.1.0/26",
    "GatewaySubnet": "10.0.2.0/27",
    "AzureBastionSubnet": "10.0.3.0/26",
    "snet-shared-services": "10.0.4.0/24",
    "snet-dns-resolver-inbound": "10.0.5.0/28",
    "snet-dns-resolver-outbound": "10.0.5.16/28",
    "snet-mgmt": "10.0.6.0/24",
    "snet-aks": "10.1.0.0/20",
    "snet-app": "10.1.16.0/24",
    "snet-pe-workload": "10.1.17.0/24",
    "snet-db-delegated": "10.2.0.0/24",
    "snet-pe-data": "10.2.1.0/24",
}

# Azure minimum subnet sizes (largest allowed prefix length) for the named
# service subnets.
AZURE_MINIMUMS = {
    "AzureFirewallSubnet": 26,
    "GatewaySubnet": 27,
    "AzureBastionSubnet": 26,
    "snet-dns-resolver-inbound": 28,
    "snet-dns-resolver-outbound": 28,
}


class TestCidrPlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.subnets = collect_subnets()
        cls.vnets = collect_vnets()

    def test_expected_subnets_present_with_expected_cidrs(self):
        self.assertEqual(set(EXPECTED_SUBNETS), set(self.subnets))
        for name, cidr in EXPECTED_SUBNETS.items():
            self.assertEqual(
                ipaddress.ip_network(cidr), self.subnets[name][0], name
            )

    def test_vnet_ranges(self):
        self.assertEqual(
            {
                "hub": ipaddress.ip_network("10.0.0.0/16"),
                "workload": ipaddress.ip_network("10.1.0.0/16"),
                "data": ipaddress.ip_network("10.2.0.0/16"),
            },
            self.vnets,
        )

    def test_all_ranges_are_rfc1918(self):
        for name, network in list(self.vnets.items()) + [
            (n, s[0]) for n, s in self.subnets.items()
        ]:
            self.assertTrue(network.is_private, f"{name} {network} not RFC1918")

    def test_no_vnet_overlaps(self):
        networks = list(self.vnets.values())
        for i, a in enumerate(networks):
            for b in networks[i + 1:]:
                self.assertFalse(a.overlaps(b), f"{a} overlaps {b}")

    def test_no_subnet_overlaps(self):
        items = [(n, s[0]) for n, s in self.subnets.items()]
        for i, (name_a, a) in enumerate(items):
            for name_b, b in items[i + 1:]:
                self.assertFalse(
                    a.overlaps(b), f"{name_a} {a} overlaps {name_b} {b}"
                )

    def test_subnets_inside_parent_vnet(self):
        for name, (network, vnet_label) in self.subnets.items():
            self.assertTrue(
                network.subnet_of(self.vnets[vnet_label]),
                f"{name} {network} not inside {vnet_label} {self.vnets[vnet_label]}",
            )

    def test_azure_minimum_subnet_sizes(self):
        for name, max_prefix in AZURE_MINIMUMS.items():
            network = self.subnets[name][0]
            self.assertLessEqual(
                network.prefixlen,
                max_prefix,
                f"{name} {network} smaller than Azure minimum /{max_prefix}",
            )

    def test_azure_reserved_addresses(self):
        # Azure reserves 5 addresses per subnet: network, .1 gateway,
        # .2/.3 DNS mapping, broadcast. First usable host is network + 4.
        for name, (network, _vnet) in self.subnets.items():
            usable = network.num_addresses - 5
            self.assertGreater(usable, 0, name)
            first_usable = network.network_address + 4
            self.assertIn(first_usable, network, name)
            self.assertNotEqual(first_usable, network.broadcast_address, name)

    def test_aks_subnet_sized_for_azure_cni_growth(self):
        aks = self.subnets["snet-aks"][0]
        self.assertLessEqual(aks.prefixlen, 20)
        self.assertGreaterEqual(aks.num_addresses - 5, 4000)

    def test_onprem_range_does_not_overlap_azure(self):
        variables = read("infra/variables.tf")
        match = re.search(r'onprem_address_space.*?default\s*=\s*\["([^"]+)"\]',
                          variables, re.S)
        self.assertIsNotNone(match)
        onprem = ipaddress.ip_network(match.group(1))
        self.assertEqual(onprem, ipaddress.ip_network("192.168.0.0/16"))
        for vnet in self.vnets.values():
            self.assertFalse(onprem.overlaps(vnet))

    def test_ip_plan_documented_in_architecture_doc(self):
        doc = read("docs/architecture.md")
        for name, cidr in EXPECTED_SUBNETS.items():
            self.assertIn(cidr, doc, f"{name} {cidr} missing from IP plan doc")
        self.assertIn("192.168.0.0/16", doc)


class TestNsgRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = []
        for path in tf_files():
            text = path.read_text(encoding="utf-8")
            for _label, body in resource_blocks(
                text, "azurerm_network_security_rule"
            ):
                cls.rules.append({
                    "name": attr(body, "name"),
                    "priority": int(re.search(r"priority\s*=\s*(\d+)", body).group(1)),
                    "direction": attr(body, "direction"),
                    "access": attr(body, "access"),
                    "protocol": attr(body, "protocol"),
                    "source_prefix": attr(body, "source_address_prefix"),
                    "dest_port": attr(body, "destination_port_range"),
                    "nsg": re.search(
                        r"network_security_group_name\s*=\s*"
                        r"azurerm_network_security_group\.(\w+)\.name", body
                    ).group(1),
                    "body": body,
                })

    def test_rules_were_parsed(self):
        self.assertGreaterEqual(len(self.rules), 40)

    def test_no_allow_any_inbound(self):
        for rule in self.rules:
            if rule["direction"] == "Inbound" and rule["access"] == "Allow":
                self.assertNotIn(
                    rule["source_prefix"],
                    ("*", "0.0.0.0/0", "Internet"),
                    f"{rule['nsg']}/{rule['name']} allows inbound from anywhere",
                )
                self.assertNotEqual(
                    rule["dest_port"], "*",
                    f"{rule['nsg']}/{rule['name']} allows all inbound ports",
                )

    def test_admin_ports_only_from_bastion_subnet(self):
        for rule in self.rules:
            if (
                rule["direction"] == "Inbound"
                and rule["access"] == "Allow"
                and rule["dest_port"] in ("22", "3389")
            ):
                self.assertEqual(
                    rule["source_prefix"], "10.0.3.0/26",
                    f"{rule['nsg']}/{rule['name']} admin port not Bastion-only",
                )

    def test_every_nsg_denies_by_default(self):
        nsgs = {r["nsg"] for r in self.rules}
        self.assertEqual(
            nsgs,
            {"shared", "mgmt", "aks", "app", "pe_workload", "db", "pe_data"},
        )
        for nsg in nsgs:
            for direction in ("Inbound", "Outbound"):
                denies = [
                    r for r in self.rules
                    if r["nsg"] == nsg
                    and r["direction"] == direction
                    and r["access"] == "Deny"
                    and r["priority"] == 4096
                ]
                self.assertEqual(
                    len(denies), 1,
                    f"{nsg} missing explicit DenyAll{direction} at 4096",
                )

    def test_priorities_unique_per_nsg_and_direction(self):
        seen = set()
        for rule in self.rules:
            key = (rule["nsg"], rule["direction"], rule["priority"])
            self.assertNotIn(key, seen, f"duplicate priority {key}")
            seen.add(key)

    def test_asgs_exist_and_are_used(self):
        text = all_tf()
        for asg in ("app", "aks", "data", "mgmt", "shared"):
            self.assertIn(f'resource "azurerm_application_security_group" "{asg}"', text)
        self.assertIn("destination_application_security_group_ids", text)
        self.assertIn("source_application_security_group_ids", text)

    def test_flow_logs_wired_but_gated(self):
        text = read("infra/modules/nsg/main.tf")
        self.assertIn("azurerm_network_watcher_flow_log", text)
        self.assertIn("traffic_analytics", text)
        self.assertIn("var.enable_flow_logs", text)


class TestUdrCoverage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.udr = read("infra/modules/udr/main.tf")

    def test_every_non_service_subnet_has_route_table(self):
        # Subnets that must be forced through the firewall.
        required = [
            "snet-aks", "snet-app", "snet-pe-workload",
            "snet-db-delegated", "snet-pe-data",
            "snet-shared-services", "snet-mgmt",
        ]
        for subnet in required:
            self.assertIn(f'"{subnet}"', self.udr, f"{subnet} has no UDR table")
        # Service subnets must NOT be routed through the firewall.
        for subnet in ("AzureFirewallSubnet", "GatewaySubnet",
                       "AzureBastionSubnet"):
            self.assertNotIn(f'subnets = ["{subnet}"', self.udr)

    def test_default_and_cross_spoke_routes_via_firewall(self):
        for prefix in ("0.0.0.0/0", "10.1.0.0/16", "10.2.0.0/16",
                       "192.168.0.0/16"):
            self.assertIn(f'"{prefix}"', self.udr, f"missing route {prefix}")
        self.assertIn('next_hop_type          = "VirtualAppliance"', self.udr)
        self.assertIn("next_hop_in_ip_address = var.firewall_private_ip", self.udr)

    def test_bgp_propagation_disabled_on_route_tables(self):
        self.assertIn("bgp_route_propagation_enabled = false", self.udr)


class TestFirewallAndPeering(unittest.TestCase):
    def test_firewall_premium_idps_and_threat_intel_deny(self):
        text = read("infra/modules/firewall/main.tf")
        self.assertIn('sku_tier            = "Premium"', text)
        self.assertIn('threat_intelligence_mode = "Deny"', text)
        self.assertIn('threat_intel_mode   = "Deny"', text)
        self.assertRegex(text, r"intrusion_detection\s*\{\s*mode = \"Deny\"")

    def test_fqdn_egress_allowlist(self):
        text = read("infra/modules/firewall/main.tf")
        self.assertIn("application_rule_collection", text)
        self.assertIn("destination_fqdns = var.allowed_egress_fqdns", text)
        variables = read("infra/variables.tf")
        self.assertIn("allowed_egress_fqdns", variables)

    def test_peering_flags(self):
        text = read("infra/modules/peering/main.tf")
        self.assertIn("allow_gateway_transit        = true", text)
        self.assertIn("allow_forwarded_traffic      = true", text)
        self.assertIn("use_remote_gateways = var.enable_vpn_gateway", text)

    def test_vpn_design_ikev2_bgp_and_gated(self):
        text = read("infra/modules/peering/main.tf")
        self.assertIn('connection_protocol = "IKEv2"', text)
        self.assertIn("bgp_enabled", text)
        self.assertIn("count = var.enable_vpn_gateway ? 1 : 0", text)
        # Shared key must come from the sensitive variable, never a literal.
        self.assertIn("shared_key                 = var.vpn_shared_key", text)


class TestPrivateConnectivity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read("infra/modules/private-dns/main.tf")

    def test_public_network_access_disabled_on_paas(self):
        count = len(re.findall(r"public_network_access_enabled\s*=\s*false", self.text))
        self.assertGreaterEqual(count, 3)  # Key Vault, Storage, SQL

    def test_private_endpoints_and_dns_zones(self):
        self.assertEqual(self.text.count('resource "azurerm_private_endpoint"'), 3)
        for zone in ("privatelink.vaultcore.azure.net",
                     "privatelink.blob.core.windows.net",
                     "privatelink.database.windows.net"):
            self.assertIn(zone, self.text)
        self.assertIn("private_dns_zone_group", self.text)

    def test_dns_resolver_inbound_outbound_and_forwarding(self):
        self.assertIn("azurerm_private_dns_resolver_inbound_endpoint", self.text)
        self.assertIn("azurerm_private_dns_resolver_outbound_endpoint", self.text)
        self.assertIn("azurerm_private_dns_resolver_forwarding_rule", self.text)

    def test_private_endpoint_subnet_nsg_policies(self):
        spokes = read("infra/modules/spokes/main.tf")
        self.assertEqual(
            spokes.count('private_endpoint_network_policies = "NetworkSecurityGroupEnabled"'),
            2,
        )

    def test_no_public_ips_on_workloads(self):
        # Public IPs exist only for Bastion, Firewall, and the gated VPN
        # gateway. No NICs/VMs are defined in this network lab at all.
        text = all_tf()
        labels = [label for label, _ in resource_blocks(text, "azurerm_public_ip")]
        self.assertEqual(sorted(labels), ["bastion", "firewall", "vpn_gateway"])
        self.assertNotIn('resource "azurerm_network_interface"', text)
        self.assertNotIn('resource "azurerm_linux_virtual_machine"', text)
        self.assertNotIn('resource "azurerm_windows_virtual_machine"', text)


class TestRepoHygieneAndDocs(unittest.TestCase):
    def test_provider_pinned_and_backend_example(self):
        providers = read("infra/providers.tf")
        self.assertIn('"~> 4.0"', providers)
        self.assertIn("hashicorp/azurerm", providers)
        backend = read("infra/backend.tf.example")
        self.assertIn('backend "azurerm"', backend)

    def test_gitignore_covers_state_and_tfvars(self):
        gitignore = read(".gitignore")
        for entry in ("*.tfstate", "*.tfvars", ".terraform/"):
            self.assertIn(entry, gitignore)
        self.assertIn("!terraform.tfvars.example", gitignore)

    def test_no_secrets_or_private_contact_details(self):
        combined = all_tf() + read("infra/terraform.tfvars.example")
        self.assertNotRegex(combined, r'shared_key\s*=\s*"[^"]+"')
        self.assertNotRegex(combined, r'password\s*=\s*"[^"]+"')
        self.assertNotRegex(combined, r"[\w.+-]+@[\w-]+\.[\w.]+")
        # Example on-prem gateway must be a documentation address.
        self.assertIn("203.0.113.10", read("infra/terraform.tfvars.example"))

    def test_readme_author_line_and_honest_status(self):
        readme = read("README.md")
        self.assertIn(
            "Gil Silva, Cloud Security Engineer, Cybersecurity Consultant and Author",
            readme,
        )
        self.assertIn("Network Engineering certification (Montgomery College)", readme)
        self.assertIn("not deployed", readme)
        self.assertIn("aks-secure-baseline", readme)
        self.assertIn("Bicep", readme)
        self.assertNotIn("former Microsoft", readme)

    def test_docs_and_diagrams_exist(self):
        architecture = read("docs/architecture.md")
        self.assertGreaterEqual(architecture.count("```mermaid"), 4)
        for doc in ("docs/hybrid-connectivity.md",
                    "docs/ddos-waf-decisions.md",
                    "docs/troubleshooting-runbook.md"):
            self.assertTrue((ROOT / doc).exists(), doc)
        runbook = read("docs/troubleshooting-runbook.md")
        for topic in ("Effective routes", "Network Watcher", "AZFWNetworkRule",
                      "Asymmetric routing", "Missing UDR",
                      "DNS returns the public IP", "gateway transit"):
            self.assertIn(topic, runbook)

    def test_ci_workflow(self):
        workflow = read(".github/workflows/validate.yml")
        for needle in ("terraform fmt -check", "init -backend=false",
                       "terraform validate", "checkov", "unittest"):
            self.assertIn(needle, workflow)
        self.assertNotIn("soft_fail", workflow)
        self.assertNotIn("soft-fail: true", workflow)


if __name__ == "__main__":
    unittest.main()
