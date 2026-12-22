# Cashel — Vendor-Specific Checks

Each finding includes a plain-English remediation recommendation.

| Check | Severity | Vendors |
|---|---|---|
| Any/any permit rules | HIGH | All |
| Every TCP or UDP port open, any to any | CRITICAL (TCP), HIGH (UDP) | Cisco (ASA/FTD) |
| Remote administration (SSH, RDP, VNC, WinRM, SNMP) open to any source | HIGH, or MEDIUM for a specific destination | Cisco (ASA/FTD) |
| Firewall SSH or HTTPS management open to every address | HIGH on untrusted interfaces, otherwise MEDIUM | Cisco (ASA/FTD) |
| Management allowed on a WAN interface | HIGH | Fortinet |
| Cleartext management (Telnet/HTTP) on an interface | CRITICAL on WAN, otherwise HIGH or MEDIUM | Fortinet |
| Missing deny-all rule, per applied ACL on Cisco | HIGH | Cisco (ASA/FTD), Juniper, Palo Alto, pfSense |
| Open ingress to 0.0.0.0/0 | HIGH | AWS, GCP |
| Internet-facing policy missing UTM | HIGH | Fortinet |
| WAN-facing any-source pass rule | HIGH | pfSense |
| Any-application rules | HIGH | Palo Alto |
| Inbound Any rules | HIGH | Azure |
| Default ACCEPT chain policy | HIGH | iptables, nftables |
| Any-any accept rule | HIGH | iptables, nftables |
| Permissive FORWARD chain | HIGH | iptables |
| All-service rules | MEDIUM | Fortinet |
| Default SG with active rules | MEDIUM | AWS |
| Default network in use | MEDIUM | GCP |
| Disabled policies | MEDIUM | Fortinet |
| Insecure services (Telnet/HTTP/FTP) | MEDIUM | Fortinet, Juniper |
| Internet ingress on sensitive ports | MEDIUM | GCP, iptables, nftables |
| Missing description | MEDIUM | GCP, Palo Alto, pfSense |
| Missing logging | MEDIUM | Cisco (ASA/FTD), iptables, Juniper, nftables, Palo Alto |
| No deny-all across zone pairs | MEDIUM | Juniper |
| Overly permissive NSG rules | MEDIUM | Azure |
| Shadowed/duplicate rules | MEDIUM | Cisco (ASA/FTD), Fortinet, Juniper, Palo Alto |
| Telnet management enabled | MEDIUM | Cisco (ASA/FTD), Juniper |
| SNMP community strings | HIGH for default strings on ASA and for FTD, otherwise MEDIUM | Cisco (ASA/FTD), Juniper |
| Rules that use undefined objects | LOW | Cisco (ASA/FTD), Fortinet, Palo Alto |
| Unnamed policies | MEDIUM | Fortinet |
| Unrestricted ICMP permit | MEDIUM | Cisco (ASA/FTD), GCP, iptables, nftables |
| Unrestricted egress | MEDIUM | GCP |
| Wide port range (>100 ports) | MEDIUM | AWS, Azure |

## How rules are read

For Cisco ASA/FTD, Fortinet, and Palo Alto, checks compare real address and port ranges. `any`, `0.0.0.0 0.0.0.0`, an object covering 0.0.0.0/0, and two objects that add up to all of IPv4 are treated the same. A source or destination covering at least half of IPv4, or an IPv6 /3, counts as open.

Inactive or disabled rules are not reported as live exposure. Negated addresses and services are taken into account.

## Incomplete audits

Cashel gives no score when it could not read the whole config. The summary has `"status": "incomplete"`, `"score": null`, and the reasons in `incomplete_reasons`. Causes include a parse error, a capture that stops early, pager breaks such as `<--- More --->`, unreadable access-list lines, and a file with no firewall rules section.

An incomplete audit always fails `cashel gate`. A scheduled audit that is incomplete is recorded as an error and is not saved as the next baseline.

For nftables, audit the text from `nft list ruleset`. The JSON export (`nft -j list ruleset`) is only checked for default policies, so it is marked incomplete and gets no score.
