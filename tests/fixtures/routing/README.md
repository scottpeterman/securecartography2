# Routing-neighbor fixtures

- `internet-rtr_ios.txt` - real capture from the GNS3 lab (IOS 7200).
- `*_SYNTHETIC.txt` - hand-built to match the lab drawing (wan1 IOS, wan2 EOS,
  wan3 vMX). Replace with real captures from the lab; the tests read whatever
  is here.

Lab addressing used by the synthetic files:

| Link                  | A side                 | B side                 |
|-----------------------|------------------------|------------------------|
| internet-rtr - wan1   | Eth1/1 192.168.250.1   | Eth1/0 192.168.250.2   |
| internet-rtr - wan2   | Eth1/2 192.168.250.5   | Ethernet3 .250.6       |
| internet-rtr - wan3   | Eth1/3 192.168.250.13  | ge-0/0/3 .250.14 (real) |
| wan1 - wan2           | Eth1/1 192.168.250.17  | Ethernet4 .250.18      |
| wan3 - spine3-1       | ge-0/0/2 .253.1/30 (real) | .253.2 AS65301, eBGP + LLDP |

Real route-table captures (addressing ground truth; not used by the code,
which reads neighbor tables, not the RIB):

- `wan3_junos_show_route.txt` - parses with `juniper_junos_show_route` (43 routes)
- `spine2-1_eos_show_ip_route.txt` (trimmed) - `arista_eos_show_ip_route`
  returns 0 records on this EOS output
