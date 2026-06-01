# DNS Exfiltration Logger

A DNS query monitor that flags potential data exfiltration by scoring
subdomain length and entropy.

## The Problem

Malware can smuggle stolen data out of a network by encoding it into DNS
queries — DNS is rarely blocked by firewalls, and record types like TXT
carry long strings. The payload rides in long, high-entropy subdomain
labels under a domain the attacker controls.

## Installation & Usage

```bash
pip install scapy
sudo python dns_logger.py --count 50 --output report.jsonl
```
Packet capture requires root, so run with `sudo`.

## Example output

```json
{"query": "mobile.events.data.microsoft.com.", "entropy": 3.452819531114783, "length": 16, "suspicious": false}
{"query": "ZXhmaWx0cmF0ZWRfZGF0YV9jaHVuaw==.tunnel.attacker.com.", "entropy": 4.5041206053780485, "length": 38, "suspicious": true}
```
## How It Flags Suspicious Queries


Flags suspicious when subdomain length > 30; entropy is reported as context. 
Length is the deciding signal: in testing, length separated exfiltration from legitimate traffic while entropy values overlapped.

## Limitations

- Breaks on multi-part TLDs like `co.uk` — the `[:-2]` split assumes two-part domains, so `sub.example.co.uk` would include `example` in the subdomain calculation.
- Only scores subdomains, so bare malicious domains slip through.
- Fixed threshold assumes the deployment network resembles the baseline it was tuned on.

## Future work


- Adaptive threshold that learns each network's normal baseline.
- Multi-signal scoring (allowlist, known-bad domains, query volume).
