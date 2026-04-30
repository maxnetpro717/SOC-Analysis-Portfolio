# Lab 02 — Detecting Anonymizer Infrastructure with Suricata

A home lab investigation demonstrating threat hunting in passive logs to identify VPN/anonymizer traffic that no IDS rule had flagged. The investigation surfaced a multi-domain rotating backend used by a browser-based VPN extension, illustrating the value of pattern-based detection over single-indicator blocklists.

## Summary

While exploring `eve.json` output on a freshly installed Suricata IDS, I identified suspicious HTTP traffic to a series of unfamiliar domains sharing the same beacon pattern. Through passive log analysis, OSINT lookups, and process-of-elimination testing, I traced the traffic to the Browsec VPN browser extension and classified the destinations as commercial anonymizer infrastructure rotating across multiple parent domains.

No alert had fired. The finding came entirely from threat hunting in passive Suricata logs.

## Lab Environment

- Host OS: Windows 11
- VM: Linux Mint 22 (VirtualBox, NAT networking)
- IDS: Suricata 8.0.4 (installed from the official OISF PPA)
- Ruleset: Emerging Threats Open
- Monitored interface: enp0s3
- Browser under test: Google Chrome

## Initial Observation

While tailing `/var/log/suricata/eve.json` filtered to HTTP events, I noticed repeated GET requests to a series of related domains, all sharing the same structural pattern:

- `za8.cacheflow.live`
- `bg3.cachequick.pro`
- `at3.cachequick.live`
- `be24.speedstream.info`
- `ca3.datadistribute.live`

Every request shared the same traits:

- URL pattern: `/api/test?<random_number>`
- Method: GET
- Status: 200
- Response size: ~18 bytes
- Protocol: plain HTTP (port 80)
- Auto-generated subdomains using country codes (`za`, `bg`, `at`, `be`, `ca`)
- Identical Chrome User-Agent across all events

Several signals stood out:

1. Plain HTTP rather than HTTPS — unusual for a modern API endpoint
2. Tiny consistent response size — characteristic of beacon/heartbeat traffic
3. Auto-generated subdomains across multiple parent domains — a rotation pattern
4. Repetitive timing — events appeared in rapid bursts

**Critically, no Suricata alert fired for this traffic.** The finding was made entirely by hunting through passive logs.

![Suricata eve.json showing repeated HTTP beacons to multiple anonymizer domains](images/cacheflow-eve-json-events.png)

## Investigation Steps

### 1. Quantify the traffic

    sudo grep "cacheflow.live" /var/log/suricata/eve.json | wc -l

Result: 12 events for cacheflow.live alone in the observation window. Subsequent inspection revealed similar volumes across the other rotating domains.

### 2. Pull detailed event structure

Used `jq` to extract relevant fields from the matching events:

    sudo grep "cacheflow.live" /var/log/suricata/eve.json | jq '{time: .timestamp, host: .http.hostname, url: .http.url, method: .http.http_method, status: .http.status, length: .http.length}'

This confirmed the consistent beacon pattern across all events and across all related domains.

### 3. OSINT lookup — VirusTotal

Queried `cacheflow.live` on VirusTotal. Findings:

- Detection ratio: 0/91 (no vendors flag as malicious)
- Tag: **Anonymizers** (per alphaMountain.ai categorization)
- Tag: top-1M (high-traffic domain)
- 54+ sibling subdomains following country-code naming, each resolving to different country-located IPs
- Communicating files include Chrome extension ID `omghfjlpggmjjaagoclmmobgdodcjboh` — corresponding to Browsec VPN

The other observed domains (cachequick.pro, cachequick.live, speedstream.info, datadistribute.live) followed the same VirusTotal pattern: 0 malicious detections, anonymizer-related categorization, and country-coded subdomain infrastructure.

### 4. Multi-domain infrastructure observation

The captured traffic showed the same beacon pattern across multiple parent domains. All shared:

- Country-code subdomain naming
- Identical `/api/test?<random_number>` endpoint structure
- Same Chrome User-Agent
- Plain HTTP transport
- Tiny ~18-byte responses

This pattern is consistent with rotating backend infrastructure used by commercial anonymizer services for redundancy and to resist domain-based blocking. From a SOC perspective, it also resembles the domain-rotation techniques used by malicious C2 infrastructure — meaning detection rules that match on the **pattern** (country-coded subdomain + tiny HTTP beacon + `/api/test` endpoint) would be more durable than rules matching specific domains.

### 5. Hypothesis formed

The country-coded subdomain infrastructure across multiple parent domains, combined with the anonymizer tag on VirusTotal, indicated a commercial VPN backend with rotation. The communicating extension was Browsec VPN, confirmed installed on the VM under test.

### 6. Hypothesis testing — process of elimination

- Disabled the Browsec VPN extension in Chrome
- Recorded the latest beacon timestamp before disabling
- Waited 5+ minutes
- Re-checked the latest beacon timestamp

Result: timestamp unchanged across all related domains — no new beacons after disabling. Hypothesis confirmed.

### 7. Remediation

Uninstalled Browsec VPN. Confirmed no further beacons appeared in `eve.json` for any of the observed domains.

## Findings & Classification

| Field | Value |
|-------|-------|
| Primary domain | cacheflow.live |
| Related rotating domains | cachequick.pro, cachequick.live, speedstream.info, datadistribute.live |
| Function | VPN backend with country-distributed endpoints and domain rotation |
| Operator | Browsec VPN extension |
| Malware status | Not malicious (0/91 on VirusTotal across all domains) |
| Category | Anonymizer / VPN |
| Local cause | Browsec VPN browser extension |
| Communication | Plain HTTP heartbeats to country-coded subdomains across rotating parent domains |

## SOC Relevance

In a corporate SOC, anonymizer/VPN detections like this are commonly escalated even when not malicious, because they:

- Bypass corporate proxy and DLP controls
- Hinder insider threat investigations
- May violate split-tunnel policies in regulated industries
- Tunnel traffic to externally-controlled infrastructure

The multi-domain rotation observed here is particularly relevant — single-domain blocklists are insufficient when extensions automatically rotate across multiple backend domains. This investigation also demonstrates the value of passive log analysis: the finding came from `eve.json`, not from any signature-based alert.

## Lessons Learned

1. Suricata's `eve.json` is more valuable than `fast.log` for hunting — most interesting findings come from the structured data, not from alerts that fired.
2. VirusTotal's "Relations" and "Communicating Files" sections are often more revealing than the headline detection ratio.
3. Process-of-elimination testing (disable, observe, confirm) is the rigorous standard for root cause analysis.
4. A 0/91 detection ratio does not mean "safe" — anonymizer and PUP infrastructure regularly sits at 0 detections because it sits in a gray zone rather than being outright malicious.
5. Detection should focus on patterns, not single indicators. Blocking one domain isn't enough when an extension rotates across many — pattern-based rules (regex on URL structure, beacon size, or subdomain naming) are more durable than IP/domain blocklists.

## Tools Used

- Suricata 8.0.4
- jq (JSON command-line processor)
- VirusTotal (OSINT)
- alphaMountain.ai threat categorization (via VirusTotal tags)

## Next Steps in This Lab

- Add Zeek for behavioral network logging alongside Suricata
- Deploy Wazuh manager for SIEM-style correlation
- Write custom Suricata rules tuned for this environment, including pattern-based rules for rotating beacon infrastructure
- Forward Suricata logs into Wazuh for unified alerting
Forward Suricata logs into Wazuh for unified alerting