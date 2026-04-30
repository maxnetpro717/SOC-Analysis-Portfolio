# Lab 02 — Detecting Anonymizer Infrastructure with Suricata

A home lab investigation demonstrating threat hunting in passive logs to identify VPN/anonymizer traffic that no IDS rule had flagged.

## Summary

While exploring eve.json output on a freshly installed Suricata IDS, I identified suspicious HTTP traffic to an unfamiliar domain. Through passive log analysis, OSINT lookups, and process-of-elimination testing, I traced the traffic to the Browsec VPN browser extension and classified the destination as anonymizer infrastructure.

No alert had fired. The finding came entirely from threat hunting in passive Suricata logs.

## Lab Environment

- Host OS: Windows 11
- VM: Linux Mint 22 (VirtualBox, NAT networking)
- IDS: Suricata 8.0.4 (installed from the official OISF PPA)
- Ruleset: Emerging Threats Open
- Monitored interface: enp0s3
- Browser under test: Google Chrome

## Initial Observation

While tailing /var/log/suricata/eve.json filtered to HTTP events, I noticed repeated GET requests to za8.cacheflow.live:

- URL pattern: /api/test?<random_number>
- Method: GET
- Status: 200
- Response size: 18 bytes
- Protocol: plain HTTP (port 80)
- Auto-generated subdomain pattern (za8.)

Several signals stood out:

1. Plain HTTP rather than HTTPS - unusual for a modern API endpoint
2. Tiny consistent response size - characteristic of beacon/heartbeat traffic
3. Auto-generated subdomain - common in rotating or sharded infrastructure
4. Repetitive timing - 12 events in a short window

Critically, no Suricata alert fired for this traffic. The finding was made by hunting through passive logs.

## Investigation Steps

### 1. Quantify the traffic

    sudo grep "cacheflow.live" /var/log/suricata/eve.json | wc -l

Result: 12 events in the observation window.

### 2. Pull detailed event structure

Used jq to extract relevant fields from the matching events:

    sudo grep "cacheflow.live" /var/log/suricata/eve.json | jq '{time: .timestamp, host: .http.hostname, url: .http.url, method: .http.http_method, status: .http.status, length: .http.length}'

This confirmed the consistent beacon pattern across all events.

![Suricata eve.json showing repeated HTTP beacons to za8.cacheflow.live](images/cacheflow-eve-json-events.png)

### 3. OSINT lookup - VirusTotal

Queried cacheflow.live on VirusTotal. Findings:

- Detection ratio: 0/91 (no vendors flag as malicious)
- Tag: Anonymizers (per alphaMountain.ai categorization)
- Tag: top-1M (high-traffic domain)
- 54+ sibling subdomains following country-code naming (at*, bg*, be*, za*), each resolving to different country-located IPs
- Communicating files include Chrome extension ID omghfjlpggmjjaagoclmmobgdodcjboh - corresponding to Browsec VPN

### 4. Hypothesis formed

The country-coded subdomain infrastructure plus the anonymizer tag indicated a commercial VPN backend. The communicating extension was Browsec VPN, which was confirmed installed on the VM under test.

### 5. Hypothesis testing - process of elimination

- Disabled the Browsec VPN extension in Chrome
- Recorded the latest beacon timestamp before disabling
- Waited 5+ minutes
- Re-checked the latest beacon timestamp

Result: timestamp unchanged - no new beacons after disabling. Hypothesis confirmed.

### 6. Remediation

Uninstalled Browsec VPN. Confirmed no further beacons appeared in eve.json.

## Findings and Classification

| Field | Value |
|-------|-------|
| Domain | cacheflow.live |
| Function | VPN backend (country-distributed endpoints) |
| Operator | Browsec VPN extension |
| Malware status | Not malicious (0/91 on VirusTotal) |
| Category | Anonymizer / VPN |
| Local cause | Browsec VPN browser extension |
| Communication | Plain HTTP heartbeat to country-coded subdomains |

## SOC Relevance

In a corporate SOC, anonymizer/VPN detections like this are commonly escalated even when not malicious, because they:

- Bypass corporate proxy and DLP controls
- Hinder insider threat investigations
- May violate split-tunnel policies in regulated industries
- Tunnel traffic to externally-controlled infrastructure

This investigation demonstrates the workflow for identifying such traffic without relying on alert rules - through passive log analysis and OSINT correlation.

## Lessons Learned

1. Suricata's eve.json is more valuable than fast.log for hunting - most interesting findings come from the structured data, not from alerts that fired.
2. VirusTotal's Relations and Communicating Files sections are often more revealing than the headline detection ratio.
3. Process-of-elimination testing (disable, observe, confirm) is the rigorous standard for root cause analysis.
4. A 0/91 detection ratio does not mean safe - anonymizer and PUP infrastructure regularly sits at 0 detections because it sits in a gray zone rather than being outright malicious.

## Tools Used

- Suricata 8.0.4
- jq (JSON command-line processor)
- VirusTotal (OSINT)
- alphaMountain.ai threat categorization (via VirusTotal tags)

## Next Steps in This Lab

- Add Zeek for behavioral network logging alongside Suricata
- Deploy Wazuh manager for SIEM-style correlation
- Write custom Suricata rules tuned for this environment
- Forward Suricata logs into Wazuh for unified alerting
