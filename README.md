# SOC Mini-Lab

*A self-built detection lab: two attack scenarios, two detection layers, end-to-end.*

## Overview

This project is a home-built Security Operations Center (SOC) lab, built to demonstrate practical detection engineering skills: standing up a monitoring stack, generating real attack traffic, building detection rules, mapping findings to an industry framework, and documenting incidents the way an analyst would triage them for a team.

Two distinct attack scenarios are covered, deliberately chosen to demonstrate different detection layers rather than repeat the same skill twice:

- **Network reconnaissance (port scanning)** — caught by network-layer IDS
- **Credential attack (SSH brute force)** — invisible to network IDS, caught instead by host-based authentication log monitoring

Together they demonstrate a defense-in-depth principle directly, rather than just asserting it: **no single detection layer catches every attack class.**

## Environment

| Component | Details |
|---|---|
| Host | WSL2 Ubuntu ("book16") on Windows, with Docker Desktop |
| SIEM stack | Elasticsearch + Kibana 8.15.0 (Docker containers) |
| Network IDS | Suricata 8.0.3, custom ruleset ([aleksibovellan/nmap](https://github.com/aleksibovellan/opnsense-suricata-nmaps)) + Emerging Threats Open baseline |
| Log shipping | Filebeat 8.15.0 (Suricata eve.json, Linux auth.log via system module), Winlogbeat 8.15.0 (Windows/Sysmon) |
| Attack tooling | nmap (SYN scan), Hydra (SSH dictionary attack) |

## Scenario 1: Network Reconnaissance (Port Scan)

| | |
|---|---|
| **Attack** | `nmap -sS` SYN scan, ~1000 ports, against `scanme.nmap.org` (Nmap's authorized public test target) |
| **Detection** | Suricata custom signature `3400002` (`POSSBL PORT SCAN NMAP -sS`) — network-layer, fires per probe |
| **Correlation** | Kibana Index Threshold rule: >20 alerts / 5 min from one source — turns per-packet noise into a single actionable alert |
| **MITRE ATT&CK** | [T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/) (Discovery tactic) |
| **Verified evidence** | 285 alerts, 261 distinct ports scanned in ~3.5 minutes; zero follow-on activity confirmed for ~4.5 hours after |
| **Deliverables** | Kibana dashboard (4 panels), [`Alert_Triage_Walkthrough.docx`](docs/Alert_Triage_Walkthrough.docx) |

## Scenario 2: Credential Attack (SSH Brute Force)

| | |
|---|---|
| **Attack** | Hydra dictionary attack, 8 passwords against a dedicated low-privilege test account (`soclab_test`) over SSH |
| **Detection** | Linux `auth.log` via Filebeat's system module — host-based, not network-based |
| **Correlation** | Kibana Index Threshold rule: >5 failed logins / 5 min from one source |
| **MITRE ATT&CK** | [T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/), under [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) (Credential Access tactic) |
| **Verified evidence** | 21 true failed logins across 3 runs (7 per run, matching expected exactly), 3 successful compromises, correlation rule confirmed Active via live re-run |
| **Key finding** | Suricata generated **zero alerts** for this attack — SSH traffic is encrypted, so network IDS cannot see authentication outcomes inside it. Detection required host-log monitoring instead. |
| **Deliverables** | Kibana dashboard (4 panels, including a documented data-integrity note), [`Brute_Force_Alert_Triage_Walkthrough.docx`](docs/Brute_Force_Alert_Triage_Walkthrough.docx) |

## Skills Demonstrated

- Standing up and operating a full Elastic SIEM stack (Elasticsearch, Kibana, Filebeat, Winlogbeat) from scratch, including recovering it from real infrastructure failures
- Writing and tuning Suricata IDS signatures and validating them against live, self-generated attack traffic
- Building Kibana correlation rules (Index Threshold) that turn raw alert volume into actionable, threshold-based detections — with thresholds justified from real observed attack volume, not guessed
- Enabling and configuring host-based log collection (Filebeat system module) as a second, independent detection layer
- Mapping observed technical activity to MITRE ATT&CK, at the correct tactic and (sub-)technique level, with the reasoning behind the mapping documented — not just the ID looked up
- Root-cause troubleshooting of a multi-layer detection pipeline under real infrastructure failures: WSL2 network instability, Docker container crashes, misconfigured ingest pipelines, and a network interface silently renumbering mid-project
- Disciplined verification habits: catching a malformed Elasticsearch query that silently returned a false negative, reconciling every unexplained data point rather than assuming an explanation, and treating an alert's absence as inconclusive rather than a clean negative result
- Writing incident documentation in analyst-triage format — raw detection, correlation, enrichment, MITRE mapping, verdict, and an explicit statement of what a real analyst would still need to verify beyond the privileged context available in a lab setting

## Notable Infrastructure Incidents (and why they're included)

This lab ran on WSL2 with Docker Desktop, which surfaced several realistic operational problems along the way. Rather than omitting them, they're documented as part of the deliverables — diagnosing a broken detection pipeline is itself a core SOC skill, and these incidents demonstrate it directly:

- **Elasticsearch connectivity silently failing** for an extended period because Filebeat was pointed at an unstable WSL2 gateway IP instead of `localhost` — diagnosed by comparing manual connectivity tests against Filebeat's actual configured output target.
- **A WSL2 restart causing the network adapter to be renamed** rather than reused, leaving Suricata configured to monitor a dead interface — it ran without error but silently captured zero packets. Diagnosed by cross-referencing live interface state against Suricata's configuration file.
- **Docker containers (Elasticsearch, Kibana) going down** after WSL2 restarts, requiring a standing "check `docker ps -a` before assuming a data-layer problem" habit.
- **A malformed Elasticsearch field-name query** (`event_type` instead of the correct nested `suricata.eve.event_type`) that returned a silent zero-result false negative — caught and corrected before it could produce a wrong conclusion in a written report.
- **Duplicate log ingestion**, discovered while building the brute-force dashboard: Filebeat shipped the same auth.log events twice across a process restart. Confirmed via matching timestamps with two different `agent.ephemeral_id` values, and documented transparently on the dashboard rather than silently filtered out.

## IP Address Instability — Full Inventory

The lab host's network identity changed repeatedly throughout this project — **7 distinct IP addresses** observed across the project's lifetime, all from the same physical machine.

| IP Address | Context |
|---|---|
| `172.21.130.232` | Early WSL2 mirrored-networking phase, portscan scenario (~Aug 9–11) |
| `10.196.40.71` | Confirmed working at the start of the Aug 11 troubleshooting session |
| `172.21.128.1` | WSL2 mirrored-mode gateway address — found unreachable (100% packet loss); root cause of the Filebeat/Elasticsearch connectivity failure |
| `192.168.2.111` | Observed across multiple sessions, Aug 12–17; used as an SSH brute-force attack source |
| `192.168.2.112` | Observed across multiple sessions, Aug 12–14; used as the primary portscan attack source and an SSH brute-force attack source |
| `192.168.2.114` | Observed Aug 14; used as an SSH brute-force attack source; also present during the network-interface renumbering incident (`eth0` → `eth4`) |
| `192.168.2.147` | Observed in dashboard telemetry, Aug 16 |

**Root cause:** short Wi-Fi DHCP lease renewals on the host, combined with WSL2 mirrored-networking mode not always reusing the same virtual interface name (or address) across a lease renewal or a WSL restart. Recognizing that an environment's own instability is a persistent variable — and building a habit of checking current network state before trusting any "no data" result — is documented here as a demonstrated skill, not just a list of inconveniences worked around.

## Document Index

| File | Description |
|---|---|
| [`docs/Alert_Triage_Walkthrough.docx`](docs/Alert_Triage_Walkthrough.docx) | Full analyst-style triage of the port-scan detection, including MITRE T1046 mapping and verified follow-on-activity check |
| [`docs/Brute_Force_Alert_Triage_Walkthrough.docx`](docs/Brute_Force_Alert_Triage_Walkthrough.docx) | Full analyst-style triage of the SSH brute-force detection, including MITRE T1110.001 mapping and the network-IDS detection-gap finding |
| Kibana dashboard — portscan (in-app) | Portscan detection overview — 4 panels: alert volume over time, top source IPs, signature breakdown, distinct ports scanned |
| Kibana dashboard — brute force (in-app) | Failed-login overview — 4 panels: failed logins over time, top source IPs, login outcome breakdown, data-integrity note |# soc-mini-lab
