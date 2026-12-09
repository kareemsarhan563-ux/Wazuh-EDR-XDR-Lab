# Wazuh EDR/XDR Lab — SSH Brute-Force Detection & Automated Response

A hands-on home lab built to practice detecting and responding to a real attack using **Wazuh** (open-source SIEM/EDR/XDR), mapped to the **MITRE ATT&CK** framework. The lab simulates an SSH brute-force attack against a monitored Linux host and shows Wazuh detecting it, correlating the events, and automatically blocking the attacker's IP.

## Objective

Go beyond basic monitoring and practice a full detection → correlation → automated response cycle, the core workflow of a SOC/EDR analyst.

## Architecture

| Component | Role | OS | Specs |
|---|---|---|---|
| **wazuh-server** | Wazuh Manager + Indexer + Dashboard (all-in-one) | Ubuntu Server 26.04.1 LTS | 4 vCPU, 6 GB RAM, 60 GB disk |
| **kali-agent** | Monitored endpoint (Wazuh Agent installed) | Kali Linux 2026.1 | — |
| Attacker host | Simulated external attacker (Hydra), run from the wazuh-server host (`192.168.80.129`, not a registered agent) | Ubuntu Server 26.04.1 LTS | — |

Network: VMware Workstation NAT, subnet `192.168.80.0/24`

- wazuh-server: `192.168.80.129`
- kali-agent: `192.168.80.128`

## What Was Built

1. **Wazuh Manager installation** (indexer + manager + dashboard) — all-in-one deployment
2. **Agent deployment** on Kali Linux, registered and reporting to the manager
3. **Attack simulation**: SSH brute-force attack using **Hydra**, targeting the agent's SSH service
4. **Detection & correlation**: Wazuh rules detected repeated failed logins and correlated them into a high-severity alert, automatically mapped to MITRE ATT&CK
5. **Automated response**: configured Active Response (`firewall-drop`) to automatically block the attacking IP via `iptables` once the correlation rule fires

## Attack Simulation

```bash
# Password list used for the brute-force attempt
cat > passwords.txt << 'EOF'
123456
password
admin
toor
kali123
qwerty
letmein
kali
EOF

# SSH brute-force against the monitored host
hydra -l kali -P passwords.txt ssh://192.168.80.128 -t 1
```

![SSH brute-force events in Wazuh](images/3-bruteforce-events.png)

Wazuh captured the full sequence: repeated `sshd: authentication failed` events, followed by the successful login — the classic brute-force pattern.

## Detection: MITRE ATT&CK Mapping

Wazuh didn't just log the failed logins — it automatically correlated them and mapped the activity to a known attack technique:

| Field | Value |
|---|---|
| Rule ID | `2502` |
| Description | *"User missed the password more than one time"* |
| Rule level | `10` (high severity) |
| MITRE Technique | **T1110 — Brute Force** |
| MITRE Tactic | **Credential Access** |
| Compliance | GDPR, HIPAA, NIST 800-53, PCI DSS |

![MITRE ATT&CK mapping in alert details](images/4-mitre-attck-mapping.png)

This is the key difference between a basic log collector and a real detection engine: the alert is tied directly to an attacker technique, not just a raw log line.

## Custom Detection Rule

In addition to the default Wazuh rules, a custom correlation rule was written to detect the brute-force pattern more precisely:

```xml
<group name="local,sshd,">
  <rule id="100100" level="12" frequency="5" timeframe="60">
    <if_matched_sid>5760</if_matched_sid>
    <same_srcip />
    <description>Custom: SSH brute-force - 5 failed logins from same IP within 60s</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_failures,</group>
  </rule>
</group>
```

This rule triggers when 5 failed SSH logins (rule `5760`) occur from the same source IP within 60 seconds, raising a level 12 alert mapped to MITRE T1110.

![Custom rule triggered](images/7-custom-rule-triggered.png)

## Automated Response (Active Response)

To move from *detection* to *response*, an Active Response rule was added to the manager configuration (`/var/ossec/etc/ossec.conf`):

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>5712,2502</rules_id>
  <timeout>600</timeout>
</active-response>
```

When rule `2502` (or `5712`) fires, Wazuh automatically pushes a `firewall-drop` command to the affected agent, which blocks the attacking IP via `iptables` for 10 minutes — no manual intervention needed.

**Result — attacker IP automatically blocked:**

```
Chain INPUT
pkts bytes target  prot opt in  out  source           destination
  68  4920 DROP    all  --  *   *    192.168.80.129   0.0.0.0/0
```

![Active Response firewall block](images/5-active-response-firewall-block.png)

![Correlation rule fired (2502 / 5758)](images/6-correlation-rule-triggered.png)

A second attack attempt from the same IP failed completely — not because of a wrong password, but because the connection itself was being dropped at the firewall level, proving the automated response was effective.

## Dashboard Overview

![Wazuh dashboard overview](images/1-wazuh-overview.png)

![Registered agent active](images/2-agent-kali-active.png)

## Challenges & Troubleshooting

This lab involved real troubleshooting, not just following a guide:

- **Wazuh manager install failing repeatedly** with `No space left on device`. Root cause: the Vulnerability Detection feature downloads and extracts a large CVE database (~1.8 GB) into `/var/ossec/tmp` during the manager's first startup — the default 28 GB disk wasn't enough. **Fix**: expanded the VM disk to 60 GB and extended the LVM volume (`growpart` + `pvresize` + `lvextend`) without reinstalling the OS.

- **Active Response not triggering on the first attempt.** Wazuh automatically whitelists the IP addresses of its own registered agents from Active Response, to avoid accidentally blocking a monitored host. Since the first attack was launched from the agent's own IP (`127.0.0.1` / self), it was silently exempted. **Fix**: simulated the attack from a separate, non-agent host instead, which is also the more realistic scenario (external attacker vs. monitored endpoint).

- **Correlation rule not firing on a near-threshold attempt.** The brute-force correlation rule requires a minimum number of failed attempts within a time window; an attack that succeeds too quickly (few failed attempts) won't cross that threshold. **Fix**: used a longer password list with sequential (non-parallel) attempts to reliably exceed the detection threshold.

## Recommended Mitigations

Active Response is a safety net, not the only control. In a real environment this attack should also be prevented at the source:

- Disable SSH password authentication and use key-based login
- Enforce strong passwords and account lockout after repeated failures
- Restrict SSH access to trusted source IPs (firewall / VPN)
- Use a rate-limiting tool such as `fail2ban` alongside Wazuh

## Limitations

- Single attack scenario (SSH brute-force) in a small, isolated lab
- The attack was launched from the wazuh-server host (a non-agent IP) rather than a dedicated attacker VM
- Intentionally weak credentials and a short password list were used to make the attack reproducible

## Skills Demonstrated

- Deploying a Wazuh all-in-one server (Linux administration, disk/LVM management)
- Agent deployment and endpoint onboarding
- Attack simulation (SSH brute-force with Hydra)
- Log analysis and alert triage using the Wazuh dashboard
- Understanding and applying the MITRE ATT&CK framework to real alerts
- Writing custom Wazuh correlation rules (XML) mapped to MITRE ATT&CK
- Writing and troubleshooting Active Response (SOAR-style automated remediation)
- Root-cause troubleshooting of infrastructure issues (disk space, firewall whitelisting, detection thresholds)
