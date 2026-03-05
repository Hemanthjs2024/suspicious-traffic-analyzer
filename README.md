# Suspicious Traffic Analyzer

A Python tool that analyzes network traffic (from a Wireshark `.pcap` file or live capture) and detects suspicious patterns like port scans, DoS attacks, and connections to known malicious ports. Generates an HTML report with findings.

> ⚠️ **Only capture and analyze traffic on networks you own or have permission to monitor.**

---

## What it detects

| Detection | How it works |
|---|---|
| **Port Scan** | One IP connecting to 15+ different ports |
| **DoS Attack** | One IP sending 200+ packets |
| **Suspicious Ports** | Traffic to ports like 4444 (Metasploit), 1337, 31337 (backdoors) |
| **ICMP Flood** | Excessive ping packets from one source |

---

## Requirements

```bash
pip install scapy
```

On Windows you also need [Npcap](https://npcap.com/) installed (for live capture).

---

## How to run

```bash
python analyzer.py
```

You'll get two options:
```
What do you want to do?
1. Analyze a .pcap file (from Wireshark)
2. Capture live traffic from my network

Enter 1 or 2:
```

### Option 1 — Analyze a .pcap file
1. Open Wireshark
2. Capture some traffic, then go to **File → Save As** → save as `.pcap`
3. Run the script and enter the file path

### Option 2 — Live capture
- On **Windows**: Run VS Code / terminal as **Administrator**
- On **Linux/Mac**: Run with `sudo python3 analyzer.py`

---

## Sample terminal output

```
====================================================
   Suspicious Traffic Analyzer
   By: Your Name
====================================================

  [*] Reading file: capture.pcap
  [+] Loaded 1542 packets successfully

  [*] Analyzing packets...
  [+] Analysis complete. Found 3 suspicious event(s)

  Quick Summary:
    [HIGH] Possible Port Scan — 192.168.1.45
    [HIGH] Possible DoS Attack — 10.0.0.23
    [HIGH] Suspicious Port — 192.168.1.12

  [+] Report saved → C:\Users\you\traffic_report.html

  Done! Open traffic_report.html in your browser.
====================================================
```

---

## What I learned building this

- How network packets are structured (IP, TCP, UDP, ICMP layers)
- What port scanning looks like at the packet level
- Real attack patterns: DoS, ping floods, backdoor ports
- Using `scapy` to read and parse `.pcap` files
- How to detect anomalies using counters and thresholds
- Object-Oriented Programming — using a class to organize the analyzer

---

## Tech used

- **Python 3**
- **Scapy** — packet parsing and live capture
- `collections.Counter` — for counting IPs and packets efficiently
- HTML/CSS — for the report

---

## Limitations / what I'd improve next

- Add GeoIP lookup to show where suspicious IPs are located
- Pull live threat intelligence from an API (e.g. AbuseIPDB)
- Add DNS analysis (detect DNS tunneling)
- Email alert when high severity events are found
- Support for larger pcap files with streaming instead of loading all at once

---

## ⚠️ Disclaimer

For **educational and authorized use only**. Do not capture traffic on networks you don't own or have explicit permission to monitor.
