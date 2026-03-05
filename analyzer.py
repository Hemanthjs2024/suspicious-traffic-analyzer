# ============================================================
# Suspicious Traffic Analyzer
# Author: Your Name
# Date: 2025
#
# What this script does:
#   - Option 1: Read a .pcap file captured by Wireshark
#   - Option 2: Capture live traffic from your network
#   - Analyzes packets and looks for suspicious patterns
#   - Generates an HTML report with findings
#
# How to run:
#   python analyzer.py
#
# Requirements:
#   pip install scapy
# ============================================================

from scapy.all import sniff, rdpcap, IP, TCP, UDP, ICMP
# scapy is a powerful Python library for working with network packets
# IP   = Internet Protocol layer (source/destination IP)
# TCP  = Transmission Control Protocol (most web traffic)
# UDP  = User Datagram Protocol (DNS, streaming, etc.)
# ICMP = Internet Control Message Protocol (ping)

from collections import Counter
# Counter is a special dictionary that counts things
# Example: Counter(["a","b","a"]) → {"a": 2, "b": 1}

import datetime
import os


# ============================================================
# SUSPICIOUS PATTERNS WE'RE LOOKING FOR
#
# These are thresholds — if something happens MORE than
# this number of times, we flag it as suspicious.
# ============================================================

# If one IP sends more than this many packets → possible DoS attack
DOS_THRESHOLD = 200

# If one IP hits more than this many different ports → possible port scan
PORTSCAN_THRESHOLD = 15

# These ports are commonly used by malware and attackers
# If traffic goes to/from these ports, it's worth flagging
SUSPICIOUS_PORTS = {
    4444:  "Metasploit default listener port (common in hacking tools)",
    1337:  "Commonly used by backdoors and malware (leet speak port)",
    6667:  "IRC — old malware used this for botnet command & control",
    31337: "Back Orifice backdoor (classic hacking tool)",
    8888:  "Jupyter Notebook — dangerous if exposed publicly",
    9001:  "Tor relay port — could indicate Tor usage",
    9030:  "Tor directory port",
    1080:  "SOCKS proxy — can be used to hide traffic origin",
    3128:  "Squid proxy — used to bypass firewalls",
    5555:  "Android Debug Bridge (ADB) — dangerous if open",
    12345: "NetBus backdoor (old but still seen in CTFs)",
}

# Known bad/suspicious IP ranges (examples)
# In a real tool you'd pull this from a threat intelligence feed
SUSPICIOUS_IP_PREFIXES = [
    "10.0.0.",     # Private range — suspicious if unexpected external traffic
    "192.168.100." # Unusual subnet
]


# ============================================================
# CLASS: PacketAnalyzer
#
# A class is like a blueprint that bundles related data
# and functions together.
#
# This class:
#   - Stores all the packets we captured/read
#   - Has methods to analyze them for suspicious activity
#   - Keeps track of statistics (who sent what, to where)
# ============================================================

class PacketAnalyzer:

    def __init__(self):
        # These are "instance variables" — data stored in this object

        self.packets = []          # All packets we captured
        self.total_packets = 0     # Total count

        # Counter objects automatically count occurrences
        self.ip_packet_count  = Counter()  # How many packets each IP sent
        self.ip_port_targets  = {}         # Which ports each IP connected to
        self.protocol_count   = Counter()  # TCP vs UDP vs ICMP breakdown
        self.suspicious_events = []        # List of suspicious things we found


    # ──────────────────────────────────────────────
    # METHOD: load_pcap
    # Reads packets from a .pcap file (Wireshark capture)
    # ──────────────────────────────────────────────
    def load_pcap(self, filepath):
        print(f"\n  [*] Reading file: {filepath}")
        try:
            self.packets = rdpcap(filepath)  # rdpcap = "read pcap"
            self.total_packets = len(self.packets)
            print(f"  [+] Loaded {self.total_packets} packets successfully")
            return True
        except FileNotFoundError:
            print(f"  [!] File not found: {filepath}")
            return False
        except Exception as e:
            print(f"  [!] Error reading file: {e}")
            return False


    # ──────────────────────────────────────────────
    # METHOD: capture_live
    # Captures packets directly from your network interface
    # count = how many packets to capture before stopping
    # ──────────────────────────────────────────────
    def capture_live(self, count=200, interface=None):
        print(f"\n  [*] Starting live capture ({count} packets)...")
        print(f"  [*] Press Ctrl+C to stop early\n")

        try:
            # sniff() is scapy's function to capture live packets
            # iface=None means use the default network interface
            # prn= is a callback — called for every packet received
            self.packets = sniff(
                iface=interface,
                count=count,
                prn=lambda p: print("    → Packet captured", end="\r")  # Live progress
            )
            self.total_packets = len(self.packets)
            print(f"\n  [+] Captured {self.total_packets} packets")
            return True

        except PermissionError:
            print("\n  [!] Permission denied!")
            print("  [!] On Windows: Run VS Code / terminal as Administrator")
            print("  [!] On Linux/Mac: Use 'sudo python3 analyzer.py'")
            return False
        except Exception as e:
            print(f"\n  [!] Error during capture: {e}")
            return False


    # ──────────────────────────────────────────────
    # METHOD: analyze
    # Goes through every packet and extracts useful info.
    # This is the core of the tool.
    # ──────────────────────────────────────────────
    def analyze(self):
        print("\n  [*] Analyzing packets...")

        for packet in self.packets:

            # We only care about packets that have an IP layer
            # (some packets like ARP don't have IP)
            if not packet.haslayer(IP):
                continue

            src_ip = packet[IP].src   # Who sent this packet
            dst_ip = packet[IP].dst   # Who it was sent to

            # Count how many packets this source IP has sent
            self.ip_packet_count[src_ip] += 1

            # Track which ports this IP is connecting to
            # (helps detect port scanning)
            if src_ip not in self.ip_port_targets:
                self.ip_port_targets[src_ip] = set()  # set = no duplicates

            # ── Check protocol and extract port info ──

            if packet.haslayer(TCP):
                self.protocol_count["TCP"] += 1
                dst_port = packet[TCP].dport  # destination port
                self.ip_port_targets[src_ip].add(dst_port)

                # Check if this port is in our suspicious list
                if dst_port in SUSPICIOUS_PORTS:
                    self._add_event(
                        severity="HIGH",
                        category="Suspicious Port",
                        src=src_ip,
                        dst=f"{dst_ip}:{dst_port}",
                        detail=f"Port {dst_port} — {SUSPICIOUS_PORTS[dst_port]}"
                    )

            elif packet.haslayer(UDP):
                self.protocol_count["UDP"] += 1
                dst_port = packet[UDP].dport
                self.ip_port_targets[src_ip].add(dst_port)

                if dst_port in SUSPICIOUS_PORTS:
                    self._add_event(
                        severity="MEDIUM",
                        category="Suspicious Port (UDP)",
                        src=src_ip,
                        dst=f"{dst_ip}:{dst_port}",
                        detail=f"UDP Port {dst_port} — {SUSPICIOUS_PORTS[dst_port]}"
                    )

            elif packet.haslayer(ICMP):
                self.protocol_count["ICMP"] += 1
                # Too many ICMP packets from one IP = possible ping flood
                if self.ip_packet_count[src_ip] > DOS_THRESHOLD:
                    self._add_event(
                        severity="MEDIUM",
                        category="ICMP Flood (Ping Flood)",
                        src=src_ip,
                        dst=dst_ip,
                        detail=f"Sent {self.ip_packet_count[src_ip]} ICMP packets — possible ping flood"
                    )

        # ── After looping all packets, do summary checks ──

        # Check for DoS: any IP that sent a LOT of packets
        for ip, count in self.ip_packet_count.items():
            if count > DOS_THRESHOLD:
                self._add_event(
                    severity="HIGH",
                    category="Possible DoS Attack",
                    src=ip,
                    dst="Multiple",
                    detail=f"Sent {count} packets — exceeds threshold of {DOS_THRESHOLD}"
                )

        # Check for port scanning: any IP that hit many different ports
        for ip, ports in self.ip_port_targets.items():
            if len(ports) > PORTSCAN_THRESHOLD:
                self._add_event(
                    severity="HIGH",
                    category="Possible Port Scan",
                    src=ip,
                    dst="Multiple ports",
                    detail=f"Contacted {len(ports)} different ports — possible reconnaissance"
                )

        # Remove duplicate events (same IP + same category)
        self._deduplicate_events()

        print(f"  [+] Analysis complete. Found {len(self.suspicious_events)} suspicious event(s)")


    # ──────────────────────────────────────────────
    # METHOD: _add_event  (the underscore means it's internal/private)
    # Adds a suspicious event to our list
    # ──────────────────────────────────────────────
    def _add_event(self, severity, category, src, dst, detail):
        self.suspicious_events.append({
            "severity": severity,
            "category": category,
            "src":      src,
            "dst":      dst,
            "detail":   detail,
        })


    # ──────────────────────────────────────────────
    # METHOD: _deduplicate_events
    # Removes duplicate alerts (same IP + same issue)
    # ──────────────────────────────────────────────
    def _deduplicate_events(self):
        seen = set()
        unique = []
        for e in self.suspicious_events:
            key = (e["src"], e["category"])  # Use IP + category as unique key
            if key not in seen:
                seen.add(key)
                unique.append(e)
        self.suspicious_events = unique


    # ──────────────────────────────────────────────
    # METHOD: get_top_talkers
    # Returns the top 10 IPs that sent the most packets
    # "Top talkers" is a real network security term!
    # ──────────────────────────────────────────────
    def get_top_talkers(self, n=10):
        return self.ip_packet_count.most_common(n)


# ============================================================
# FUNCTION: generate_report
# Takes the analyzer results and builds an HTML report
# ============================================================

def generate_report(analyzer, source_name):

    scan_time = datetime.datetime.now().strftime("%d %B %Y, %I:%M %p")
    events    = analyzer.suspicious_events
    top_ips   = analyzer.get_top_talkers()

    # Count severities for the summary boxes
    severity_count = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for e in events:
        if e["severity"] in severity_count:
            severity_count[e["severity"]] += 1

    # Overall verdict
    if severity_count["HIGH"] > 0:
        verdict       = "⚠️ SUSPICIOUS ACTIVITY DETECTED"
        verdict_color = "#e74c3c"
    elif severity_count["MEDIUM"] > 0:
        verdict       = "⚡ SOME ANOMALIES FOUND"
        verdict_color = "#e67e22"
    else:
        verdict       = "✅ TRAFFIC LOOKS NORMAL"
        verdict_color = "#2ecc71"

    # ── Build event rows for the findings table ──
    severity_colors = {"HIGH": "#e74c3c", "MEDIUM": "#e67e22", "LOW": "#f1c40f", "INFO": "#3498db"}

    event_rows = ""
    for e in events:
        color = severity_colors.get(e["severity"], "#aaa")
        event_rows += f"""
        <tr>
            <td><span class="badge" style="background:{color}">{e['severity']}</span></td>
            <td>{e['category']}</td>
            <td class="mono">{e['src']}</td>
            <td class="mono">{e['dst']}</td>
            <td>{e['detail']}</td>
        </tr>"""

    if not events:
        event_rows = """
        <tr>
            <td colspan="5" style="text-align:center; color:#2ecc71; padding:30px;">
                ✅ No suspicious activity detected in this traffic sample.
            </td>
        </tr>"""

    # ── Build top talkers table ──
    talker_rows = ""
    for ip, count in top_ips:
        # Simple bar width based on packet count (max 300px)
        bar_width = min(int((count / max(top_ips[0][1], 1)) * 250), 250)
        talker_rows += f"""
        <tr>
            <td class="mono">{ip}</td>
            <td>{count}</td>
            <td><div style="background:#3498db; height:10px; width:{bar_width}px; border-radius:3px;"></div></td>
        </tr>"""

    # ── Protocol breakdown ──
    proto = analyzer.protocol_count
    total_proto = sum(proto.values()) or 1  # avoid division by zero
    proto_bars = ""
    colors = {"TCP": "#3498db", "UDP": "#2ecc71", "ICMP": "#e67e22"}
    for name, cnt in proto.items():
        pct = round((cnt / total_proto) * 100)
        proto_bars += f"""
        <div style="margin-bottom:12px;">
            <div style="display:flex; justify-content:space-between; margin-bottom:4px;">
                <span style="font-size:13px;">{name}</span>
                <span style="font-size:13px; color:#888;">{cnt} packets ({pct}%)</span>
            </div>
            <div style="background:#eee; border-radius:4px; height:12px;">
                <div style="background:{colors.get(name,'#999')}; width:{pct}%; height:100%; border-radius:4px;"></div>
            </div>
        </div>"""

    # ── Full HTML ──
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Traffic Analysis Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            background: #f5f6fa;
            color: #333;
            padding: 30px;
            max-width: 1050px;
            margin: 0 auto;
        }}
        .header {{
            background: #1a252f;
            color: white;
            padding: 25px 30px;
            border-radius: 8px;
            margin-bottom: 25px;
        }}
        .header h1 {{ margin: 0 0 6px 0; font-size: 22px; }}
        .header p  {{ margin: 3px 0; color: #95a5a6; font-size: 13px; }}
        .verdict {{
            display: inline-block;
            background: {verdict_color};
            color: white;
            padding: 7px 18px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 14px;
            margin-top: 12px;
        }}
        .summary {{
            display: flex; gap: 15px;
            margin-bottom: 25px; flex-wrap: wrap;
        }}
        .summary-box {{
            flex: 1; min-width: 120px;
            background: white; border-radius: 8px;
            padding: 15px 20px; text-align: center;
            box-shadow: 0 1px 4px rgba(0,0,0,0.1);
            border-top: 4px solid #ccc;
        }}
        .summary-box .count {{ font-size: 30px; font-weight: bold; }}
        .summary-box .label {{ font-size: 11px; color: #888; margin-top: 4px; }}
        .card {{
            background: white; border-radius: 8px;
            padding: 20px 25px; margin-bottom: 20px;
            box-shadow: 0 1px 4px rgba(0,0,0,0.08);
        }}
        h2 {{
            font-size: 16px; color: #1a252f;
            border-left: 4px solid #3498db;
            padding-left: 10px; margin: 0 0 16px 0;
        }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        th {{
            background: #1a252f; color: white;
            padding: 10px 14px; text-align: left;
        }}
        td {{ padding: 10px 14px; border-bottom: 1px solid #eee; vertical-align: top; }}
        tr:hover {{ background: #fafafa; }}
        .badge {{
            color: white; padding: 3px 9px;
            border-radius: 12px; font-size: 11px; font-weight: bold;
        }}
        .mono {{ font-family: monospace; font-size: 12px; color: #555; }}
        .footer {{
            text-align: center; color: #aaa;
            font-size: 12px; margin-top: 30px;
        }}
        .stat-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
            gap: 15px; margin-bottom: 20px;
        }}
        .stat-item {{
            background: #f8f9fa; border-radius: 6px;
            padding: 12px 16px; text-align: center;
        }}
        .stat-item .val {{ font-size: 24px; font-weight: bold; color: #1a252f; }}
        .stat-item .lbl {{ font-size: 11px; color: #888; margin-top: 3px; }}
    </style>
</head>
<body>

    <!-- Header -->
    <div class="header">
        <h1>📡 Suspicious Traffic Analyzer — Report</h1>
        <p>Source: <strong>{source_name}</strong></p>
        <p>Analyzed on: {scan_time}</p>
        <div class="verdict">{verdict}</div>
    </div>

    <!-- Summary Boxes -->
    <div class="summary">
        <div class="summary-box" style="border-top-color:#2c3e50">
            <div class="count" style="color:#2c3e50">{analyzer.total_packets}</div>
            <div class="label">Total Packets</div>
        </div>
        <div class="summary-box" style="border-top-color:#3498db">
            <div class="count" style="color:#3498db">{len(analyzer.ip_packet_count)}</div>
            <div class="label">Unique IPs</div>
        </div>
        <div class="summary-box" style="border-top-color:#e74c3c">
            <div class="count" style="color:#e74c3c">{severity_count['HIGH']}</div>
            <div class="label">High Severity</div>
        </div>
        <div class="summary-box" style="border-top-color:#e67e22">
            <div class="count" style="color:#e67e22">{severity_count['MEDIUM']}</div>
            <div class="label">Medium Severity</div>
        </div>
        <div class="summary-box" style="border-top-color:#2ecc71">
            <div class="count" style="color:#2ecc71">{len(events)}</div>
            <div class="label">Total Events</div>
        </div>
    </div>

    <!-- Protocol Breakdown -->
    <div class="card">
        <h2>📊 Protocol Breakdown</h2>
        {proto_bars if proto_bars else '<p style="color:#aaa">No protocol data available.</p>'}
    </div>

    <!-- Suspicious Events -->
    <div class="card">
        <h2>🚨 Suspicious Events</h2>
        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>Category</th>
                    <th>Source IP</th>
                    <th>Destination</th>
                    <th>Details</th>
                </tr>
            </thead>
            <tbody>{event_rows}</tbody>
        </table>
    </div>

    <!-- Top Talkers -->
    <div class="card">
        <h2>🔝 Top Talkers (Most Active IPs)</h2>
        <table>
            <thead>
                <tr><th>IP Address</th><th>Packets Sent</th><th>Activity</th></tr>
            </thead>
            <tbody>{talker_rows}</tbody>
        </table>
    </div>

    <!-- What This Means -->
    <div class="card">
        <h2>📖 What These Findings Mean</h2>
        <table>
            <thead><tr><th>Detection</th><th>What It Could Mean</th><th>What To Do</th></tr></thead>
            <tbody>
                <tr>
                    <td><strong>Port Scan</strong></td>
                    <td>Someone is probing your machine to find open services. First step attackers take.</td>
                    <td>Enable firewall, block the source IP, investigate the machine it came from.</td>
                </tr>
                <tr>
                    <td><strong>DoS / High Packet Count</strong></td>
                    <td>One IP flooding your network to slow it down or crash a service.</td>
                    <td>Rate-limit the IP, block it at firewall level, alert your network admin.</td>
                </tr>
                <tr>
                    <td><strong>Suspicious Port (4444, 1337...)</strong></td>
                    <td>Traffic to ports commonly used by hacking tools like Metasploit or malware backdoors.</td>
                    <td>Isolate the affected machine, scan it with antivirus, check running processes.</td>
                </tr>
                <tr>
                    <td><strong>ICMP Flood</strong></td>
                    <td>Excessive ping packets — classic ping flood / Smurf attack technique.</td>
                    <td>Block ICMP at firewall if not needed. Limit ICMP rate per source IP.</td>
                </tr>
            </tbody>
        </table>
    </div>

    <div class="footer">
        Suspicious Traffic Analyzer &nbsp;·&nbsp; {scan_time}<br>
        For educational and authorized monitoring use only.
    </div>

</body>
</html>"""

    filename = "traffic_report.html"
    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"  [+] Report saved → {os.path.abspath(filename)}")
    return filename


# ============================================================
# MAIN PROGRAM
# ============================================================

if __name__ == "__main__":

    print("=" * 52)
    print("   Suspicious Traffic Analyzer")
    print("   By: Your Name")
    print("=" * 52)
    print()
    print("  What do you want to do?")
    print("  1. Analyze a .pcap file (from Wireshark)")
    print("  2. Capture live traffic from my network")
    print()

    choice = input("  Enter 1 or 2: ").strip()

    analyzer = PacketAnalyzer()
    source_name = ""
    success = False

    if choice == "1":
        # ── PCAP FILE MODE ──
        filepath = input("\n  Enter path to .pcap file: ").strip()
        # Remove quotes if user dragged the file in (Windows adds them)
        filepath = filepath.strip('"').strip("'")
        source_name = os.path.basename(filepath)
        success = analyzer.load_pcap(filepath)

    elif choice == "2":
        # ── LIVE CAPTURE MODE ──
        print("\n  How many packets to capture?")
        print("  (More = better analysis, but takes longer)")
        try:
            count = int(input("  Enter number (e.g. 500): ").strip())
        except ValueError:
            count = 200
            print("  Invalid input, using default: 200")

        source_name = f"Live Capture ({count} packets)"
        success = analyzer.capture_live(count=count)

    else:
        print("\n  Invalid choice. Please enter 1 or 2.")
        success = False

    # ── Run analysis and generate report if we got packets ──
    if success and analyzer.total_packets > 0:
        analyzer.analyze()

        print(f"\n  Suspicious events found: {len(analyzer.suspicious_events)}")

        if analyzer.suspicious_events:
            print("\n  Quick Summary:")
            for e in analyzer.suspicious_events[:5]:  # Show first 5 in terminal
                print(f"    [{e['severity']}] {e['category']} — {e['src']}")
            if len(analyzer.suspicious_events) > 5:
                print(f"    ... and {len(analyzer.suspicious_events) - 5} more (see report)")

        generate_report(analyzer, source_name)
        print("\n  Done! Open traffic_report.html in your browser.")

    elif success:
        print("\n  [!] No packets were captured/loaded.")

    print("=" * 52)
