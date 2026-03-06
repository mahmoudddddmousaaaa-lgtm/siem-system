import time
import requests
import json
from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
import threading
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from core.agent_control import AgentControl

# Configuration
DASHBOARD_URL = "http://localhost:5000/api/agent/network"
INTERFACE = None  # None = all interfaces
SUSPICIOUS_PORTS = [22, 23, 445, 3389, 1433, 3306]  # SSH, Telnet, SMB, RDP, MSSQL, MySQL

class NetworkAgent:
    def __init__(self):
        self.packet_count = 0
        self.running = True
        self.control = AgentControl()
        self.agent_name = 'network'

    def analyze_packet(self, packet):
        """Analyze packet and determine severity"""
        try:
            if not packet.haslayer(IP):
                return None

            ip_layer = packet[IP]
            protocol = None
            src_port = None
            dst_port = None
            severity = "info"
            description = "Normal network traffic"

            # Determine protocol and ports
            if packet.haslayer(TCP):
                protocol = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport

                # Check for suspicious ports
                if dst_port in SUSPICIOUS_PORTS or src_port in SUSPICIOUS_PORTS:
                    severity = "warning"
                    description = f"Connection to suspicious port {dst_port}"

                # Check for port scanning (SYN flood)
                if packet[TCP].flags == 2:  # SYN flag
                    severity = "warning"
                    description = "Potential port scan detected (SYN packet)"

            elif packet.haslayer(UDP):
                protocol = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport

            elif packet.haslayer(ICMP):
                protocol = "ICMP"
                src_port = 0
                dst_port = 0

                # ICMP flood detection
                if packet[ICMP].type == 8:  # Echo request
                    severity = "warning"
                    description = "ICMP echo request detected"

            # Check for private IP to external communication
            if self.is_private_ip(ip_layer.src) and not self.is_private_ip(ip_layer.dst):
                if severity == "info":
                    description = "Outbound traffic to external IP"

            # Create log entry
            log_data = {
                "source_ip": ip_layer.src,
                "destination_ip": ip_layer.dst,
                "source_port": src_port,
                "destination_port": dst_port,
                "protocol": protocol,
                "packet_size": len(packet),
                "severity": severity,
                "description": description
            }

            return log_data

        except Exception as e:
            print(f"Error analyzing packet: {e}")
            return None

    def is_private_ip(self, ip):
        """Check if IP is private"""
        octets = ip.split('.')
        if len(octets) != 4:
            return False

        first = int(octets[0])
        second = int(octets[1])

        return (first == 10 or
                (first == 172 and 16 <= second <= 31) or
                (first == 192 and second == 168))

    def send_to_dashboard(self, log_data):
        """Send log data to dashboard API"""
        try:
            response = requests.post(
                DASHBOARD_URL,
                json=log_data,
                timeout=5
            )
            if response.status_code == 200:
                self.packet_count += 1
                if self.packet_count % 10 == 0:
                    print(f"[+] Sent {self.packet_count} logs to dashboard")
            else:
                print(f"[-] Failed to send log: {response.status_code}")
        except requests.exceptions.ConnectionError:
            print("[-] Cannot connect to dashboard. Is it running?")
        except Exception as e:
            print(f"[-] Error sending log: {e}")

    def process_packet(self, packet):
        """Process captured packet"""
        # Check if we should be collecting data
        if not self.control.should_collect(self.agent_name):
            return

        log_data = self.analyze_packet(packet)
        if log_data:
            # Send every 2nd packet to avoid overload, or critical/warning immediately
            # (More visible for testing/demo - change to % 5 for production)
            if log_data['severity'] in ['critical', 'warning'] or self.packet_count % 2 == 0:
                threading.Thread(target=self.send_to_dashboard, args=(log_data,)).start()

    def start(self):
        """Start network monitoring"""
        print("[*] Network Agent Started")
        print(f"[*] Monitoring interface: {'ALL' if INTERFACE is None else INTERFACE}")
        print(f"[*] Sending logs to: {DASHBOARD_URL}")
        print("[!] Waiting for START command from dashboard...")
        print("[*] Press Ctrl+C to stop\n")

        # Wait for start command
        while self.running and not self.control.should_collect(self.agent_name):
            time.sleep(1)

        if self.control.should_collect(self.agent_name):
            print("[✓] START command received - Beginning data collection\n")

        try:
            sniff(
                iface=INTERFACE,
                prn=self.process_packet,
                store=False
            )
        except KeyboardInterrupt:
            print("\n[*] Network Agent Stopped")
        except PermissionError:
            print("[-] Permission denied. Run as administrator/root.")
        except Exception as e:
            print(f"[-] Error: {e}")

if __name__ == "__main__":
    agent = NetworkAgent()
    agent.start()
