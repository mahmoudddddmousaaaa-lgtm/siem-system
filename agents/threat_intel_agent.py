import time
import requests
import json
from datetime import datetime, timedelta
import threading
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.database import NetworkLog, ThreatIntelligence, Alert
from core.agent_control import AgentControl

# Configuration
DASHBOARD_URL = "http://localhost:5000/api/agent/threat-intel"
# Use absolute path for database
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
DATABASE_URI = f'sqlite:///{os.path.join(BASE_DIR, "siem.db")}'
CHECK_INTERVAL = 120  # seconds (2 minutes - faster for testing/demo, use 600 for production)
LOOKBACK_MINUTES = 60  # Check IPs from last 60 minutes (more data for testing)
CACHE_HOURS = 24  # Don't re-check IPs for 24 hours

# API Keys (Optional - uses free tier without keys, but limited)
ABUSEIPDB_API_KEY = ""  # Get free key from https://www.abuseipdb.com/api
# Free tier: 1000 checks/day without key, more with key

class ThreatIntelAgent:
    def __init__(self):
        self.check_count = 0
        self.running = True
        self.control = AgentControl()
        self.agent_name = 'threat_intel'
        self.engine = create_engine(DATABASE_URI)
        self.Session = sessionmaker(bind=self.engine)
        self.db_error_shown = False  # Track if we've shown database error

    def is_private_ip(self, ip):
        """Check if IP is private"""
        if not ip:
            return True
        octets = ip.split('.')
        if len(octets) != 4:
            return True

        try:
            first = int(octets[0])
            second = int(octets[1])

            return (first == 10 or
                    (first == 172 and 16 <= second <= 31) or
                    (first == 192 and second == 168) or
                    first == 127 or
                    first == 0)
        except:
            return True

    def get_ips_to_check(self):
        """Get unique external IPs from recent network logs"""
        session = self.Session()
        try:
            cutoff_time = datetime.utcnow() - timedelta(minutes=LOOKBACK_MINUTES)

            # Get recent network logs
            try:
                logs = session.query(NetworkLog).filter(
                    NetworkLog.timestamp >= cutoff_time
                ).all()
            except Exception as db_error:
                # Database might not be initialized yet
                if "no such table" in str(db_error).lower():
                    if not self.db_error_shown:
                        print("[-] Database not initialized. Please start the Dashboard first to create database tables.")
                        print("[-] Agent will wait for database to be ready...")
                        self.db_error_shown = True
                    return []
                raise

            # Extract unique external IPs (both source and destination)
            ips = set()
            for log in logs:
                if log.source_ip and not self.is_private_ip(log.source_ip):
                    ips.add(log.source_ip)
                if log.destination_ip and not self.is_private_ip(log.destination_ip):
                    ips.add(log.destination_ip)

            # Filter out IPs that were recently checked
            cache_cutoff = datetime.utcnow() - timedelta(hours=CACHE_HOURS)
            ips_to_check = []

            for ip in ips:
                existing = session.query(ThreatIntelligence).filter_by(ip_address=ip).first()
                if not existing or existing.last_checked < cache_cutoff:
                    ips_to_check.append(ip)

            return ips_to_check

        finally:
            session.close()

    def check_abuseipdb(self, ip):
        """Check IP against AbuseIPDB"""
        try:
            url = "https://api.abuseipdb.com/api/v2/check"
            headers = {}

            if ABUSEIPDB_API_KEY:
                headers['Key'] = ABUSEIPDB_API_KEY
                headers['Accept'] = 'application/json'

            params = {
                'ipAddress': ip,
                'maxAgeInDays': '90',
                'verbose': ''
            }

            # If no API key, use alternative method
            if not ABUSEIPDB_API_KEY:
                # Use public check (limited)
                return self.check_ip_quality(ip)

            response = requests.get(url, headers=headers, params=params, timeout=10)

            if response.status_code == 200:
                data = response.json()
                if 'data' in data:
                    return {
                        'abuse_score': data['data'].get('abuseConfidenceScore', 0),
                        'is_malicious': data['data'].get('abuseConfidenceScore', 0) > 75,
                        'country': data['data'].get('countryCode', 'Unknown'),
                        'isp': data['data'].get('isp', 'Unknown'),
                        'reports': data['data'].get('totalReports', 0),
                        'category': ', '.join(data['data'].get('usageType', [])) if data['data'].get('usageType') else 'Unknown'
                    }

            return None

        except Exception as e:
            print(f"[-] Error checking AbuseIPDB for {ip}: {e}")
            return None

    def check_ip_quality(self, ip):
        """Check IP quality using free API (fallback)"""
        try:
            # Using ip-api.com (free, no key required, 45 requests/minute)
            url = f"http://ip-api.com/json/{ip}?fields=status,message,country,city,isp,as,proxy,hosting"

            response = requests.get(url, timeout=10)

            if response.status_code == 200:
                data = response.json()
                if data.get('status') == 'success':
                    # Basic scoring based on characteristics
                    abuse_score = 0
                    if data.get('proxy'):
                        abuse_score += 30
                    if data.get('hosting'):
                        abuse_score += 20

                    return {
                        'abuse_score': abuse_score,
                        'is_malicious': abuse_score > 75,
                        'country': data.get('country', 'Unknown'),
                        'city': data.get('city', 'Unknown'),
                        'isp': data.get('isp', 'Unknown'),
                        'asn': data.get('as', 'Unknown'),
                        'is_proxy': data.get('proxy', False),
                        'is_hosting': data.get('hosting', False),
                        'reports': 0,
                        'category': 'Hosting' if data.get('hosting') else 'Unknown'
                    }

            return None

        except Exception as e:
            print(f"[-] Error checking IP quality for {ip}: {e}")
            return None

    def enrich_ip(self, ip):
        """Enrich IP with threat intelligence data"""
        print(f"[*] Checking IP: {ip}")

        # Check threat intelligence
        threat_data = self.check_abuseipdb(ip)

        if not threat_data:
            # Fallback to basic IP info
            threat_data = self.check_ip_quality(ip)

        if not threat_data:
            print(f"[-] No data available for {ip}")
            return None

        # Create enrichment data
        enrichment = {
            'ip_address': ip,
            'threat_score': threat_data.get('abuse_score', 0),
            'is_malicious': threat_data.get('is_malicious', False),
            'threat_category': threat_data.get('category', 'Unknown'),
            'country': threat_data.get('country', 'Unknown'),
            'city': threat_data.get('city', 'Unknown'),
            'isp': threat_data.get('isp', 'Unknown'),
            'asn': threat_data.get('asn', 'Unknown'),
            'is_proxy': threat_data.get('is_proxy', False),
            'is_vpn': threat_data.get('is_vpn', False),
            'is_tor': threat_data.get('is_tor', False),
            'reports_count': threat_data.get('reports', 0)
        }

        return enrichment

    def store_enrichment(self, enrichment_data):
        """Store enrichment data in database"""
        session = self.Session()
        try:
            # Check if IP already exists
            try:
                existing = session.query(ThreatIntelligence).filter_by(
                    ip_address=enrichment_data['ip_address']
                ).first()
            except Exception as db_error:
                # Database might not be initialized yet
                if "no such table" in str(db_error).lower():
                    if not self.db_error_shown:
                        print("[-] Database not initialized. Data cannot be stored until Dashboard creates the database.")
                        self.db_error_shown = True
                    return False
                raise

            if existing:
                # Update existing record
                for key, value in enrichment_data.items():
                    if key != 'ip_address':
                        setattr(existing, key, value)
                existing.last_checked = datetime.utcnow()
            else:
                # Create new record
                intel = ThreatIntelligence(**enrichment_data)
                session.add(intel)

            session.commit()

            # Create alert if malicious
            if enrichment_data.get('is_malicious') or enrichment_data.get('threat_score', 0) > 75:
                self.create_alert(enrichment_data, session)

            return True

        except Exception as e:
            print(f"[-] Error storing enrichment: {e}")
            session.rollback()
            return False
        finally:
            session.close()

    def create_alert(self, enrichment_data, session):
        """Create alert for malicious IP"""
        try:
            ip = enrichment_data['ip_address']
            score = enrichment_data.get('threat_score', 0)
            category = enrichment_data.get('threat_category', 'Unknown')
            country = enrichment_data.get('country', 'Unknown')

            alert = Alert(
                alert_type='threat_intel',
                severity='critical' if score > 90 else 'warning',
                title=f"Malicious IP Detected: {ip}",
                description=f"IP {ip} has threat score {score}/100. Category: {category}. Country: {country}. This IP has been flagged for suspicious activity."
            )
            session.add(alert)
            session.commit()
            print(f"[!] Alert created for malicious IP: {ip} (score: {score})")

        except Exception as e:
            print(f"[-] Error creating alert: {e}")

    def send_to_dashboard(self, enrichment_data):
        """Send enrichment data to dashboard API"""
        try:
            response = requests.post(
                DASHBOARD_URL,
                json=enrichment_data,
                timeout=5
            )
            if response.status_code == 200:
                return True
            else:
                print(f"[-] Failed to send to dashboard: {response.status_code}")
                return False
        except requests.exceptions.ConnectionError:
            print("[-] Cannot connect to dashboard. Storing locally only.")
            return False
        except Exception as e:
            print(f"[-] Error sending to dashboard: {e}")
            return False

    def run_check_cycle(self):
        """Run one cycle of threat intelligence checks"""
        # Check if we should be collecting data
        if not self.control.should_collect(self.agent_name):
            return

        try:
            ips_to_check = self.get_ips_to_check()

            if not ips_to_check:
                if not self.db_error_shown:
                    print("[*] No new IPs to check")
                return

            print(f"[*] Checking {len(ips_to_check)} IPs...")

            for ip in ips_to_check:
                # Rate limiting - check one IP per second to avoid API limits
                enrichment_data = self.enrich_ip(ip)

                if enrichment_data:
                    # Store in database
                    self.store_enrichment(enrichment_data)

                    # Send to dashboard (optional, already in DB)
                    self.send_to_dashboard(enrichment_data)

                    self.check_count += 1

                    if self.check_count % 10 == 0:
                        print(f"[+] Processed {self.check_count} IPs")

                # Rate limiting - wait 1.5 seconds between checks (40/min for free tier)
                time.sleep(1.5)

            print(f"[+] Cycle complete. Checked {len(ips_to_check)} IPs. Total: {self.check_count}")

        except Exception as e:
            print(f"[-] Error in check cycle: {e}")

    def start(self):
        """Start threat intelligence monitoring"""
        print("[*] Threat Intelligence Agent Started")
        print(f"[*] Database: {DATABASE_URI}")
        print(f"[*] Check interval: {CHECK_INTERVAL} seconds")
        print(f"[*] Lookback window: {LOOKBACK_MINUTES} minutes")
        print(f"[*] Cache duration: {CACHE_HOURS} hours")
        print(f"[*] API Key configured: {'Yes' if ABUSEIPDB_API_KEY else 'No (using free tier)'}")
        print("[!] Waiting for START command from dashboard...")
        print("[*] Press Ctrl+C to stop\n")

        # Wait for start command
        while self.running and not self.control.should_collect(self.agent_name):
            time.sleep(1)

        if self.control.should_collect(self.agent_name):
            print("[✓] START command received - Beginning threat intelligence checks\n")

        try:
            while self.running:
                self.run_check_cycle()

                print(f"[*] Waiting {CHECK_INTERVAL} seconds until next check...\n")
                time.sleep(CHECK_INTERVAL)

        except KeyboardInterrupt:
            print("\n[*] Threat Intelligence Agent Stopped")
        except Exception as e:
            print(f"[-] Error: {e}")

if __name__ == "__main__":
    try:
        agent = ThreatIntelAgent()
        agent.start()
    except Exception as e:
        print(f"[-] Failed to start Threat Intelligence Agent: {e}")
