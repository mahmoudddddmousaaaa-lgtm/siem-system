import time
import requests
import json
import win32evtlog
import win32evtlogutil
import win32con
import socket
from datetime import datetime
import threading
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from core.agent_control import AgentControl

# Configuration
DASHBOARD_URL = "http://localhost:5000/api/agent/windows"
POLL_INTERVAL = 5  # seconds
LOG_TYPES = ['System', 'Application', 'Security']

# Event IDs to monitor
CRITICAL_EVENT_IDS = {
    4625: "Failed login attempt",
    4720: "User account created",
    4732: "User added to security group",
    4688: "New process created",
    1102: "Audit log cleared",
    7045: "New service installed",
    4698: "Scheduled task created",
    4656: "Handle to object requested",
}

class WindowsAgent:
    def __init__(self):
        self.computer_name = socket.gethostname()
        self.log_count = 0
        self.last_record_numbers = {}
        self.control = AgentControl()
        self.agent_name = 'windows'

        # Initialize last record numbers for each log type
        for log_type in LOG_TYPES:
            self.last_record_numbers[log_type] = self.get_last_record_number(log_type)

    def get_last_record_number(self, log_type):
        """Get the last record number from event log"""
        try:
            hand = win32evtlog.OpenEventLog(None, log_type)
            total = win32evtlog.GetNumberOfEventLogRecords(hand)
            win32evtlog.CloseEventLog(hand)
            return total
        except Exception as e:
            print(f"[-] Error getting last record number for {log_type}: {e}")
            return 0

    def get_event_level(self, event_type):
        """Convert event type to level string"""
        if event_type == win32con.EVENTLOG_ERROR_TYPE:
            return "Error"
        elif event_type == win32con.EVENTLOG_WARNING_TYPE:
            return "Warning"
        elif event_type == win32con.EVENTLOG_INFORMATION_TYPE:
            return "Information"
        elif event_type == win32con.EVENTLOG_AUDIT_SUCCESS:
            return "Success Audit"
        elif event_type == win32con.EVENTLOG_AUDIT_FAILURE:
            return "Failure Audit"
        else:
            return "Unknown"

    def analyze_event(self, event, log_type):
        """Analyze Windows event and create log entry"""
        try:
            event_id = int(event.EventID & 0xFFFF)  # Mask to get actual event ID
            event_type = event.EventType
            level = self.get_event_level(event_type)

            # Get event message
            try:
                message = win32evtlogutil.SafeFormatMessage(event, log_type)
            except:
                message = "Unable to format message"

            # Determine category
            category = event.EventCategory if event.EventCategory else "General"

            # Check if critical event
            is_critical = event_id in CRITICAL_EVENT_IDS

            log_data = {
                "event_id": event_id,
                "source": event.SourceName,
                "level": level,
                "category": str(category),
                "message": message[:500] if message else "No message",  # Limit message length
                "computer_name": self.computer_name
            }

            return log_data, is_critical

        except Exception as e:
            print(f"[-] Error analyzing event: {e}")
            return None, False

    def send_to_dashboard(self, log_data):
        """Send log data to dashboard API"""
        try:
            response = requests.post(
                DASHBOARD_URL,
                json=log_data,
                timeout=5
            )
            if response.status_code == 200:
                self.log_count += 1
                if self.log_count % 10 == 0:
                    print(f"[+] Sent {self.log_count} logs to dashboard")
            else:
                print(f"[-] Failed to send log: {response.status_code}")
        except requests.exceptions.ConnectionError:
            print("[-] Cannot connect to dashboard. Is it running?")
        except Exception as e:
            print(f"[-] Error sending log: {e}")

    def monitor_log(self, log_type):
        """Monitor a specific Windows event log"""
        # Check if we should be collecting data
        if not self.control.should_collect(self.agent_name):
            return

        try:
            hand = win32evtlog.OpenEventLog(None, log_type)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

            current_record = win32evtlog.GetNumberOfEventLogRecords(hand)
            last_record = self.last_record_numbers[log_type]

            if current_record > last_record:
                new_events = current_record - last_record
                events = win32evtlog.ReadEventLog(hand, flags, 0)

                for event in events[:new_events]:
                    log_data, is_critical = self.analyze_event(event, log_type)

                    if log_data:
                        # Send errors, warnings, critical events, or every 2nd info event
                        # (More visible for testing/demo - change to % 5 for production)
                        if (log_data['level'] in ['Error', 'Warning', 'Failure Audit'] or
                            is_critical or
                            self.log_count % 2 == 0):
                            threading.Thread(target=self.send_to_dashboard, args=(log_data,)).start()

                self.last_record_numbers[log_type] = current_record

            win32evtlog.CloseEventLog(hand)

        except Exception as e:
            print(f"[-] Error monitoring {log_type} log: {e}")

    def start(self):
        """Start Windows event log monitoring"""
        print("[*] Windows Agent Started")
        print(f"[*] Computer: {self.computer_name}")
        print(f"[*] Monitoring logs: {', '.join(LOG_TYPES)}")
        print(f"[*] Sending logs to: {DASHBOARD_URL}")
        print("[!] Waiting for START command from dashboard...")
        print("[*] Press Ctrl+C to stop\n")

        # Wait for start command
        while not self.control.should_collect(self.agent_name):
            time.sleep(1)

        print("[✓] START command received - Beginning data collection\n")

        try:
            while True:
                for log_type in LOG_TYPES:
                    self.monitor_log(log_type)

                time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print("\n[*] Windows Agent Stopped")
        except Exception as e:
            print(f"[-] Error: {e}")

if __name__ == "__main__":
    try:
        agent = WindowsAgent()
        agent.start()
    except Exception as e:
        print(f"[-] Failed to start Windows Agent: {e}")
        print("[-] Make sure to run as Administrator")
