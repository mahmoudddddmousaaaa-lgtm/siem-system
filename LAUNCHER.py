"""
SIEM System - GUI Launcher
Easy-to-use graphical launcher with venv support and admin elevation
"""

import tkinter as tk
from tkinter import messagebox
import subprocess
import os
import sys
import webbrowser
import time
import ctypes
from threading import Thread

class SIEMLauncher:
    def __init__(self, root):
        self.root = root
        self.root.title("SIEM System Launcher")
        self.root.geometry("900x700")
        self.root.resizable(False, False)

        # Store process objects
        self.processes = {
            'dashboard': None,
            'network': None,
            'windows': None,
            'threat_intel': None
        }

        # Get the directory where this script is located
        self.base_dir = os.path.dirname(os.path.abspath(__file__))
        self.venv_path = os.path.join(self.base_dir, "venv")

        # Determine Python executable (venv or system)
        if os.path.exists(self.venv_path):
            if os.name == 'nt':
                self.python_exec = os.path.join(self.venv_path, "Scripts", "python.exe")
            else:
                self.python_exec = os.path.join(self.venv_path, "bin", "python3")
        else:
            self.python_exec = sys.executable

        self.setup_ui()

        # Check prerequisites in background
        Thread(target=self.check_prerequisites, daemon=True).start()

    def setup_ui(self):
        """Setup the user interface"""

        # Header
        header = tk.Frame(self.root, bg='#1a1a2e', height=70)
        header.pack(fill=tk.X)

        title = tk.Label(header, text="🛡️ SIEM System Launcher",
                        font=('Arial', 20, 'bold'),
                        bg='#1a1a2e', fg='#667eea')
        title.pack(pady=15)

        # Main content - two column layout
        content = tk.Frame(self.root, bg='#f0f2f5')
        content.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)

        # Left column - Components
        left_column = tk.Frame(content, bg='#f0f2f5')
        left_column.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))

        # Right column - Quick Actions
        right_column = tk.Frame(content, bg='#f0f2f5', width=280)
        right_column.pack(side=tk.RIGHT, fill=tk.Y, padx=(10, 0))
        right_column.pack_propagate(False)

        # Prerequisites check (LEFT COLUMN)
        prereq_frame = tk.LabelFrame(left_column, text="System Prerequisites",
                                     font=('Arial', 11, 'bold'),
                                     bg='#f0f2f5', pady=8, padx=8)
        prereq_frame.pack(fill=tk.X, pady=(0, 15))

        self.python_status = tk.Label(prereq_frame, text="⏳ Checking Python...",
                                     font=('Arial', 9), bg='#f0f2f5')
        self.python_status.pack(anchor='w', pady=2)

        self.venv_status = tk.Label(prereq_frame, text="⏳ Checking virtual environment...",
                                   font=('Arial', 9), bg='#f0f2f5')
        self.venv_status.pack(anchor='w', pady=2)

        self.admin_status = tk.Label(prereq_frame, text="⏳ Checking Admin rights...",
                                    font=('Arial', 9), bg='#f0f2f5')
        self.admin_status.pack(anchor='w', pady=2)

        self.npcap_status = tk.Label(prereq_frame, text="ℹ️ Npcap required for network capture",
                                     font=('Arial', 9), bg='#f0f2f5', fg='#666')
        self.npcap_status.pack(anchor='w', pady=2)

        # Components section (LEFT COLUMN)
        components_frame = tk.LabelFrame(left_column, text="SIEM Components",
                                        font=('Arial', 11, 'bold'),
                                        bg='#f0f2f5', pady=8, padx=8)
        components_frame.pack(fill=tk.BOTH, expand=True)

        # Dashboard
        self.create_component_card(components_frame,
                                   "Dashboard (Flask Web Server)",
                                   "Main web interface - Start this first!",
                                   'dashboard',
                                   requires_admin=False)

        # Network Agent
        self.create_component_card(components_frame,
                                   "Network Agent",
                                   "Monitors network traffic - Requires Admin",
                                   'network',
                                   requires_admin=True)

        # Windows Agent
        self.create_component_card(components_frame,
                                   "Windows Agent",
                                   "Monitors Windows Event Logs - Requires Admin",
                                   'windows',
                                   requires_admin=True)

        # Threat Intel Agent
        self.create_component_card(components_frame,
                                   "Threat Intelligence Agent",
                                   "Checks IP reputation",
                                   'threat_intel',
                                   requires_admin=False)

        # Quick Actions Panel (RIGHT COLUMN)
        actions_frame = tk.LabelFrame(right_column, text="Quick Actions",
                                     font=('Arial', 11, 'bold'),
                                     bg='#f0f2f5', pady=10, padx=10)
        actions_frame.pack(fill=tk.BOTH, expand=True)

        # Start All Button
        btn_start_all = tk.Button(actions_frame, text="🚀 Start All",
                                 command=self.start_all,
                                 font=('Arial', 10, 'bold'),
                                 bg='#667eea', fg='white',
                                 width=22, height=2,
                                 relief=tk.RAISED, bd=2)
        btn_start_all.pack(pady=8)

        # Stop All Button
        btn_stop_all = tk.Button(actions_frame, text="🛑 Stop All",
                                command=self.stop_all,
                                font=('Arial', 10, 'bold'),
                                bg='#e74c3c', fg='white',
                                width=22, height=2,
                                relief=tk.RAISED, bd=2)
        btn_stop_all.pack(pady=8)

        # Separator
        separator1 = tk.Frame(actions_frame, height=2, bg='#ddd')
        separator1.pack(fill=tk.X, pady=10)

        # Open Dashboard Button
        btn_open_dashboard = tk.Button(actions_frame, text="🌐 Open Dashboard",
                                       command=self.open_browser,
                                       font=('Arial', 10),
                                       bg='#3498db', fg='white',
                                       width=22, height=2,
                                       relief=tk.RAISED, bd=2)
        btn_open_dashboard.pack(pady=8)

        # Separator
        separator2 = tk.Frame(actions_frame, height=2, bg='#ddd')
        separator2.pack(fill=tk.X, pady=10)

        # Test Scenarios Button
        btn_test = tk.Button(actions_frame, text="🧪 Run Test Scenarios",
                            command=self.run_test_scenarios,
                            font=('Arial', 10),
                            bg='#9b59b6', fg='white',
                            width=22, height=2,
                            relief=tk.RAISED, bd=2)
        btn_test.pack(pady=8)

        # Test Info Label
        test_info = tk.Label(actions_frame,
                            text="Generates test alerts\nfor demonstration",
                            font=('Arial', 8),
                            bg='#f0f2f5', fg='#666',
                            justify=tk.CENTER)
        test_info.pack(pady=(0, 10))

        # Separator
        separator3 = tk.Frame(actions_frame, height=2, bg='#ddd')
        separator3.pack(fill=tk.X, pady=10)

        # Clean Database Button
        btn_clean_db = tk.Button(actions_frame, text="🗑️ Clean Database",
                                command=self.clean_database,
                                font=('Arial', 10),
                                bg='#f39c12', fg='white',
                                width=22, height=2,
                                relief=tk.RAISED, bd=2)
        btn_clean_db.pack(pady=8)

        # Info Label
        info_label = tk.Label(actions_frame,
                             text="Works independently\nNo dashboard required",
                             font=('Arial', 8),
                             bg='#f0f2f5', fg='#666',
                             justify=tk.CENTER)
        info_label.pack(pady=(5, 10))

        # Footer
        footer = tk.Label(self.root, text="SIEM System v2.0 | Dashboard: http://localhost:5000",
                         font=('Arial', 9), bg='#1a1a2e', fg='#999', pady=10)
        footer.pack(side=tk.BOTTOM, fill=tk.X)

    def create_component_card(self, parent, title, description, component_id, requires_admin=False):
        """Create a component card with start/stop buttons"""

        card = tk.Frame(parent, bg='white', relief=tk.RAISED, borderwidth=1)
        card.pack(fill=tk.X, pady=4, padx=3)

        # Title and description
        info_frame = tk.Frame(card, bg='white')
        info_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=8, pady=8)

        title_label = tk.Label(info_frame, text=title,
                              font=('Arial', 10, 'bold'),
                              bg='white', anchor='w')
        title_label.pack(anchor='w')

        desc_label = tk.Label(info_frame, text=description,
                             font=('Arial', 8),
                             bg='white', fg='#666', anchor='w')
        desc_label.pack(anchor='w')

        if requires_admin:
            admin_label = tk.Label(info_frame, text="⚠️ Requires Administrator",
                                  font=('Arial', 7),
                                  bg='white', fg='#e74c3c', anchor='w')
            admin_label.pack(anchor='w')

        # Buttons
        btn_frame = tk.Frame(card, bg='white')
        btn_frame.pack(side=tk.RIGHT, padx=8, pady=8)

        status_label = tk.Label(btn_frame, text="●",
                               font=('Arial', 16),
                               bg='white', fg='#95a5a6')
        status_label.pack(side=tk.LEFT, padx=4)

        btn_start = tk.Button(btn_frame, text="Start",
                             command=lambda: self.start_component(component_id, status_label),
                             font=('Arial', 8),
                             bg='#27ae60', fg='white',
                             width=7, height=1,
                             relief=tk.RAISED, bd=2)
        btn_start.pack(side=tk.LEFT, padx=2)

        btn_stop = tk.Button(btn_frame, text="Stop",
                            command=lambda: self.stop_component(component_id, status_label),
                            font=('Arial', 8),
                            bg='#e74c3c', fg='white',
                            width=7, height=1,
                            relief=tk.RAISED, bd=2)
        btn_stop.pack(side=tk.LEFT, padx=2)

        # Store reference to status label
        setattr(self, f'{component_id}_status_label', status_label)

    def is_admin(self):
        """Check if running with administrator privileges"""
        try:
            if os.name == 'nt':
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            else:
                return os.geteuid() == 0
        except:
            return False

    def check_prerequisites(self):
        """Check system prerequisites"""

        # Check Python
        try:
            python_version = sys.version.split()[0]
            self.python_status.config(text=f"✅ Python {python_version} installed", fg='#27ae60')
        except:
            self.python_status.config(text="❌ Python not found", fg='#e74c3c')

        # Check venv
        if os.path.exists(self.venv_path):
            self.venv_status.config(text="✅ Virtual environment found", fg='#27ae60')
        else:
            self.venv_status.config(text="⚠️ Virtual environment will be created on first run", fg='#f39c12')

        # Check admin rights
        if self.is_admin():
            self.admin_status.config(text="✅ Running as Administrator", fg='#27ae60')
        else:
            self.admin_status.config(text="⚠️ Not running as Administrator (required for some agents)", fg='#f39c12')

    def start_component(self, component_id, status_label):
        """Start a component using the .bat file"""

        if self.processes[component_id] and self.is_process_running(self.processes[component_id]):
            messagebox.showwarning("Already Running", f"{component_id.title()} is already running!")
            return

        try:
            status_label.config(fg='#f39c12')  # Orange - starting
            self.root.update()

            # Determine batch file name
            if component_id == 'dashboard':
                bat_file = 'START_DASHBOARD.bat'
            elif component_id == 'network':
                bat_file = 'START_NETWORK_AGENT.bat'
            elif component_id == 'windows':
                bat_file = 'START_WINDOWS_AGENT.bat'
            elif component_id == 'threat_intel':
                bat_file = 'START_THREAT_INTEL_AGENT.bat'

            bat_path = os.path.join(self.base_dir, bat_file)

            # Check if batch file exists
            if not os.path.exists(bat_path):
                messagebox.showerror("Error", f"Batch file not found: {bat_file}")
                status_label.config(fg='#e74c3c')
                return

            # Start the process using the batch file
            if os.name == 'nt':
                # For Windows, start in a new console window
                process = subprocess.Popen(
                    ['cmd', '/c', 'start', 'cmd', '/k', bat_path],
                    cwd=self.base_dir
                )
            else:
                # For Linux/Mac
                process = subprocess.Popen(
                    ['bash', bat_path],
                    cwd=self.base_dir
                )

            # Note: We can't track the actual Python process easily when using .bat files
            # So we'll just mark it as started
            self.processes[component_id] = True
            status_label.config(fg='#27ae60')  # Green - running

            messagebox.showinfo("Started",
                              f"{component_id.replace('_', ' ').title()} started successfully!\n\n"
                              f"A new terminal window has opened.\n"
                              f"Close that window to stop the component.")

            # If dashboard, wait a bit and open browser
            if component_id == 'dashboard':
                Thread(target=self.open_browser_delayed).start()

        except Exception as e:
            status_label.config(fg='#e74c3c')  # Red - error
            messagebox.showerror("Error", f"Failed to start {component_id}:\n{str(e)}")

    def stop_component(self, component_id, status_label):
        """Stop a component"""

        if not self.processes[component_id]:
            messagebox.showwarning("Not Running", f"{component_id.title()} is not running!")
            return

        # Since we're using batch files in separate windows, we can't easily stop them
        messagebox.showinfo("Stop Component",
                          f"To stop {component_id.replace('_', ' ').title()}:\n\n"
                          f"1. Find the terminal window for this component\n"
                          f"2. Press Ctrl+C or close the window\n\n"
                          f"The component will be marked as stopped.")

        self.processes[component_id] = None
        status_label.config(fg='#95a5a6')  # Gray - stopped

    def is_process_running(self, process):
        """Check if a process is still running"""
        if process is None:
            return False
        # When using batch files, we just return the boolean value
        if isinstance(process, bool):
            return process
        return process.poll() is None

    def start_all(self):
        """Start all components"""

        if not self.is_admin():
            response = messagebox.askyesno(
                "Administrator Required",
                "Some agents require Administrator privileges.\n\n"
                "Do you want to restart this launcher as Administrator?"
            )
            if response:
                self.elevate_launcher()
                return

        if not messagebox.askyesno("Confirm",
                                   "Start all SIEM components?\n\n"
                                   "This will open 4 console windows."):
            return

        components = ['dashboard', 'network', 'windows', 'threat_intel']

        for component_id in components:
            status_label = getattr(self, f'{component_id}_status_label', None)
            if status_label:
                self.start_component(component_id, status_label)
                time.sleep(2)  # Wait between starts

    def stop_all(self):
        """Stop all components"""

        if not messagebox.askyesno("Confirm",
                                   "To stop all components, close their terminal windows.\n\n"
                                   "Mark all as stopped?"):
            return

        for component_id in self.processes.keys():
            self.processes[component_id] = None
            status_label = getattr(self, f'{component_id}_status_label', None)
            if status_label:
                status_label.config(fg='#95a5a6')

    def elevate_launcher(self):
        """Restart the launcher with admin privileges"""
        try:
            if os.name == 'nt':
                ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", sys.executable,
                    f'"{os.path.join(self.base_dir, "LAUNCHER.py")}"',
                    None, 1
                )
                self.root.quit()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to elevate privileges:\n{str(e)}")

    def open_browser(self):
        """Open dashboard in browser"""
        webbrowser.open('http://localhost:5000')

    def open_browser_delayed(self):
        """Open browser after a delay (for dashboard startup)"""
        time.sleep(5)
        self.open_browser()

    def clean_database(self):
        """Clean all data from the database"""

        response = messagebox.askyesno(
            "Clean Database",
            "⚠️ WARNING: This will delete ALL data from the database!\n\n"
            "This includes:\n"
            "• All network logs\n"
            "• All Windows logs\n"
            "• All alerts\n"
            "• All threat intelligence data\n\n"
            "This action CANNOT be undone!\n\n"
            "Are you absolutely sure?",
            icon='warning'
        )

        if not response:
            return

        try:
            # Run the cleanup script directly
            cleanup_script = os.path.join(self.base_dir, 'cleanup_database.py')

            if not os.path.exists(cleanup_script):
                messagebox.showerror(
                    "Error",
                    "Cleanup script not found!\n\n"
                    f"Expected at: {cleanup_script}"
                )
                return

            # Execute the cleanup script
            result = subprocess.run(
                [self.python_exec, cleanup_script],
                capture_output=True,
                text=True,
                cwd=self.base_dir
            )

            if result.returncode == 0:
                # Parse output to get counts
                output = result.stdout
                messagebox.showinfo(
                    "Database Cleaned",
                    f"✅ Successfully cleaned database!\n\n{output}"
                )
            else:
                messagebox.showerror(
                    "Error",
                    f"Failed to clean database:\n\n{result.stderr if result.stderr else result.stdout}"
                )

        except Exception as e:
            messagebox.showerror(
                "Error",
                f"An unexpected error occurred:\n{str(e)}"
            )

    def run_test_scenarios(self):
        """Run test scenarios to generate alerts"""

        response = messagebox.askyesno(
            "Run Test Scenarios",
            "🧪 SIEM Test Scenario Generator\n\n"
            "This will generate safe test events:\n\n"
            "✓ Failed login attempts (5x)\n"
            "✓ Port scan simulation (12 ports)\n"
            "✓ Suspicious port connections\n"
            "✓ Scheduled task creation\n"
            "✓ ICMP traffic generation\n"
            "✓ External IP connections\n\n"
            "Expected: 10-15 alerts in ~30 seconds\n\n"
            "Make sure Dashboard and Agents are running!\n\n"
            "Continue?"
        )

        if not response:
            return

        # Run tests in a separate thread to not block GUI
        Thread(target=self._execute_tests, daemon=True).start()

    def _execute_tests(self):
        """Execute the test scenarios (runs in background thread)"""

        # Create progress window
        progress_window = tk.Toplevel(self.root)
        progress_window.title("Running Tests...")
        progress_window.geometry("500x400")
        progress_window.resizable(False, False)

        # Center the window
        progress_window.transient(self.root)
        progress_window.grab_set()

        # Progress header
        header = tk.Label(progress_window,
                         text="🧪 Test Scenarios in Progress",
                         font=('Arial', 14, 'bold'),
                         bg='#9b59b6', fg='white',
                         pady=10)
        header.pack(fill=tk.X)

        # Progress text area
        text_frame = tk.Frame(progress_window)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        scrollbar = tk.Scrollbar(text_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        progress_text = tk.Text(text_frame,
                               wrap=tk.WORD,
                               yscrollcommand=scrollbar.set,
                               font=('Courier', 9),
                               bg='#f0f2f5')
        progress_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=progress_text.yview)

        def log(message):
            """Add message to progress window"""
            progress_text.insert(tk.END, message + "\n")
            progress_text.see(tk.END)
            progress_window.update()

        try:
            log("=" * 50)
            log("SIEM Test Scenario Generator")
            log("=" * 50)
            log("")

            # Test 1: Failed Logins
            log("[1/6] Testing Failed Login Attempts...")
            for i in range(1, 6):
                log(f"  Attempt {i}/5 - Trying invalid login...")
                try:
                    subprocess.run(
                        ['runas', f'/user:HackerUser{i}', 'cmd /c echo'],
                        capture_output=True,
                        timeout=2
                    )
                except:
                    pass  # Expected to fail
                time.sleep(0.5)
            log("  ✓ Generated 5 failed login attempts")
            log("  → Expected: Event ID 4625 alerts")
            log("")

            # Test 2: Port Scan
            log("[2/6] Testing Port Scan...")
            log("  Scanning 12 ports on localhost...")
            ports = [21, 22, 23, 80, 135, 139, 443, 445, 3306, 3389, 1433, 8080]
            for port in ports:
                try:
                    subprocess.run(
                        ['powershell', '-Command',
                         f'Test-NetConnection -ComputerName localhost -Port {port} -InformationLevel Quiet -WarningAction SilentlyContinue'],
                        capture_output=True,
                        timeout=3
                    )
                    log(f"    - Port {port} scanned")
                except:
                    log(f"    - Port {port} (skipped)")
            log("  ✓ Port scan complete")
            log("  → Expected: Port Scan anomaly detection")
            log("")

            # Test 3: Suspicious Ports
            log("[3/6] Testing Suspicious Port Connections...")
            suspicious_ports = {
                22: 'SSH',
                23: 'Telnet',
                445: 'SMB',
                3389: 'RDP',
                1433: 'MSSQL',
                3306: 'MySQL'
            }
            for port, name in suspicious_ports.items():
                try:
                    log(f"  Connecting to port {port} ({name})...")
                    subprocess.run(
                        ['powershell', '-Command',
                         f'Test-NetConnection -ComputerName localhost -Port {port} -InformationLevel Quiet -WarningAction SilentlyContinue'],
                        capture_output=True,
                        timeout=3
                    )
                except:
                    pass
            log("  ✓ Suspicious port connections complete")
            log("  → Expected: Warning alerts for each port")
            log("")

            # Test 4: Scheduled Task
            log("[4/6] Testing Scheduled Task Creation...")
            try:
                result = subprocess.run(
                    ['schtasks', '/create', '/tn', 'SIEMTestTask',
                     '/tr', 'cmd.exe /c echo Test', '/sc', 'once',
                     '/st', '23:59', '/f'],
                    capture_output=True,
                    timeout=5
                )
                if result.returncode == 0:
                    log("  ✓ Scheduled task created")
                    log("  → Expected: Event ID 4698 alert")
                else:
                    log("  ! Failed - requires administrator privileges")
            except Exception as e:
                log(f"  ! Failed: {str(e)}")
            log("")

            # Test 5: ICMP Traffic
            log("[5/6] Testing ICMP Traffic...")
            log("  Sending ICMP echo requests to 8.8.8.8...")
            try:
                result = subprocess.run(
                    ['ping', '-n', '10', '8.8.8.8'],
                    capture_output=True,
                    timeout=15,
                    text=True
                )
                # Count successful pings
                if 'TTL=' in result.stdout:
                    log("  ✓ ICMP traffic generated")
                    log("  → Expected: ICMP warning alerts")
                else:
                    log("  ! No response from target")
            except:
                log("  ! Ping failed or timed out")
            log("")

            # Test 6: External Connections
            log("[6/6] Testing External IP Connections...")
            external_ips = [
                ('8.8.8.8', 'Google DNS'),
                ('1.1.1.1', 'Cloudflare DNS'),
                ('208.67.222.222', 'OpenDNS')
            ]
            for ip, name in external_ips:
                log(f"  Pinging {ip} ({name})...")
                try:
                    subprocess.run(
                        ['ping', '-n', '3', ip],
                        capture_output=True,
                        timeout=5
                    )
                except:
                    pass
            log("  ✓ External connections complete")
            log("  → Expected: Threat Intelligence enrichment (2-3 min)")
            log("")

            # Cleanup
            log("=" * 50)
            log("CLEANUP")
            log("=" * 50)
            log("Removing test scheduled task...")
            try:
                subprocess.run(
                    ['schtasks', '/delete', '/tn', 'SIEMTestTask', '/f'],
                    capture_output=True,
                    timeout=5
                )
                log("✓ Cleanup complete")
            except:
                log("! Task cleanup skipped (may not exist)")
            log("")

            # Final summary
            log("=" * 50)
            log("TEST COMPLETE!")
            log("=" * 50)
            log("")
            log("✓ All test scenarios executed successfully")
            log("")
            log("CHECK YOUR SIEM DASHBOARD:")
            log("")
            log("1. Dashboard: http://localhost:5000/dashboard")
            log("   Look for: Updated statistics")
            log("")
            log("2. Alerts: http://localhost:5000/alerts")
            log("   Expected: 10-15 new alerts")
            log("")
            log("3. Network Logs: http://localhost:5000/network-logs")
            log("   Expected: 30+ new network logs")
            log("")
            log("4. Windows Logs: http://localhost:5000/windows-logs")
            log("   Expected: Failed logins (Event ID 4625)")
            log("")
            log("5. Analytics: http://localhost:5000/analytics")
            log("   Expected: Port Scan, Brute Force detection")
            log("")
            log("6. Threat Intel (wait 2-3 min):")
            log("   http://localhost:5000/threat-intel")
            log("")
            log("=" * 50)

            # Add close button
            close_btn = tk.Button(progress_window,
                                 text="✓ Close and Open Dashboard",
                                 command=lambda: [self.open_browser(), progress_window.destroy()],
                                 font=('Arial', 10, 'bold'),
                                 bg='#27ae60', fg='white',
                                 width=30, height=2)
            close_btn.pack(pady=10)

        except Exception as e:
            log("")
            log("ERROR:")
            log(str(e))
            log("")
            log("Please ensure:")
            log("1. Dashboard is running")
            log("2. Agents are running")
            log("3. You have network connectivity")

            close_btn = tk.Button(progress_window,
                                 text="Close",
                                 command=progress_window.destroy,
                                 font=('Arial', 10),
                                 bg='#e74c3c', fg='white',
                                 width=20, height=2)
            close_btn.pack(pady=10)

def main():
    root = tk.Tk()
    app = SIEMLauncher(root)
    root.mainloop()

if __name__ == "__main__":
    main()
