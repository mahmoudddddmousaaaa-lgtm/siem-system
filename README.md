# SIEM System

A comprehensive Security Information and Event Management (SIEM) system for monitoring network traffic, Windows events, and threat intelligence.

## Quick Start

**Run as Administrator:**
```bash
LAUNCHER.bat
```

Click "Start All" to launch all components.

## Features

- **Network Monitoring** - Capture and analyze network traffic
- **Windows Event Logs** - Monitor system, application, and security logs
- **Threat Intelligence** - Check IP reputation against threat databases
- **Web Dashboard** - Real-time monitoring and alerts
- **Agent Control** - Start/stop data collection on demand

## Documentation

📖 **All documentation is in the [`docs/`](docs/) folder**

- [**FINAL_SYSTEM_GUIDE.md**](docs/FINAL_SYSTEM_GUIDE.md) - Complete usage guide ⭐ START HERE
- [**LAUNCHER_GUIDE.md**](docs/LAUNCHER_GUIDE.md) - GUI launcher reference
- [**FIXES_APPLIED.md**](docs/FIXES_APPLIED.md) - Technical changes
- [**CLEANUP_SUMMARY.md**](docs/CLEANUP_SUMMARY.md) - Initial improvements

## Requirements

- Windows 10/11
- Python 3.8+
- Administrator privileges (for agents)
- Npcap/WinPcap (for network capture)

## System Architecture

```
┌─────────────────────────────────────────┐
│           Dashboard (Flask)             │
│  - Login Interface                      │
│  - Data Analysis & Visualization        │
│  - Alert Management                     │
│  - SQLite Database                      │
└────────────┬────────────────────────────┘
             │ REST API
             │
     ┌───────┴────────┐
     │                │
┌────▼─────┐    ┌────▼──────┐
│ Network  │    │ Windows   │
│  Agent   │    │  Agent    │
│          │    │           │
│ (Scapy)  │    │ (pywin32) │
└──────────┘    └───────────┘
```

## Installation

### Prerequisites
- Python 3.8 or higher
- Windows OS (for Windows Agent)
- Administrator/Root privileges (for packet capture)

### Setup

1. **Install Dependencies**
```bash
pip install -r requirements.txt
```

2. **Install Npcap (Windows) or libpcap (Linux)**
   - Windows: Download and install [Npcap](https://npcap.com/#download)
   - Linux: `sudo apt-get install libpcap-dev`

## Usage

### 1. Start the Dashboard

```bash
python app.py
```

The dashboard will be available at `http://localhost:5000`

**Default Login Credentials:**
- Username: `admin`
- Password: `admin123`

### 2. Start the Network Agent

**Windows (Run as Administrator):**
```bash
python network_agent.py
```

**Linux:**
```bash
sudo python3 network_agent.py
```

### 3. Start the Windows Agent (Windows only)

**Run as Administrator:**
```bash
python windows_agent.py
```

## Dashboard Features

### Login Page
- Secure authentication with password hashing
- Beautiful gradient background with animated pattern
- Shield icon branding

### Main Dashboard
- **Statistics Cards**: Real-time counts of network logs, Windows logs, and alerts
- **Recent Alerts**: Latest security alerts with severity indicators
- **Critical Network Activity**: Table of suspicious network connections
- **System Errors**: Recent Windows system errors
- **Live Monitoring Indicator**: Shows system status

### Network Logs Page
- Complete history of network traffic
- Source/Destination IP and ports
- Protocol information
- Severity levels (info, warning, critical)
- Pagination support

### Windows Logs Page
- Windows Event Log entries
- Event IDs and sources
- Severity levels
- Computer name tracking
- Full event messages

### Alerts Page
- Consolidated view of all security alerts
- Alert type classification (network/system)
- Resolution status tracking
- Detailed descriptions

## Project Structure

See `PROJECT_STRUCTURE.md` for detailed information about the organized folder structure.

```
siem_system/
├── agents/          # All monitoring agents
├── core/            # Core application logic
├── static/          # CSS, JavaScript
├── templates/       # HTML templates
├── docs/            # Documentation (EN/AR)
└── app.py          # Main application
```

## Configuration

### Network Agent Configuration
Edit `agents/network_agent.py`:

```python
DASHBOARD_URL = "http://localhost:5000/api/agent/network"
INTERFACE = None  # None = all interfaces, or specify interface name
SUSPICIOUS_PORTS = [22, 23, 445, 3389, 1433, 3306]  # Add/remove ports
```

### Windows Agent Configuration
Edit `agents/windows_agent.py`:

```python
DASHBOARD_URL = "http://localhost:5000/api/agent/windows"
POLL_INTERVAL = 5  # seconds between checks
LOG_TYPES = ['System', 'Application', 'Security']  # Event log types to monitor
```

### Threat Intelligence Agent Configuration
Edit `agents/threat_intel_agent.py`:

```python
CHECK_INTERVAL = 600  # Check every 10 minutes
LOOKBACK_MINUTES = 30  # Analyze last 30 minutes
CACHE_HOURS = 24  # Cache results for 24 hours
ABUSEIPDB_API_KEY = ""  # Optional API key for better data
```

### Dashboard Configuration
Edit `app.py`:

```python
app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'
```

## Security Features

- Password hashing with Werkzeug
- Flask-Login session management
- API endpoints for agent communication
- Automatic alert generation for:
  - Failed login attempts (Event ID 4625)
  - New user account creation (Event ID 4720)
  - Suspicious port connections
  - Port scanning attempts
  - Service installations
  - Audit log clearing

## Database Schema

The system uses SQLite with the following tables:

- **users**: User authentication
- **network_logs**: Network traffic logs
- **windows_logs**: Windows event logs
- **alerts**: Security alerts

## Troubleshooting

### Network Agent Issues

**"Permission denied" error:**
- Run the script as Administrator (Windows) or with sudo (Linux)

**No packets captured:**
- Install Npcap/libpcap
- Check if network interface is specified correctly
- Ensure firewall allows packet capture

### Windows Agent Issues

**"Cannot connect to dashboard" error:**
- Ensure the dashboard is running on port 5000
- Check the DASHBOARD_URL configuration

**No events detected:**
- Run as Administrator
- Check Windows Event Viewer has events in the monitored logs

### Dashboard Issues

**Login not working:**
- Delete `siem.db` and restart the app to recreate default admin user

**Static files not loading:**
- Ensure `static/` and `templates/` directories exist
- Check file permissions

## Development

### Adding New Alert Rules

Edit `app.py` to add custom alert logic:

```python
# In receive_network_log() or receive_windows_log()
if <your_condition>:
    alert = Alert(
        alert_type='network',  # or 'system'
        severity='critical',
        title='Your alert title',
        description='Your alert description'
    )
    db.session.add(alert)
```

### Customizing the Theme

Edit `static/css/style.css` to change colors:

```css
:root {
    --primary-color: #6366f1;
    --primary-dark: #4f46e5;
    /* Add your custom colors */
}
```

## License

This is a demonstration project for educational purposes.

## Future Enhancements

- [ ] User management interface
- [ ] Custom alert rules configuration
- [ ] Email/SMS notifications
- [ ] Log export functionality
- [ ] Advanced filtering and search
- [ ] Real-time graphs and charts
- [ ] Multi-user support with roles
- [ ] HTTPS support
- [ ] Docker containerization
