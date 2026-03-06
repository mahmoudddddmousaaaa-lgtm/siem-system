from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from core.database import db, init_db, User, NetworkLog, WindowsLog, Alert, ThreatIntelligence
from datetime import datetime, timedelta
from sqlalchemy import func
from core.analytics import SecurityAnalytics
from core.agent_manager import agent_manager

import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'

# Use absolute path for database to avoid Flask instance folder confusion
db_path = os.path.abspath('siem.db')
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{db_path}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Disable caching for all responses
@app.after_request
def add_header(response):
    """Add headers to disable caching"""
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, post-check=0, pre-check=0, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '-1'
    return response

init_db(app)

# Custom Jinja2 filter for 12-hour time format
@app.template_filter('time12')
def format_time_12hour(value):
    """Convert datetime to 12-hour format"""
    if value is None:
        return ""
    return value.strftime('%Y-%m-%d %I:%M:%S %p')

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password):
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'error')

    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    # Get statistics
    total_network_logs = NetworkLog.query.count()
    total_windows_logs = WindowsLog.query.count()
    total_alerts = Alert.query.filter_by(resolved=False).count()
    malicious_ips = ThreatIntelligence.query.filter_by(is_malicious=True).count()

    # Get recent logs (last 24 hours)
    yesterday = datetime.utcnow() - timedelta(days=1)
    recent_network_logs = NetworkLog.query.filter(NetworkLog.timestamp >= yesterday).count()
    recent_windows_logs = WindowsLog.query.filter(WindowsLog.timestamp >= yesterday).count()

    # Get recent alerts
    recent_alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(10).all()

    # Get critical network logs
    critical_network = NetworkLog.query.filter_by(severity='critical').order_by(NetworkLog.timestamp.desc()).limit(5).all()

    # Get error windows logs
    error_windows = WindowsLog.query.filter_by(level='Error').order_by(WindowsLog.timestamp.desc()).limit(5).all()

    return render_template('dashboard.html',
                         total_network_logs=total_network_logs,
                         total_windows_logs=total_windows_logs,
                         total_alerts=total_alerts,
                         malicious_ips=malicious_ips,
                         recent_network_logs=recent_network_logs,
                         recent_windows_logs=recent_windows_logs,
                         recent_alerts=recent_alerts,
                         critical_network=critical_network,
                         error_windows=error_windows)

@app.route('/network-logs')
@login_required
def network_logs():
    page = request.args.get('page', 1, type=int)
    logs = NetworkLog.query.order_by(NetworkLog.timestamp.desc()).paginate(page=page, per_page=50)
    return render_template('network_logs.html', logs=logs)

@app.route('/windows-logs')
@login_required
def windows_logs():
    page = request.args.get('page', 1, type=int)
    logs = WindowsLog.query.order_by(WindowsLog.timestamp.desc()).paginate(page=page, per_page=50)
    return render_template('windows_logs.html', logs=logs)

@app.route('/alerts')
@login_required
def alerts():
    page = request.args.get('page', 1, type=int)
    alerts_list = Alert.query.order_by(Alert.timestamp.desc()).paginate(page=page, per_page=50)
    return render_template('alerts.html', alerts=alerts_list)

@app.route('/threat-intel')
@login_required
def threat_intel():
    page = request.args.get('page', 1, type=int)
    intel_data = ThreatIntelligence.query.order_by(ThreatIntelligence.last_checked.desc()).paginate(page=page, per_page=50)
    return render_template('threat_intel.html', intel_data=intel_data)

@app.route('/analytics')
@login_required
def analytics():
    # Get all analytics data
    top_talkers = SecurityAnalytics.analyze_top_talkers(limit=10)
    protocol_dist = SecurityAnalytics.analyze_protocol_distribution()
    suspicious_events = SecurityAnalytics.analyze_suspicious_events()
    external_conns = SecurityAnalytics.analyze_external_connections()
    anomalies = SecurityAnalytics.detect_anomalies()
    timeline = SecurityAnalytics.get_traffic_timeline(hours=24)

    return render_template('analytics.html',
                         top_talkers=top_talkers,
                         protocol_dist=protocol_dist,
                         suspicious_events=suspicious_events,
                         external_conns=external_conns,
                         anomalies=anomalies,
                         timeline=timeline)

@app.route('/api/agent/network', methods=['POST'])
def receive_network_log():
    data = request.get_json()
    log = NetworkLog(
        source_ip=data.get('source_ip'),
        destination_ip=data.get('destination_ip'),
        source_port=data.get('source_port'),
        destination_port=data.get('destination_port'),
        protocol=data.get('protocol'),
        packet_size=data.get('packet_size'),
        severity=data.get('severity', 'info'),
        description=data.get('description')
    )
    db.session.add(log)

    # Create alert if critical
    if data.get('severity') == 'critical':
        alert = Alert(
            alert_type='network',
            severity='critical',
            title=f"Critical network activity from {data.get('source_ip')}",
            description=data.get('description')
        )
        db.session.add(alert)

    db.session.commit()
    return jsonify({'status': 'success'}), 200

@app.route('/api/agent/windows', methods=['POST'])
def receive_windows_log():
    data = request.get_json()
    log = WindowsLog(
        event_id=data.get('event_id'),
        source=data.get('source'),
        level=data.get('level'),
        category=data.get('category'),
        message=data.get('message'),
        computer_name=data.get('computer_name')
    )
    db.session.add(log)

    # Create alert if error or critical
    if data.get('level') in ['Error', 'Critical']:
        alert = Alert(
            alert_type='system',
            severity=data.get('level').lower(),
            title=f"System {data.get('level')}: Event ID {data.get('event_id')}",
            description=data.get('message')
        )
        db.session.add(alert)

    db.session.commit()
    return jsonify({'status': 'success'}), 200

@app.route('/api/agent/threat-intel', methods=['POST'])
def receive_threat_intel():
    data = request.get_json()

    # Check if IP already exists
    existing = ThreatIntelligence.query.filter_by(ip_address=data.get('ip_address')).first()

    if existing:
        # Update existing record
        existing.threat_score = data.get('threat_score', 0)
        existing.threat_category = data.get('threat_category')
        existing.is_malicious = data.get('is_malicious', False)
        existing.country = data.get('country')
        existing.city = data.get('city')
        existing.isp = data.get('isp')
        existing.asn = data.get('asn')
        existing.is_vpn = data.get('is_vpn', False)
        existing.is_proxy = data.get('is_proxy', False)
        existing.is_tor = data.get('is_tor', False)
        existing.reports_count = data.get('reports_count', 0)
        existing.last_checked = datetime.utcnow()
    else:
        # Create new record
        intel = ThreatIntelligence(
            ip_address=data.get('ip_address'),
            threat_score=data.get('threat_score', 0),
            threat_category=data.get('threat_category'),
            is_malicious=data.get('is_malicious', False),
            country=data.get('country'),
            city=data.get('city'),
            isp=data.get('isp'),
            asn=data.get('asn'),
            is_vpn=data.get('is_vpn', False),
            is_proxy=data.get('is_proxy', False),
            is_tor=data.get('is_tor', False),
            reports_count=data.get('reports_count', 0)
        )
        db.session.add(intel)

    db.session.commit()
    return jsonify({'status': 'success'}), 200

# Agent Management Routes
@app.route('/agents')
@login_required
def agents():
    return render_template('agents.html')

@app.route('/api/agents/status')
@login_required
def get_agents_status():
    """Get status of all agents"""
    status = agent_manager.get_all_status()
    return jsonify(status)

@app.route('/api/agents/<agent_type>/start', methods=['POST'])
@login_required
def start_agent(agent_type):
    """Start a specific agent"""
    result = agent_manager.start_agent(agent_type)
    return jsonify(result)

@app.route('/api/agents/<agent_type>/stop', methods=['POST'])
@login_required
def stop_agent(agent_type):
    """Stop a specific agent"""
    result = agent_manager.stop_agent(agent_type)
    return jsonify(result)

@app.route('/api/agents/<agent_type>/restart', methods=['POST'])
@login_required
def restart_agent(agent_type):
    """Restart a specific agent"""
    result = agent_manager.restart_agent(agent_type)
    return jsonify(result)

# Real-time data API endpoints
@app.route('/api/dashboard/stats')
@login_required
def get_dashboard_stats():
    """Get real-time dashboard statistics"""
    total_network_logs = NetworkLog.query.count()
    total_windows_logs = WindowsLog.query.count()
    total_alerts = Alert.query.filter_by(resolved=False).count()

    yesterday = datetime.utcnow() - timedelta(days=1)
    recent_network_logs = NetworkLog.query.filter(NetworkLog.timestamp >= yesterday).count()
    recent_windows_logs = WindowsLog.query.filter(WindowsLog.timestamp >= yesterday).count()

    return jsonify({
        'total_network_logs': total_network_logs,
        'total_windows_logs': total_windows_logs,
        'total_alerts': total_alerts,
        'recent_network_logs': recent_network_logs,
        'recent_windows_logs': recent_windows_logs
    })

@app.route('/api/dashboard/recent-alerts')
@login_required
def get_recent_alerts():
    """Get recent alerts for real-time updates"""
    alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(10).all()
    return jsonify([{
        'id': alert.id,
        'title': alert.title,
        'description': alert.description,
        'severity': alert.severity,
        'timestamp': alert.timestamp.isoformat(),
        'resolved': alert.resolved
    } for alert in alerts])

@app.route('/api/dashboard/recent-logs')
@login_required
def get_recent_logs():
    """Get recent logs for real-time updates"""
    network_logs = NetworkLog.query.order_by(NetworkLog.timestamp.desc()).limit(5).all()
    windows_logs = WindowsLog.query.order_by(WindowsLog.timestamp.desc()).limit(5).all()

    return jsonify({
        'network': [{
            'timestamp': log.timestamp.isoformat(),
            'source_ip': log.source_ip,
            'destination_ip': log.destination_ip,
            'protocol': log.protocol,
            'severity': log.severity
        } for log in network_logs],
        'windows': [{
            'timestamp': log.timestamp.isoformat(),
            'event_id': log.event_id,
            'source': log.source,
            'level': log.level,
            'message': log.message[:100]
        } for log in windows_logs]
    })

# Data Cleanup Routes
@app.route('/api/cleanup/network-logs', methods=['POST'])
@login_required
def cleanup_network_logs():
    """Delete all network logs"""
    try:
        count = NetworkLog.query.delete()
        db.session.commit()
        return jsonify({'success': True, 'message': f'Deleted {count} network logs', 'count': count})
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Error: {str(e)}'}), 500

@app.route('/api/cleanup/windows-logs', methods=['POST'])
@login_required
def cleanup_windows_logs():
    """Delete all Windows logs"""
    try:
        count = WindowsLog.query.delete()
        db.session.commit()
        return jsonify({'success': True, 'message': f'Deleted {count} Windows logs', 'count': count})
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Error: {str(e)}'}), 500

@app.route('/api/cleanup/alerts', methods=['POST'])
@login_required
def cleanup_alerts():
    """Delete all alerts"""
    try:
        count = Alert.query.delete()
        db.session.commit()
        return jsonify({'success': True, 'message': f'Deleted {count} alerts', 'count': count})
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Error: {str(e)}'}), 500

@app.route('/api/cleanup/all', methods=['POST'])
@login_required
def cleanup_all_data():
    """Delete all logs and alerts"""
    try:
        network_count = NetworkLog.query.delete()
        windows_count = WindowsLog.query.delete()
        alerts_count = Alert.query.delete()
        db.session.commit()

        total = network_count + windows_count + alerts_count
        return jsonify({
            'success': True,
            'message': f'Deleted all data: {network_count} network logs, {windows_count} Windows logs, {alerts_count} alerts',
            'counts': {
                'network': network_count,
                'windows': windows_count,
                'alerts': alerts_count,
                'total': total
            }
        })
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Error: {str(e)}'}), 500

@app.route('/api/cleanup/threat-intel', methods=['POST'])
@login_required
def cleanup_threat_intel():
    """Delete all threat intelligence data"""
    try:
        count = ThreatIntelligence.query.delete()
        db.session.commit()
        return jsonify({'success': True, 'message': f'Deleted {count} threat intelligence records', 'count': count})
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Error: {str(e)}'}), 500

# Threat Intelligence API Routes
@app.route('/api/threat-intel/lookup/<ip>')
@login_required
def lookup_threat_intel(ip):
    """Lookup threat intelligence for specific IP"""
    intel = ThreatIntelligence.query.filter_by(ip_address=ip).first()

    if intel:
        return jsonify({
            'success': True,
            'data': {
                'ip_address': intel.ip_address,
                'threat_score': intel.threat_score,
                'is_malicious': intel.is_malicious,
                'threat_category': intel.threat_category,
                'country': intel.country,
                'city': intel.city,
                'isp': intel.isp,
                'asn': intel.asn,
                'is_vpn': intel.is_vpn,
                'is_proxy': intel.is_proxy,
                'is_tor': intel.is_tor,
                'reports_count': intel.reports_count,
                'last_checked': intel.last_checked.isoformat(),
                'first_seen': intel.first_seen.isoformat()
            }
        })
    else:
        return jsonify({'success': False, 'message': 'No threat intelligence data found for this IP'}), 404

@app.route('/api/threat-intel/stats')
@login_required
def get_threat_intel_stats():
    """Get threat intelligence statistics"""
    total_ips = ThreatIntelligence.query.count()
    malicious_ips = ThreatIntelligence.query.filter_by(is_malicious=True).count()
    high_risk_ips = ThreatIntelligence.query.filter(ThreatIntelligence.threat_score > 75).count()

    return jsonify({
        'total_ips': total_ips,
        'malicious_ips': malicious_ips,
        'high_risk_ips': high_risk_ips
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
