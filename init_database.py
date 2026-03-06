"""
Database Initialization Script
Creates a fresh, empty database with all tables
"""

from flask import Flask
from core.database import db, init_db
import os

def initialize_database():
    """Initialize database and create all tables - starts with 0 records"""

    print("=" * 50)
    print("SIEM System - Database Initialization")
    print("=" * 50)
    print()

    # Check if database already exists
    db_path = "siem.db"
    db_exists = os.path.exists(db_path)

    if db_exists:
        print(f"[!] WARNING: Database file found: {db_path}")
        print("[!] This will DELETE the existing database and create a new one!")
        response = input("[?] Continue? (y/N): ")
        if response.lower() != 'y':
            print("[*] Aborted - keeping existing database")
            return
        else:
            print("[*] Deleting old database...")
            os.remove(db_path)
            # Also delete journal files if they exist
            if os.path.exists(f"{db_path}-shm"):
                os.remove(f"{db_path}-shm")
            if os.path.exists(f"{db_path}-wal"):
                os.remove(f"{db_path}-wal")

    # Create Flask app with minimal configuration
    app = Flask(__name__)
    app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'

    # Use absolute path for database to avoid Flask instance folder confusion
    abs_db_path = os.path.abspath('siem.db')
    app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{abs_db_path}'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    print(f"[*] Database path: {abs_db_path}")

    print("[*] Creating database tables...")
    print()

    # Initialize database
    init_db(app)

    print()
    print("=" * 50)
    print("Database Created Successfully!")
    print("=" * 50)
    print()
    print("Tables created:")
    print("  - users (1 admin user)")
    print("  - network_logs (0 records)")
    print("  - windows_logs (0 records)")
    print("  - alerts (0 records)")
    print("  - threat_intelligence (0 records)")
    print()
    print("Default admin credentials:")
    print("  Username: admin")
    print("  Password: admin123")
    print()
    print("[*] Database is ready!")
    print("[*] Start the dashboard and agents to begin collecting data")
    print()

if __name__ == "__main__":
    try:
        initialize_database()
    except Exception as e:
        print(f"[ERROR] Failed to initialize database: {e}")
        import traceback
        traceback.print_exc()
        input("\nPress Enter to exit...")
