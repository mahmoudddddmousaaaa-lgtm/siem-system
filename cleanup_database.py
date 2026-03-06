"""
Direct Database Cleanup Script
Can be run standalone or called by the launcher
"""

import os
import sys
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

# Database URI
DATABASE_URI = 'sqlite:///siem.db'

def cleanup_database():
    """Clean all data from the database"""

    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'siem.db')

    # Check if database exists
    if not os.path.exists(db_path):
        print("No database found. Nothing to clean.")
        return {
            'success': True,
            'message': 'No database found',
            'counts': {'network': 0, 'windows': 0, 'alerts': 0, 'threat_intel': 0, 'total': 0}
        }

    try:
        # Create engine and session
        engine = create_engine(DATABASE_URI)
        Session = sessionmaker(bind=engine)
        session = Session()

        # Count records before deletion
        counts = {}

        try:
            # Delete network logs
            result = session.execute(text("DELETE FROM network_log"))
            counts['network'] = result.rowcount
        except Exception:
            counts['network'] = 0

        try:
            # Delete Windows logs
            result = session.execute(text("DELETE FROM windows_log"))
            counts['windows'] = result.rowcount
        except Exception:
            counts['windows'] = 0

        try:
            # Delete alerts
            result = session.execute(text("DELETE FROM alert"))
            counts['alerts'] = result.rowcount
        except Exception:
            counts['alerts'] = 0

        try:
            # Delete threat intelligence
            result = session.execute(text("DELETE FROM threat_intelligence"))
            counts['threat_intel'] = result.rowcount
        except Exception:
            counts['threat_intel'] = 0

        # Commit changes
        session.commit()
        session.close()

        # Calculate total
        counts['total'] = sum([counts['network'], counts['windows'], counts['alerts'], counts['threat_intel']])

        return {
            'success': True,
            'message': f'Successfully deleted all data',
            'counts': counts
        }

    except Exception as e:
        return {
            'success': False,
            'message': f'Error cleaning database: {str(e)}',
            'counts': {'network': 0, 'windows': 0, 'alerts': 0, 'threat_intel': 0, 'total': 0}
        }

if __name__ == "__main__":
    result = cleanup_database()

    if result['success']:
        counts = result['counts']
        print(f"✅ Database cleaned successfully!")
        print(f"\nDeleted:")
        print(f"  • {counts['network']} network logs")
        print(f"  • {counts['windows']} Windows logs")
        print(f"  • {counts['alerts']} alerts")
        print(f"  • {counts['threat_intel']} threat intelligence records")
        print(f"  • Total: {counts['total']} records")
        sys.exit(0)
    else:
        print(f"❌ Error: {result['message']}")
        sys.exit(1)
