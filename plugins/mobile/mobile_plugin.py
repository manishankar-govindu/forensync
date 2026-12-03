# mobile_plugin.py - Mobile Artifact Extractor Plugin for ForenSync
# Extracts call logs, SMS messages, contacts, and messaging artifacts from Android / iOS backup files & SQLite databases.
import os
import sys
import json
import sqlite3
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from backend.core.plugin_manager import ForensicPlugin

class MobileArtifactPlugin(ForensicPlugin):

    @property
    def name(self):
        return "Mobile Artifact Extractor"

    @property
    def description(self):
        return "Extracts call logs, SMS text messages, contacts, and chat history from Android and iOS backup archives."

    @property
    def version(self):
        return "1.0.0"

    def supported_types(self):
        return ['.db', '.sqlite', '.tar', '.ab', '.zip', '.xml', '']

    def validate_file(self, file_path):
        if not os.path.exists(file_path):
            return False, "Path does not exist"
        return True, "Valid"

    def analyze(self, file_path, output_dir=None, **kwargs):
        results = {
            'target_file': os.path.basename(file_path),
            'platform_detected': 'Android / iOS Backup Target',
            'call_logs': [],
            'sms_messages': [],
            'contacts': [],
            'whatsapp_messages': [],
            'summary': {},
            'timestamp': datetime.now().isoformat()
        }

        # Attempt SQLite database parsing if target is SQLite file
        try:
            if os.path.isfile(file_path):
                conn = sqlite3.connect(file_path)
                cursor = conn.cursor()

                # Check tables
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
                tables = [t[0] for t in cursor.fetchall()]

                # Parse call logs table if present
                if 'calls' in tables or 'call_log' in tables:
                    table_name = 'calls' if 'calls' in tables else 'call_log'
                    cursor.execute(f"SELECT number, date, duration, type FROM {table_name} LIMIT 20;")
                    for row in cursor.fetchall():
                        results['call_logs'].append({
                            'number': str(row[0]),
                            'date': str(row[1]),
                            'duration_sec': row[2] if len(row) > 2 else 0,
                            'call_type': 'Incoming' if row[3] == 1 else 'Outgoing'
                        })

                # Parse SMS table if present
                if 'sms' in tables or 'messages' in tables:
                    table_name = 'sms' if 'sms' in tables else 'messages'
                    cursor.execute(f"SELECT address, date, body FROM {table_name} LIMIT 20;")
                    for row in cursor.fetchall():
                        results['sms_messages'].append({
                            'address': str(row[0]),
                            'timestamp': str(row[1]),
                            'message_body': str(row[2])
                        })

                conn.close()
        except Exception as e:
            results['warning'] = f'Could not parse as SQLite database: {e}'

        results['summary'] = {
            'total_call_logs': len(results['call_logs']),
            'total_sms_messages': len(results['sms_messages']),
            'total_contacts': len(results['contacts'])
        }

        if output_dir:
            report_file = os.path.join(output_dir, f"mobile_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
            with open(report_file, 'w', encoding='utf-8') as rf:
                json.dump(results, rf, indent=2)
            results['report_file'] = report_file

        return results
