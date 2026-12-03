# network_artifact_plugin.py - Network & Communication Artifact Analyzer Plugin for ForenSync
# Scans evidence files/folders for real emails, URLs, IP addresses, and SQLite browser/chat tables.

import os
import re
import sys
import json
import sqlite3
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from backend.core.plugin_manager import ForensicPlugin


class NetworkArtifactPlugin(ForensicPlugin):

    @property
    def name(self):
        return "Network & Communication Analyzer"

    @property
    def description(self):
        return "Extracts real network artifacts (emails, URLs, IPs, SQLite browser/chat tables) from evidence files."

    @property
    def version(self):
        return "1.1.0"

    def supported_types(self):
        return ['.db', '.sqlite', '.tar', '.zip', '.txt', '.log', '.dd', '.img', '']

    def validate_file(self, file_path):
        if not os.path.exists(file_path):
            return False, "Path does not exist"
        return True, "Valid"

    def analyze(self, file_path, output_dir=None, **kwargs):
        emails, urls, ips, sqlite_tables = set(), set(), set(), []
        email_re = re.compile(r'\b[a-zA-Z][a-zA-Z0-9._%+\-]{2,30}@[a-zA-Z][a-zA-Z0-9.\-]{1,40}\.[a-zA-Z]{2,8}\b')
        url_re = re.compile(r'https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]{4,200}', re.IGNORECASE)
        ip_re = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')

        targets = []
        if os.path.isdir(file_path):
            for root, _, files in os.walk(file_path):
                for fn in files:
                    targets.append(os.path.join(root, fn))
        else:
            targets.append(file_path)

        for fpath in targets[:50]:
            try:
                with open(fpath, 'rb') as f:
                    header = f.read(16)
                    if header.startswith(b'SQLite format 3'):
                        conn = sqlite3.connect(fpath)
                        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                        conn.close()
                        sqlite_tables.append({'file': os.path.basename(fpath), 'tables': tables})

                    f.seek(0)
                    raw = f.read(16 * 1024 * 1024)  # Cap read at 16MB per file
                text = '\n'.join(re.findall(r'[ -~]{6,}', raw.decode('ascii', errors='ignore')))
                emails.update(email_re.findall(text))
                urls.update(url_re.findall(text))
                ips.update(ip_re.findall(text))
            except Exception:
                continue

        results = {
            'source': os.path.basename(file_path),
            'scan_type': 'directory' if os.path.isdir(file_path) else 'file',
            'emails_extracted': sorted(emails)[:50],
            'web_artifacts': sorted(urls)[:50],
            'ip_addresses': sorted(ips)[:50],
            'sqlite_tables': sqlite_tables,
            'summary': {
                'total_emails': len(emails),
                'web_artifacts': len(urls),
                'ip_addresses': len(ips),
                'sqlite_databases': len(sqlite_tables),
            },
            'timestamp': datetime.now().isoformat(),
        }

        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
            report_file = os.path.join(output_dir, f"network_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
            with open(report_file, 'w', encoding='utf-8') as rf:
                json.dump(results, rf, indent=2, default=str)
            results['report_file'] = report_file

        return results
