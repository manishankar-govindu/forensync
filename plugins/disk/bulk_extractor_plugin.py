# bulk_extractor_plugin.py - PII & Pattern Extractor for ForenSync
# Scans any file for emails, URLs, credit card numbers, SSNs, phone numbers, and Base64 strings.

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from backend.core.plugin_manager import ForensicPlugin


# =============================================================================
# REGEX PATTERNS
# =============================================================================

PATTERNS = {
    'emails': re.compile(
        r'\b[a-zA-Z][a-zA-Z0-9._%+\-]{2,30}@[a-zA-Z][a-zA-Z0-9.\-]{1,40}\.[a-zA-Z]{2,8}\b'
    ),
    'urls': re.compile(
        r'https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]{4,200}',
        re.IGNORECASE
    ),
    'credit_cards': re.compile(
        r'\b(?:4[0-9]{12}(?:[0-9]{3})?'       # Visa
        r'|5[1-5][0-9]{14}'                    # MasterCard
        r'|3[47][0-9]{13}'                     # Amex
        r'|6(?:011|5[0-9]{2})[0-9]{12})\b'    # Discover
    ),
    'ssn': re.compile(
        r'\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b'
    ),
    'phones': re.compile(
        r'(?:\+?1[\s\-.])?\(?\d{3}\)?[\s\-.]\d{3}[\s\-.]\d{4}\b'
    ),
    'base64': re.compile(
        r'\b[A-Za-z0-9+/]{40,}={0,2}\b'
    ),
}


# =============================================================================
# PLUGIN CLASS
# =============================================================================

class BulkExtractorPlugin(ForensicPlugin):
    """
    Scans any evidence file for PII and patterns:
    emails, URLs, credit card numbers, SSNs, phone numbers, Base64 strings.
    Works on any file type (text, binary, images, documents).
    """

    @property
    def name(self):
        return "Bulk Extractor"

    @property
    def description(self):
        return "PII & Pattern Extraction — scans any file for emails, URLs, credit cards, SSNs, phone numbers, and Base64 strings."

    @property
    def version(self):
        return "1.0.0"

    def supported_types(self):
        return ["*"]  # Works on any file type

    def validate_file(self, file_path):
        """Accept any file that exists and is readable."""
        if not os.path.isfile(file_path):
            return False, "File not found"
        if os.path.getsize(file_path) == 0:
            return False, "File is empty"
        return True, "OK"

    def analyze(self, file_path, **kwargs):
        """
        Read the file and scan for all PII patterns.
        Returns counts and up to 50 matches per category.
        """
        try:
            # Extract printable ASCII runs to avoid false matches across raw binary bytes
            with open(file_path, 'rb') as f:
                raw = f.read()

            text = '\n'.join(re.findall(r'[ -~]{6,}', raw.decode('ascii', errors='ignore')))
            selected = set(kwargs.get('scanners') or PATTERNS.keys())

            results = {}
            summary = {}

            for category, pattern in PATTERNS.items():
                if category not in selected:
                    results[category] = []
                    summary[category] = 0
                    continue
                matches = sorted(set(pattern.findall(text)))[:50]
                results[category] = matches
                summary[category] = len(matches)

            return {
                'success': True,
                'plugin': self.name,
                'file': os.path.basename(file_path),
                'summary': summary,
                'results': results,
                'total_hits': sum(summary.values())
            }

        except Exception as e:
            return {
                'success': False,
                'plugin': self.name,
                'error': str(e)
            }
