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
            selected = set(kwargs.get('scanners') or PATTERNS.keys())
            matched_sets = {category: set() for category in PATTERNS}

            CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB streaming chunks
            OVERLAP = 512  # overlap window so patterns across chunk boundaries are not missed
            overlap_buf = b''

            # Read file in 4 MB chunks and extract printable ASCII runs safely
            with open(file_path, 'rb') as f:
                chunk = f.read(CHUNK_SIZE)
                while chunk:
                    next_chunk = f.read(CHUNK_SIZE)
                    data = overlap_buf + chunk

                    if next_chunk:
                        # Keep trailing incomplete token in overlap_buf when a delimiter exists near EOF of chunk
                        scan_data = data
                        cut = len(data)
                        for i in range(len(data) - 1, max(-1, len(data) - OVERLAP - 1), -1):
                            b = data[i]
                            if b < 0x20 or b > 0x7E or b in (0x20, 0x09, 0x0D, 0x0A):
                                cut = i + 1
                                break
                        if cut < len(data):
                            scan_data = data[:cut]
                            overlap_buf = data[cut:]
                        else:
                            overlap_buf = data[-OVERLAP:]
                    else:
                        scan_data = data
                        overlap_buf = b''

                    text = '\n'.join(re.findall(r'[ -~]{6,}', scan_data.decode('ascii', errors='ignore')))
                    for category, pattern in PATTERNS.items():
                        if category in selected:
                            matched_sets[category].update(pattern.findall(text))

                    chunk = next_chunk

            results = {}
            summary = {}

            for category in PATTERNS:
                if category not in selected:
                    results[category] = []
                    summary[category] = 0
                    continue
                matches = sorted(matched_sets[category])[:50]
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
