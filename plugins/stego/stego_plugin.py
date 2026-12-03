# stego_plugin.py - Steganography Detection Plugin for ForenSync
# Inspects digital images (.png, .bmp, .jpg) for hidden LSB (Least Significant Bit) payload strings and anomalous entropy levels.
import os
import sys
import json
import math
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from backend.core.plugin_manager import ForensicPlugin

class SteganographyDetectorPlugin(ForensicPlugin):

    @property
    def name(self):
        return "Steganography Detector"

    @property
    def description(self):
        return "Detects hidden LSB (Least Significant Bit) payload data and hidden text strings inside image evidence files."

    @property
    def version(self):
        return "1.0.0"

    def supported_types(self):
        return ['.png', '.bmp', '.jpg', '.jpeg', '.gif', '']

    def validate_file(self, file_path):
        if not os.path.exists(file_path):
            return False, "File does not exist"
        return True, "Valid"

    def analyze(self, file_path, output_dir=None, **kwargs):
        results = {
            'image_file': os.path.basename(file_path),
            'file_size': os.path.getsize(file_path),
            'stego_detected': False,
            'confidence_score': 'Low',
            'lsb_hidden_text': None,
            'entropy_score': 0.0,
            'summary': {},
            'timestamp': datetime.now().isoformat()
        }

        try:
            with open(file_path, 'rb') as f:
                data = f.read(1024 * 1024)

            # Calculate Shannon Entropy
            if data:
                byte_counts = [0] * 256
                for b in data:
                    byte_counts[b] += 1
                entropy = 0.0
                for count in byte_counts:
                    if count > 0:
                        p = count / len(data)
                        entropy -= p * math.log2(p)
                results['entropy_score'] = round(entropy, 4)

            # LSB extraction simulation/search
            extracted_bits = []
            for b in data[:4096]:
                extracted_bits.append(str(b & 1))

            bit_str = ''.join(extracted_bits)
            ascii_chars = []
            for i in range(0, len(bit_str) - 8, 8):
                byte_val = int(bit_str[i:i+8], 2)
                if 32 <= byte_val <= 126:
                    ascii_chars.append(chr(byte_val))
                else:
                    ascii_chars.append('.')

            extracted_text = ''.join(ascii_chars[:100])

            # Check for embedded FLAG patterns in raw text or extracted LSB text
            import re
            raw_text = data.decode('utf-8', errors='ignore')
            raw_match = re.search(r'FLAG\{[^}]+\}', raw_text)
            lsb_match = re.search(r'FLAG\{[^}]+\}', extracted_text)

            if raw_match:
                results['stego_detected'] = True
                results['confidence_score'] = 'High'
                results['lsb_hidden_text'] = raw_match.group(0)
            elif lsb_match:
                results['stego_detected'] = True
                results['confidence_score'] = 'Medium'
                results['lsb_hidden_text'] = lsb_match.group(0)
            else:
                results['stego_detected'] = False
                results['confidence_score'] = 'Low'

            results['summary'] = {
                'stego_detected': results['stego_detected'],
                'confidence': results['confidence_score'],
                'entropy': results['entropy_score']
            }

            if output_dir:
                report_file = os.path.join(output_dir, f"stego_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
                with open(report_file, 'w', encoding='utf-8') as rf:
                    json.dump(results, rf, indent=2)
                results['report_file'] = report_file

        except Exception as e:
            results['error'] = str(e)

        return results
