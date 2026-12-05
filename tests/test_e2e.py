# test_e2e.py - End-to-End Test Suite for ForenSync Platform
import atexit
import os
import shutil
import sys
import json
import time
import unittest
import tempfile

_E2E_TMP_ROOT = tempfile.mkdtemp(prefix='forensync_e2e_')
os.environ['FORENSYNC_DB_PATH'] = os.path.join(_E2E_TMP_ROOT, 'test_e2e.db')
os.environ['FORENSYNC_UPLOAD_FOLDER'] = os.path.join(_E2E_TMP_ROOT, 'evidence')
os.environ['FORENSYNC_REPORT_FOLDER'] = os.path.join(_E2E_TMP_ROOT, 'reports')
os.environ['FORENSYNC_TASKS_FILE'] = os.path.join(_E2E_TMP_ROOT, 'tasks.json')
os.environ['ADMIN_PASSWORD'] = 'admin123'

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'backend'))

from backend.app import app, db, init_db, User, Case, Evidence, AuditLog


def _cleanup_e2e_tmp():
    try:
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
    except Exception:
        pass
    shutil.rmtree(_E2E_TMP_ROOT, ignore_errors=True)


atexit.register(_cleanup_e2e_tmp)


class TestForenSyncE2E(unittest.TestCase):

    def setUp(self):
        app.config['TESTING'] = True
        app.config['SECRET_KEY'] = 'test-secret-key'
        self.client = app.test_client()

        with app.app_context():
            init_db(app)
            self.assertIn('test_e2e.db', str(db.engine.url))

        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
        shutil.rmtree(_E2E_TMP_ROOT, ignore_errors=True)

    def test_full_investigation_workflow(self):
        # 1. Login
        res = self.client.post('/api/auth/login', json={
            'username': 'admin',
            'password': 'admin123'
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data['success'])
        csrf_headers = {'X-CSRF-Token': data['csrf_token']}

        # 2. Check Auth Status
        res = self.client.get('/api/auth/me')
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()['authenticated'])

        # 3. Create Case
        res = self.client.post('/api/cases', json={
            'name': 'Cyber Heist Case 2026',
            'description': 'Investigating suspicious drive image'
        }, headers=csrf_headers)
        self.assertEqual(res.status_code, 201)
        case_data = res.get_json()['case']
        case_id = case_data['id']
        self.assertIsNotNone(case_id)

        # 4. Upload Evidence File (containing embedded JPEG)
        test_file_path = os.path.join(self.temp_dir, 'evidence_image.bin')
        jpeg_header = bytes([0xFF, 0xD8, 0xFF, 0xE0])
        jpeg_body = b'SECURE_EV_DATA' * 10
        jpeg_footer = bytes([0xFF, 0xD9])
        with open(test_file_path, 'wb') as f:
            f.write(b'HEAD' + jpeg_header + jpeg_body + jpeg_footer + b'TAIL')

        with open(test_file_path, 'rb') as f:
            res = self.client.post('/api/upload', data={
                'case_id': case_id,
                'file': (f, 'evidence_image.bin')
            }, headers=csrf_headers)
        self.assertEqual(res.status_code, 201)
        ev_data = res.get_json()['evidence']
        ev_id = ev_data['id']
        self.assertEqual(ev_data['original_filename'], 'evidence_image.bin')
        self.assertIsNotNone(ev_data['md5_hash'])

        # 5. List Evidence for Case
        res = self.client.get(f'/api/cases/{case_id}/evidence')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()['total'], 1)

        # 6. Run File Carver
        res = self.client.post('/api/carve', json={'evidence_id': ev_id}, headers=csrf_headers)
        self.assertEqual(res.status_code, 200)
        carve_res = res.get_json()
        self.assertTrue(carve_res['success'])
        self.assertGreater(len(carve_res['results']['carved_files']), 0)

        # 7. Run Hash Verifier Plugin
        res = self.client.post('/api/analyze', json={
            'evidence_id': ev_id,
            'plugin_name': 'Hash Verifier'
        }, headers=csrf_headers)
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()['success'])

        # 8. Generate HTML Report
        res = self.client.get(f'/api/cases/{case_id}/report')
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()['success'])

        # 9. Generate PDF Report
        res = self.client.get(f'/api/cases/{case_id}/report/pdf')
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()['success'])

        # 10. Generate JSON Report
        res = self.client.get(f'/api/cases/{case_id}/report/json')
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()['success'])

        # 11. Test Async Background Worker Carving Queue
        res = self.client.post('/api/carve', json={'evidence_id': ev_id, 'async': True}, headers=csrf_headers)
        self.assertEqual(res.status_code, 200)
        async_data = res.get_json()
        self.assertTrue(async_data['success'])
        self.assertTrue(async_data['async'])
        task_id = async_data['task_id']

        # Poll task status
        res = self.client.get(f'/api/carve/status/{task_id}')
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()['success'])

        # 12. Test Subprocess CLI Execution Route (with graceful fallback)
        res = self.client.post('/api/tools/run-cli', json={'tool': 'foremost', 'target_file': test_file_path}, headers=csrf_headers)
        self.assertEqual(res.status_code, 200)
        self.assertIn('cli_available', res.get_json())

        # 13. Verify Audit Logs
        res = self.client.get('/api/audit-log')
        self.assertEqual(res.status_code, 200)
        logs = res.get_json()['logs']
        self.assertGreater(len(logs), 0)

if __name__ == '__main__':
    unittest.main()
