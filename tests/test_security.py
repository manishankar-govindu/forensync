# test_security.py - Security, Authorization, and Boundary Carving Tests for ForenSync
import io
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'backend'))

from backend.app import app, db, init_db, User, Case, Evidence, AuditLog, UPLOAD_FOLDER, REPORT_FOLDER
from plugins.disk.carver_plugin import FileCarvingPlugin, FILE_SIGNATURES
from plugins.disk.bulk_extractor_plugin import BulkExtractorPlugin


class TestForenSyncSecurityAndBoundary(unittest.TestCase):

    def setUp(self):
        app.config['TESTING'] = True
        with app.app_context():
            init_db(app)
        self.client = app.test_client()
        self.temp_dir = tempfile.mkdtemp()
        self.created_case_ids = []
        self.created_evidence_ids = []

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)
        with app.app_context():
            for ev_id in self.created_evidence_ids:
                AuditLog.query.filter_by(resource_type='evidence', resource_id=str(ev_id)).delete()
                ev = db.session.get(Evidence, ev_id)
                if ev:
                    db.session.delete(ev)
            for case_id in self.created_case_ids:
                AuditLog.query.filter_by(resource_type='case', resource_id=str(case_id)).delete()
                for ev in Evidence.query.filter_by(case_id=case_id).all():
                    AuditLog.query.filter_by(resource_type='evidence', resource_id=str(ev.id)).delete()
                    db.session.delete(ev)
                c = db.session.get(Case, case_id)
                if c:
                    db.session.delete(c)
                shutil.rmtree(os.path.join(UPLOAD_FOLDER, str(case_id)), ignore_errors=True)
                shutil.rmtree(os.path.join(REPORT_FOLDER, str(case_id)), ignore_errors=True)
            db.session.commit()

    def _set_session(self, username, role, csrf_token='test-csrf-token'):
        with self.client.session_transaction() as sess:
            sess['username'] = username
            sess['name'] = username.title()
            sess['role'] = role
            sess['csrf_token'] = csrf_token
        return csrf_token

    def test_investigator_forbidden_on_reset_and_audit_log(self):
        csrf_token = self._set_session('investigator', 'investigator')

        res_reset = self.client.post('/api/reset', headers={'X-CSRF-Token': csrf_token})
        self.assertEqual(res_reset.status_code, 403)

        res_audit = self.client.get('/api/audit-log')
        self.assertEqual(res_audit.status_code, 403)

    def test_post_without_csrf_token_returns_403(self):
        self._set_session('admin', 'admin')

        res_case = self.client.post('/api/cases', json={
            'name': 'Missing CSRF Case',
            'description': 'Should be rejected'
        })
        self.assertEqual(res_case.status_code, 403)

        res_reset = self.client.post('/api/reset')
        self.assertEqual(res_reset.status_code, 403)

    def test_path_traversal_on_carved_file_download_rejected(self):
        self._set_session('admin', 'admin')

        res_dotdot = self.client.get('/api/carve/files/../../app.py')
        self.assertIn(res_dotdot.status_code, (400, 403, 404))
        self.assertNotIn(b'SQLALCHEMY_DATABASE_URI', res_dotdot.data)

        res_encoded = self.client.get('/api/carve/files/..%2f..%2f/..%2f..%2f/app.py')
        self.assertIn(res_encoded.status_code, (400, 403, 404))
        self.assertNotIn(b'SQLALCHEMY_DATABASE_URI', res_encoded.data)

        res_win_sep = self.client.get('/api/carve/files/case1/ev1/..%5c..%5capp.py')
        self.assertIn(res_win_sep.status_code, (400, 403, 404))
        self.assertNotIn(b'SQLALCHEMY_DATABASE_URI', res_win_sep.data)

    def test_zero_byte_upload_does_not_crash(self):
        csrf_token = self._set_session('admin', 'admin')

        case_res = self.client.post('/api/cases', json={
            'name': 'Zero Byte Test Case',
            'description': 'Testing 0-byte upload safety'
        }, headers={'X-CSRF-Token': csrf_token})
        self.assertEqual(case_res.status_code, 201)
        case_id = case_res.get_json()['case']['id']
        self.created_case_ids.append(case_id)

        upload_res = self.client.post(
            '/api/upload',
            data={'case_id': case_id, 'file': (io.BytesIO(b''), 'empty_evidence.bin')},
            headers={'X-CSRF-Token': csrf_token}
        )
        self.assertLess(upload_res.status_code, 500)
        self.assertEqual(upload_res.status_code, 201)
        ev = upload_res.get_json()['evidence']
        self.created_evidence_ids.append(ev['id'])
        self.assertEqual(ev['file_size'], 0)

    def test_png_header_across_4mb_chunk_boundary_is_carved(self):
        chunk_size = 4 * 1024 * 1024  # Verified CHUNK_SIZE in plugins/disk/carver_plugin.py
        png_header = FILE_SIGNATURES['PNG']['header']
        png_footer = FILE_SIGNATURES['PNG']['footer']
        png_payload = png_header + (b'PNGDATA' * 12) + png_footer

        # Place header 4 bytes before the 4 MB boundary so it splits 4+4 across chunks
        split_offset = chunk_size - 4
        img_path = os.path.join(self.temp_dir, 'boundary_png.dd')
        with open(img_path, 'wb') as f:
            f.write(b'\x00' * split_offset)
            f.write(png_payload)
            f.write(b'\x00' * 1024)

        carver = FileCarvingPlugin()
        out_dir = os.path.join(self.temp_dir, 'carve_out')
        result = carver.analyze(img_path, output_dir=out_dir, file_types=['PNG'])

        self.assertEqual(result['errors'], [])
        self.assertEqual(len(result['carved_files']), 1)
        carved = result['carved_files'][0]
        self.assertEqual(carved['type'], 'PNG')
        self.assertEqual(carved['offset_start'], split_offset)
        self.assertEqual(carved['size_bytes'], len(png_payload))
        with open(carved['output_file'], 'rb') as cf:
            self.assertEqual(cf.read(), png_payload)

    def test_truncated_jpeg_does_not_crash_carver(self):
        img_path = os.path.join(self.temp_dir, 'truncated_jpeg.dd')
        with open(img_path, 'wb') as f:
            f.write(b'\x00' * 32)
            f.write(b'\xff\xd8\xff\xe0' + b'TRUNCATED_JPEG_WITHOUT_EOI_FOOTER' * 5)

        carver = FileCarvingPlugin()
        out_dir = os.path.join(self.temp_dir, 'trunc_out')
        result = carver.analyze(img_path, output_dir=out_dir, file_types=['JPEG'])

        self.assertEqual(result['errors'], [])
        self.assertEqual(result['carved_files'], [])

    def test_bulk_extractor_4mb_chunk_boundary_pattern(self):
        chunk_size = 4 * 1024 * 1024
        email = b'boundary_user@forensync.org'
        img_path = os.path.join(self.temp_dir, 'bulk_boundary.dd')
        with open(img_path, 'wb') as f:
            f.write(b'\x00' * (chunk_size - 10))
            f.write(email)
            f.write(b'\x00' * 256)

        plugin = BulkExtractorPlugin()
        res = plugin.analyze(img_path)
        self.assertTrue(res['success'])
        self.assertIn('boundary_user@forensync.org', res['results']['emails'])

    def test_sqlite_wal_mode_enabled(self):
        with app.app_context():
            mode = db.session.execute(db.text('PRAGMA journal_mode;')).scalar()
            self.assertEqual(str(mode).lower(), 'wal')


if __name__ == '__main__':
    print('=' * 60)
    print('  ForenSync Security & Boundary Test Suite')
    print('=' * 60)
    unittest.main()
