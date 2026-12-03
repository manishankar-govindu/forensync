import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'backend'))
from backend.app import app, init_db

init_db(app)

try:
    from waitress import serve
    serve(app, host='0.0.0.0', port=5000)
except ImportError:
    app.run(host='0.0.0.0', port=5000, debug=False)
