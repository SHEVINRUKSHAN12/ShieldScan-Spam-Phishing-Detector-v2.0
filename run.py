"""
Entry point for the ShieldScan web application.

Run from the project root:
    python run.py
"""

import os
import sys

# Ensure ML modules (main.py, models/, etc.) resolve from project root
ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
os.chdir(ROOT)

# .env + OAUTHLIB_INSECURE_TRANSPORT (dev only) before app/OAuth imports
from app.env_bootstrap import bootstrap_environment

bootstrap_environment()

from app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
