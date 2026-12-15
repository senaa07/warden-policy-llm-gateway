import os

# warden_api.main builds the app at import and settings now require a secret.
os.environ.setdefault("WARDEN_SERVICE_SECRET", "test-secret")
