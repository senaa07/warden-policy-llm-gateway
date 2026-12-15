import base64
import os

# warden_api.main builds the app at import and settings now require a secret.
os.environ.setdefault("WARDEN_SERVICE_SECRET", "test-secret")

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Throwaway tool-credential keypair: tests mint and the in-process mock backend verifies.
_priv = Ed25519PrivateKey.generate()
os.environ["TOOLS_DEV_SIGNING_KEY"] = base64.b64encode(
    _priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
).decode()
os.environ["TOOLS_VERIFY_KEY"] = base64.b64encode(
    _priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
).decode()
