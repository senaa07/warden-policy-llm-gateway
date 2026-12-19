import base64
import os

import pytest
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

_priv = Ed25519PrivateKey.generate()
SIGN_KEY = base64.b64encode(
    _priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
).decode()
VERIFY_KEY = base64.b64encode(
    _priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
).decode()
os.environ["TOOLS_DEV_SIGNING_KEY"] = SIGN_KEY
os.environ["TOOLS_VERIFY_KEY"] = VERIFY_KEY


@pytest.fixture
def client() -> TestClient:
    from warden_tools.mock_backend.app import create_app

    # /admin is served to loopback clients only, so the test client connects from 127.0.0.1
    return TestClient(create_app(), client=("127.0.0.1", 50000))
