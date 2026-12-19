import base64
import os

import pytest

# warden_api.main builds the app at import and settings now require a secret.
os.environ.setdefault("WARDEN_SERVICE_SECRET", "test-secret")
os.environ.setdefault(
    "WARDEN_SERVICE_SECRET_CLI", "test-cli-secret"
)  # the api refuses to start without it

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


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Live tests need the running compose stack and can hang without it: run them only when
    asked for (`pytest -m live`, i.e. `make test-live`), skip them cleanly otherwise."""
    if "live" in (config.getoption("-m") or ""):
        return
    skip = pytest.mark.skip(reason="needs the compose stack: run `make test-live`")
    for item in items:
        if "live" in item.keywords:
            item.add_marker(skip)
