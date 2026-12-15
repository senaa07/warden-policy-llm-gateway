import os

# warden_model_serving.main builds the app at import and the token is required.
os.environ.setdefault("MODEL_SERVING_TOKEN", "test-token")
