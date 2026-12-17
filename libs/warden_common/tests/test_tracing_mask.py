import pytest
from warden_common.tracing import LangfuseSettings, get_langfuse, mask_value


def test_masking() -> None:
    # was test_confidential_content_masked
    out = mask_value({"content": "x", "confidentiality": "confidential"})
    assert out["content"] == "[masked]"
    assert out["confidentiality"] == "confidential"
    assert mask_value({"content": "x", "confidentiality": "restricted"})["content"] == "[masked]"

    # was test_internal_untouched
    d = {"content": "x", "confidentiality": "internal"}
    assert mask_value(d) == d

    # was test_nested_lists
    out = mask_value({"a": [{"content": "x", "confidentiality": "restricted"}, "ok"]})
    assert out == {"a": [{"content": "[masked]", "confidentiality": "restricted"}, "ok"]}

    # was test_secret_strings
    assert mask_value("Bearer abc.def.ghi") == "[secret]"
    assert mask_value("sk-ant-abc123") == "[secret]"
    jwt_like = "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJhcGkifQ.c2ln"
    assert mask_value(jwt_like) == "[secret]"
    assert mask_value("hello") == "hello"
    assert mask_value(5) == 5

    # was test_embedded_secrets
    assert mask_value("Authorization: Bearer abc.def.ghi") == "Authorization: [secret]"
    assert mask_value("key is sk-ant-abc123 ok") == "key is [secret] ok"


def test_langfuse_needs_keys_and_a_local_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR-0028: no host means no tracing (the SDK would default to the public cloud), and a
    Langfuse Cloud host never counts."""
    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk-tracing-test")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk")
    for host, on in (
        ("", False),
        ("https://cloud.langfuse.com", False),
        ("http://langfuse-web:3000", True),
    ):
        monkeypatch.setenv("LANGFUSE_HOST", host)
        get_langfuse.cache_clear()
        assert LangfuseSettings().configured is on
        assert get_langfuse()._tracing_enabled is on
    get_langfuse.cache_clear()
