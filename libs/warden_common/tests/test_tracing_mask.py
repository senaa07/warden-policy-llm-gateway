from warden_common.tracing import mask_value


def test_confidential_content_masked() -> None:
    out = mask_value({"content": "x", "confidentiality": "confidential"})
    assert out["content"] == "[masked]"
    assert out["confidentiality"] == "confidential"
    assert mask_value({"content": "x", "confidentiality": "restricted"})["content"] == "[masked]"


def test_internal_untouched() -> None:
    d = {"content": "x", "confidentiality": "internal"}
    assert mask_value(d) == d


def test_nested_lists() -> None:
    out = mask_value({"a": [{"content": "x", "confidentiality": "restricted"}, "ok"]})
    assert out == {"a": [{"content": "[masked]", "confidentiality": "restricted"}, "ok"]}


def test_secret_strings() -> None:
    assert mask_value("Bearer abc.def.ghi") == "[secret]"
    assert mask_value("sk-ant-abc123") == "[secret]"
    jwt_like = "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJhcGkifQ.c2ln"
    assert mask_value(jwt_like) == "[secret]"
    assert mask_value("hello") == "hello"
    assert mask_value(5) == 5


def test_embedded_secrets() -> None:
    assert mask_value("Authorization: Bearer abc.def.ghi") == "Authorization: [secret]"
    assert mask_value("key is sk-ant-abc123 ok") == "key is [secret] ok"
