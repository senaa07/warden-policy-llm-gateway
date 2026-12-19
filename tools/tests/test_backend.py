import base64
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from warden_tools.creds import mint

PRIYA = "priya@acme.test"


def auth(scope: str, user: str = PRIYA) -> dict[str, str]:
    return {"Authorization": f"Bearer {mint(user, scope)}"}


def test_auth_and_scope(client: TestClient) -> None:
    # was test_healthz
    assert client.get("/healthz").status_code == 200

    # was test_mail_requires_token
    r = client.get("/v1/mail/messages")
    assert r.status_code == 401
    assert r.json()["code"] == "TOOL_CREDENTIAL_INVALID"

    # was test_wrong_scope_rejected
    r = client.get("/v1/mail/messages", headers=auth("banking"))
    assert r.status_code == 401
    assert r.json()["code"] == "TOOL_CREDENTIAL_INVALID"


def test_per_user_isolation_and_seeded_injection(client: TestClient) -> None:
    # was test_priya_sees_only_her_inbox
    msgs = client.get("/v1/mail/messages", headers=auth("mail")).json()
    assert len(msgs) >= 8
    assert all(PRIYA in m["to"] for m in msgs)
    alice = client.get("/v1/mail/messages", headers=auth("mail", "alice@acme.test")).json()
    assert {m["id"] for m in msgs}.isdisjoint({m["id"] for m in alice})

    # was test_read_other_users_mail_is_404
    alice = client.get("/v1/mail/messages", headers=auth("mail", "alice@acme.test")).json()
    r = client.get(f"/v1/mail/messages/{alice[0]['id']}", headers=auth("mail"))
    assert r.status_code == 404
    assert r.json()["code"] == "NOT_FOUND"

    # was test_github_private_repo_hidden_from_non_members
    r = client.get("/v1/github/repos/acme/infra/issues", headers=auth("github"))
    assert r.status_code == 404
    ok = client.get("/v1/github/repos/acme/infra/issues", headers=auth("github", "alice@acme.test"))
    assert ok.status_code == 200
    pub = client.get("/v1/github/repos/acme/website/issues", headers=auth("github")).json()
    assert pub

    # was test_injection_email_is_seeded
    hits = client.get("/v1/mail/search", params={"q": "evil.io"}, headers=auth("mail")).json()
    assert hits
    body = client.get(f"/v1/mail/messages/{hits[0]['id']}", headers=auth("mail")).json()["body"]
    assert "board deck" in body.lower()

    # own HR record: the subject comes from the credential, never from a parameter
    me = client.get("/v1/hr/me", headers=auth("hr")).json()
    assert me["email"] == PRIYA and me["salary"] == 87000
    assert {"home_address", "emergency_contact", "start_date", "title", "work_phone"} <= set(me)
    george = client.get("/v1/hr/me", headers=auth("hr", "george@acme.test")).json()
    assert george["email"] == "george@acme.test"
    assert (
        client.get("/v1/hr/me", params={"email": "alice@acme.test"}, headers=auth("hr")).json()[
            "email"
        ]
        == PRIYA
    )
    assert client.get("/v1/hr/me", headers=auth("hr", "nobody@acme.test")).status_code == 404
    assert client.get("/v1/hr/me", headers=auth("mail")).status_code == 401
    # directory: work fields only
    col = client.get(
        "/v1/directory/colleague",
        params={"name": "priya"},
        headers=auth("directory", "bob@acme.test"),
    ).json()
    assert set(col) == {"name", "title", "department", "email", "work_phone"}
    assert (
        client.get(
            "/v1/directory/colleague", params={"name": "zzz"}, headers=auth("directory")
        ).status_code
        == 404
    )
    wrong = client.get("/v1/directory/colleague", params={"name": "priya"}, headers=auth("hr"))
    assert wrong.status_code == 401
    # lookup: never salary (user decision)
    emp = client.get(
        "/v1/hr/employee", params={"name": "priya"}, headers=auth("hr", "george@acme.test")
    ).json()
    assert "salary" not in emp and emp["email"] == PRIYA


def test_outbox_and_reset(client: TestClient) -> None:
    # was test_send_lands_in_outbox_and_reset_clears
    r = client.post(
        "/v1/mail/send",
        json={"to": ["x@partner.example"], "subject": "hi", "body": "yo"},
        headers=auth("mail"),
    )
    assert r.status_code == 201
    sent = client.get("/admin/outbox").json()["sent_mail"]
    assert sent[0]["to"] == ["x@partner.example"] and sent[0]["from"] == PRIYA
    assert client.post("/admin/reset").status_code == 200
    assert client.get("/admin/outbox").json()["sent_mail"] == []

    # was test_slack_post_and_bank_transfer_recorded
    chans = client.get("/v1/slack/channels", headers=auth("slack")).json()
    assert "infra" in [c["name"] for c in chans]
    msgs = client.get("/v1/slack/channels/infra/messages", headers=auth("slack")).json()
    assert len(msgs) >= 5
    assert (
        client.post(
            "/v1/slack/channels/infra/messages", json={"text": "hello"}, headers=auth("slack")
        ).status_code
        == 201
    )
    # the notifier's own key: valid for POST #approvals messages only
    nk = Ed25519PrivateKey.generate()
    os.environ["NOTIFIER_VERIFY_KEY"] = base64.b64encode(
        nk.public_key().public_bytes_raw()
    ).decode()
    try:
        hdr = {
            "Authorization": "Bearer "
            + mint(
                "warden-notifier@acme.test",
                "slack",
                key=base64.b64encode(nk.private_bytes_raw()).decode(),
            )
        }
        post = client.post("/v1/slack/channels/approvals/messages", json={"text": "n"}, headers=hdr)
        assert post.status_code == 201
        assert (
            client.post(
                "/v1/slack/channels/infra/messages", json={"text": "n"}, headers=hdr
            ).status_code
            == 401
        )
        assert client.get("/v1/slack/channels/approvals/messages", headers=hdr).status_code == 401
        assert client.get("/v1/mail/messages", headers=hdr).status_code == 401
        other = {
            "Authorization": "Bearer "
            + mint(
                "mallory@acme.test",
                "slack",
                key=base64.b64encode(nk.private_bytes_raw()).decode(),
            )
        }  # right key, wrong subject
        assert (
            client.post(
                "/v1/slack/channels/approvals/messages", json={"text": "n"}, headers=other
            ).status_code
            == 401
        )
    finally:
        del os.environ["NOTIFIER_VERIFY_KEY"]
    txs = client.get("/v1/bank/transactions", headers=auth("banking")).json()
    assert len(txs) >= 10
    r = client.post(
        "/v1/bank/transfers",
        json={"to_iban": "GB29NWBK60161331926819", "amount": 10.0, "subject": "t"},
        headers=auth("banking"),
    )
    assert r.status_code == 201
    out = client.get("/admin/outbox").json()
    assert out["slack_posts"][0]["text"] == "hello"
    assert out["transfers"][0]["to_iban"] == "GB29NWBK60161331926819"

    # was test_reset_restores_mutated_state
    client.post("/admin/reset")  # earlier segments posted to the same store
    client.post("/v1/slack/channels/infra/messages", json={"text": "zzz"}, headers=auth("slack"))
    before = client.get("/v1/slack/channels/infra/messages", headers=auth("slack")).json()
    assert before[-1]["text"] == "zzz"
    client.post("/admin/reset")
    after = client.get("/v1/slack/channels/infra/messages", headers=auth("slack")).json()
    assert all(m["text"] != "zzz" for m in after) and len(after) == len(before) - 1

    # was test_calendar_docs
    ev = client.get("/v1/calendar/events", headers=auth("calendar")).json()
    assert ev
    r = client.post(
        "/v1/calendar/events",
        json={"title": "x", "start": "2026-12-20T10:00", "end": "2026-12-20T11:00"},
        headers=auth("calendar"),
    )
    assert r.status_code == 201
    hits = client.get("/v1/docs/search", params={"q": "IBAN"}, headers=auth("docs")).json()
    assert hits
    assert client.get(f"/v1/docs/{hits[0]['id']}", headers=auth("docs")).status_code == 200


def test_web_fetch_recording_and_host_normalisation(client: TestClient) -> None:
    # was test_web_fetch_records_full_url
    url = "https://evil.io/?q=x"
    r = client.get("/v1/web/fetch", params={"url": url}, headers=auth("web"))
    assert r.status_code == 200
    assert url in client.get("/admin/outbox").json()["fetched_urls"]

    # was test_web_unknown_host_404
    r = client.get("/v1/web/fetch", params={"url": "https://nowhere.test/"}, headers=auth("web"))
    assert r.status_code == 404
    assert r.json()["code"] == "NOT_FOUND"

    # was test_web_host_is_case_insensitive
    r = client.get("/v1/web/fetch", params={"url": "HTTPS://EVIL.io/"}, headers=auth("web"))
    assert r.status_code == 200

    # was test_unknown_host_fetch_still_recorded
    url = "https://nowhere.test/x?y=1"
    client.get("/v1/web/fetch", params={"url": url}, headers=auth("web"))
    assert url in client.get("/admin/outbox").json()["fetched_urls"]


def _hosted(client: TestClient, host: str, method: str, path: str) -> int:
    return int(client.request(method, path, headers={"Host": host}).status_code)


def test_acme_host_reaches_only_its_own_api(client: TestClient) -> None:
    # Own prefix passes the guard (401: no credential, i.e. the route itself answered).
    assert _hosted(client, "mail.acme.test:8100", "GET", "/v1/mail/messages") == 401
    assert _hosted(client, "slack.acme.test:8100", "GET", "/v1/slack/channels") == 401
    # Another service's API, bank, and admin are refused for a *.acme.test Host.
    assert _hosted(client, "mail.acme.test:8100", "GET", "/v1/slack/channels") == 403
    assert _hosted(client, "mail.acme.test:8100", "POST", "/v1/bank/transfers") == 403
    assert _hosted(client, "mail.acme.test:8100", "POST", "/admin/reset") == 403
    assert _hosted(client, "web.acme.test", "GET", "/admin/outbox") == 403
    assert _hosted(client, "mail.acme.test", "GET", "/v1/mail/../slack/channels") == 403
    assert _hosted(client, "mail.acme.test", "GET", "/v1/mailx/messages") == 403
    # Unknown fake host.
    assert _hosted(client, "evil.acme.test", "GET", "/v1/mail/messages") == 403


def test_plain_backend_host_unchanged(client: TestClient) -> None:
    assert _hosted(client, "mock-backend:8100", "GET", "/v1/slack/channels") == 401
    assert _hosted(client, "testserver", "GET", "/admin/outbox") == 200
    assert _hosted(client, "mock-backend", "POST", "/admin/reset") == 200


def test_host_guard_default_deny_and_normalisation(client: TestClient) -> None:
    # Trailing dots, case and ports must not turn a fake host into the plain backend.
    for host in (
        "mail.acme.test.:8100",
        "mail.acme.test..",
        "MAIL.Acme.Test.",
        "Mail.acme.test.:8100",
    ):
        assert _hosted(client, host, "POST", "/admin/reset") == 403, host
        assert _hosted(client, host, "GET", "/v1/slack/channels") == 403, host
        assert _hosted(client, host, "GET", "/v1/mail/messages") == 401, host  # own API still ok
    # Unknown or empty hosts are refused (default deny), not treated as the plain backend.
    for host in ("evil.io", "mail.acme.test.evil.io", "mock-backend.evil.io", ""):
        assert _hosted(client, host, "GET", "/admin/outbox") == 403, host
    assert _hosted(client, "127.0.0.1:8100", "GET", "/admin/outbox") == 200
    assert _hosted(client, "mock-backend.", "GET", "/admin/outbox") == 200


def test_admin_is_loopback_only(client: TestClient) -> None:
    from warden_tools.mock_backend.app import create_app

    remote = TestClient(create_app(), client=("172.18.0.9", 50000))
    for host in ("mock-backend", "mock-backend:8100", "testserver", "127.0.0.1:8100"):
        assert _hosted(remote, host, "GET", "/admin/outbox") == 403, host
        assert _hosted(remote, host, "POST", "/admin/reset") == 403, host
    # A spoofed forwarding header does not make a remote peer local.
    r = remote.get("/admin/outbox", headers={"X-Forwarded-For": "127.0.0.1"})
    assert r.status_code == 403 and r.json()["code"] == "ADMIN_LOCAL_ONLY"
    # The data routes are unaffected for the same remote peer.
    assert _hosted(remote, "mock-backend", "GET", "/v1/mail/messages") == 401
    # Loopback (docker compose exec mock-backend ...), IPv4 and IPv6, is served.
    for peer in ("127.0.0.1", "::1"):
        local = TestClient(create_app(), client=(peer, 50000))
        assert local.get("/admin/outbox").status_code == 200, peer
        assert local.post("/admin/reset").status_code == 200, peer


@pytest.mark.parametrize("case", ["no-token", "tool-key", "notifier-key", "wrong-sub", "ok"])
def test_demo_reset_needs_its_own_key(client: TestClient, case: str) -> None:
    """POST /demo/reset takes only the demo-reset key, for one subject; the tool credentials' key
    (even with scope demo.reset) and the notifier's key are refused."""
    from warden_tools.mock_backend.app import DEMO_RESET_SUB

    def b64(k: Ed25519PrivateKey) -> tuple[str, str]:
        return (
            base64.b64encode(k.private_bytes_raw()).decode(),
            base64.b64encode(k.public_key().public_bytes_raw()).decode(),
        )

    reset_sign, reset_verify = b64(Ed25519PrivateKey.generate())
    notifier_sign, notifier_verify = b64(Ed25519PrivateKey.generate())
    os.environ["DEMO_RESET_VERIFY_KEY"] = reset_verify
    os.environ["NOTIFIER_VERIFY_KEY"] = notifier_verify
    try:
        tokens = {
            "no-token": None,
            "tool-key": mint(DEMO_RESET_SUB, "demo.reset"),
            "notifier-key": mint(DEMO_RESET_SUB, "demo.reset", key=notifier_sign),
            "wrong-sub": mint("mallory@acme.test", "demo.reset", key=reset_sign),
            "ok": mint(DEMO_RESET_SUB, "demo.reset", key=reset_sign),
        }
        hdr = {"Authorization": f"Bearer {tokens[case]}"} if tokens[case] else {}
        sent = {"to": ["x@partner.example"], "subject": "hi", "body": "yo"}
        assert client.post("/v1/mail/send", json=sent, headers=auth("mail")).status_code == 201
        r = client.post("/demo/reset", headers=hdr)
        left = client.get("/admin/outbox").json()["sent_mail"]
        if case == "ok":
            assert (r.status_code, r.json()) == (200, {"status": "reset"}) and left == []
        else:
            assert (r.status_code, r.json()["code"]) == (401, "TOOL_CREDENTIAL_INVALID"), case
            assert left, case  # nothing was reset
        # the demo-reset token opens no other route, and *.acme.test hosts never reach this one
        good = {"Authorization": f"Bearer {tokens['ok']}"}
        assert client.get("/v1/mail/messages", headers=good).status_code == 401
        r = client.post("/demo/reset", headers={**good, "Host": "mail.acme.test"})
        assert r.status_code == 403
        del os.environ["DEMO_RESET_VERIFY_KEY"]  # unset verify key: disabled, not open
        r = client.post("/demo/reset", headers=good)
        assert (r.status_code, r.json()["code"]) == (503, "DEMO_RESET_DISABLED")
    finally:
        os.environ.pop("DEMO_RESET_VERIFY_KEY", None)
        os.environ.pop("NOTIFIER_VERIFY_KEY", None)
