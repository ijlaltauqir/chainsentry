import re
from importlib.resources import files

import pytest
from fastapi.testclient import TestClient

from chainsentry import api
from chainsentry.api import create_app
from chainsentry.service import Sentry
from chainsentry.store import Store

KEY = "test-key-that-is-long-enough"


@pytest.fixture
def client(sentry):
    return TestClient(create_app(sentry, KEY), headers={"X-API-Key": KEY})


@pytest.mark.parametrize("key", ["", "wrong", KEY + "x", "é"])
def test_every_api_route_needs_the_key(sentry, key):
    app = create_app(sentry, KEY, demo=True)
    client = TestClient(app, headers={"X-API-Key": key.encode()})
    routes = [
        ("GET", "/api/state"),
        ("POST", "/api/logs"),
        ("POST", "/api/anchor"),
        ("GET", "/api/verify"),
        ("GET", "/api/alerts/al_1/proof"),
        ("POST", "/api/demo/tamper"),
    ]
    assert {client.request(method, path).status_code for method, path in routes} == {401}
    # Fails if someone adds a route and forgets to add it to the list above.
    declared = {r.path for r in app.routes if getattr(r, "path", "").startswith("/api/")}
    assert len(declared) in (0, len(routes))


def test_short_keys_are_refused(sentry):
    with pytest.raises(ValueError, match="16 characters"):
        create_app(sentry, "short")


def test_analyse_seal_and_verify(client, log_lines):
    before = client.get("/api/state").json()
    found = client.post("/api/logs", content="\n".join([*log_lines, "broken line"])).json()
    assert (found["events"], found["skipped"]) == (len(log_lines), 1)
    assert client.get("/api/verify").json()["pending"] == len(found["alerts"])

    (batch,) = client.post("/api/anchor").json()["batches"]
    after = client.get("/api/state").json()
    assert after["alert_count"] == before["alert_count"] + len(found["alerts"])
    assert after["alerts"][0]["batch"] == batch["chain_batch_id"] == 2
    assert client.get("/api/verify").json()["intact"] is True

    proof = client.get(f"/api/alerts/{found['alerts'][0]['id']}/proof").json()
    assert proof["batch_id"] == 2


def test_attack_text_is_returned_as_json_not_html(client):
    line = (
        '203.0.113.9 - - [10/Oct/2026:13:00:00 +0000] "GET /?q=<script>alert(1)</script> HTTP/1.1" '
        '200 5 "-" "<img src=x onerror=alert(1)>"'
    )
    response = client.post("/api/logs", content=line)
    assert response.headers["content-type"] == "application/json"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.json()["alerts"][0]["category"] == "xss"


def test_page_never_inserts_html():
    script = files("chainsentry").joinpath("static", "dashboard.js").read_text()
    code = re.sub(r"//.*", "", script)
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", code)
    page = files("chainsentry").joinpath("static", "dashboard.html").read_text()
    assert not re.search(r"<script(?![^>]*src=)|\son\w+=|style=", page)


def test_pages_have_a_strict_policy(sentry):
    client = TestClient(create_app(sentry, KEY))
    for path in ("/", "/dashboard.css", "/dashboard.js", "/healthz"):
        response = client.get(path)
        assert response.status_code == 200
        assert "script-src 'self'" in response.headers["content-security-policy"]
        assert "unsafe" not in response.headers["content-security-policy"]


def test_large_uploads_are_refused(client, monkeypatch):
    monkeypatch.setattr(api, "MAX_UPLOAD", 100)
    assert client.post("/api/logs", content="x" * 101).status_code == 413


def test_errors(client, log_lines):
    assert client.get("/api/alerts/none/proof").status_code == 404
    assert client.get("/api/state?limit=0").status_code == 422
    waiting = client.post("/api/logs", content="\n".join(log_lines)).json()["alerts"][0]["id"]
    response = client.get(f"/api/alerts/{waiting}/proof")
    assert response.status_code == 409
    assert "not on chain yet" in response.json()["detail"]


def test_chain_failure_is_reported(sentry, monkeypatch):
    def fail():
        raise api.ChainError("No blockchain node answered")

    monkeypatch.setattr(sentry.registry, "batches", fail)
    client = TestClient(create_app(sentry, KEY), headers={"X-API-Key": KEY})
    assert client.get("/api/verify").status_code == 502


def test_tamper_button_exists_only_in_the_demo(sentry, client):
    assert client.post("/api/demo/tamper").status_code == 404
    demo = TestClient(create_app(sentry, KEY, demo=True), headers={"X-API-Key": KEY})
    changed = demo.post("/api/demo/tamper").json()["alert_id"]
    result = demo.get("/api/verify").json()
    assert result["intact"] is False
    assert result["findings"][0]["alert_id"] == changed


def test_ingest_without_a_model(registry):
    store = Store(":memory:")
    client = TestClient(
        create_app(Sentry(store, registry=registry), KEY), headers={"X-API-Key": KEY}
    )
    assert client.post("/api/logs", content="x").status_code == 409
    store.close()
