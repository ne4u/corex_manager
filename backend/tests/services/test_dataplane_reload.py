"""dataplane.reload_haproxy must use an endpoint the Data Plane API supports."""

import httpx
from app.services import dataplane


def _patch_client(monkeypatch, handler):
    monkeypatch.setattr(dataplane.settings, "DATAPLANE_API_ENABLED", True)
    monkeypatch.setattr(
        dataplane,
        "_client",
        lambda *a, **k: httpx.Client(base_url="https://haproxy:5555/v3", transport=httpx.MockTransport(handler)),
    )


def test_reload_reposts_raw_config_with_force_reload(monkeypatch):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.method == "GET" and request.url.path == "/v3/services/haproxy/configuration/raw":
            return httpx.Response(200, text="global\n  daemon\n", headers={"Content-Type": "text/plain"})
        if request.method == "POST" and request.url.path == "/v3/services/haproxy/configuration/raw":
            return httpx.Response(201, text='"ok"', headers={"Reload-ID": "r1"})
        return httpx.Response(405)

    _patch_client(monkeypatch, handler)
    result = dataplane.reload_haproxy()

    assert result["status"] == "ok"
    assert "via Data Plane API" in result["message"]
    post = calls[-1]
    assert post.method == "POST"
    assert post.url.params["force_reload"] == "true"
    assert post.url.params["skip_version"] == "true"
    assert post.content == b"global\n  daemon\n"
    assert not any(c.url.path.endswith("/reloads") for c in calls)


def test_reload_reports_error_when_config_fetch_fails(monkeypatch):
    _patch_client(monkeypatch, lambda request: httpx.Response(500, text="boom"))
    result = dataplane.reload_haproxy()
    assert result["status"] == "error"
    assert "Data Plane API reload failed" in result["message"]
