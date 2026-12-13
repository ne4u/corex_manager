"""Regression tests for the Page Protect beacon client assets.

The beacon JS is served to browsers through HAProxy, so payload shape and
size constraints matter: HAProxy's Lua body-capture buffer and the browser's
sendBeacon/fetch-keepalive quotas are both finite. These tests pin the
invariants that keep beacons deliverable.
"""

import os

from app.services.page_protect_beacon_js import BEACON_JS

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
MIN_JS_PATH = os.path.join(REPO_ROOT, "haproxy", "page-protect-beacon.min.js")
SRC_JS_PATH = os.path.join(REPO_ROOT, "haproxy", "page-protect-beacon.js")


def test_embedded_beacon_js_matches_minified_file():
    """The backend serves BEACON_JS verbatim; it must stay byte-identical to
    the checked-in minified asset so the file on disk is never a lie."""
    with open(MIN_JS_PATH, encoding="utf-8") as fh:
        on_disk = fh.read()
    assert BEACON_JS == on_disk


def test_beacon_js_batches_resources_below_capture_limits():
    """Large resource inventories must be split across multiple POSTs small
    enough for both the HAProxy capture buffer and the browser's 64KB
    sendBeacon/keepalive quota."""
    assert "8192" in BEACON_JS, "batch byte cap constant missing"
    assert "resources" in BEACON_JS


def test_beacon_js_uses_blob_for_correct_content_type():
    """sendBeacon with a plain string posts as text/plain; a Blob keeps the
    application/json content type the log pipeline parses."""
    assert "new Blob(" in BEACON_JS or "new n.Blob(" in BEACON_JS
    assert "application/json" in BEACON_JS


def test_source_beacon_js_documents_byte_cap():
    with open(SRC_JS_PATH, encoding="utf-8") as fh:
        src = fh.read()
    assert "MAX_PAYLOAD_BYTES" in src
