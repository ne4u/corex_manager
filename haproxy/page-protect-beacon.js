/**
 * Page Protect Asset Beacon
 *
 * Injected into HTML responses by HAProxy's resp_transform filter when
 * Page Protect beacon injection is enabled. Collects all resources loaded
 * by the page using the Resource Timing API and POSTs them to the beacon
 * endpoint so the backend can build a complete asset inventory regardless
 * of CSP mode (enforce or monitor).
 *
 * Self-contained, no dependencies.
 */
(function () {
  'use strict';

  // Derive the POST endpoint and script URL from this script's own src tag
  // so they stay in sync with whatever path is configured in Page Protect
  // settings (HAProxy injects <script src="/_cx-assets.js?v=..."></script>).
  // Falls back to defaults if detection fails.
  var BEACON_SCRIPT_URL = '/_cx-assets.js';
  var BEACON_URL = '/_cx-assets';
  try {
    var currentScript = document.currentScript || (function () {
      var scripts = document.getElementsByTagName('script');
      return scripts[scripts.length - 1];
    })();
    if (currentScript && currentScript.src) {
      var srcUrl = new URL(currentScript.src, location.href);
      BEACON_SCRIPT_URL = srcUrl.pathname;
      BEACON_URL = BEACON_SCRIPT_URL.replace(/\.js$/, '');
    }
  } catch (_) {}
  var collected = {};
  var sent = false;
  // HAProxy's req.body fetch is limited to a single buffer (nominally 16KB,
  // minus request headers), even though browsers allow much larger beacon
  // bodies. Keep each POST comfortably below that limit; request cookies can
  // consume several KB of the same buffer on real sites.
  var MAX_PAYLOAD_BYTES = 8192;

  // Map PerformanceResourceTiming.initiatorType to Page Protect resource_type
  function mapType(initiatorType) {
    if (!initiatorType) return 'other';
    var t = initiatorType.toLowerCase();
    if (t === 'script') return 'script';
    if (t === 'link' || t === 'css') return 'style';
    if (t === 'img' || t === 'image') return 'img';
    if (t === 'fetch' || t === 'xmlhttprequest') return 'connect';
    if (t === 'font') return 'font';
    if (t === 'iframe' || t === 'frame') return 'frame';
    if (t === 'object' || t === 'embed') return 'object';
    return 'other';
  }

  function collectEntries(entries) {
    for (var i = 0; i < entries.length; i++) {
      var e = entries[i];
      if (!e.name) continue;
      // Skip the beacon endpoint, beacon script, and data/blob URIs
      if (e.name === BEACON_URL || e.name === BEACON_SCRIPT_URL ||
          e.name.indexOf(BEACON_SCRIPT_URL) !== -1 ||
          e.name.indexOf('data:') === 0 || e.name.indexOf('blob:') === 0) continue;
      // Deduplicate by URL
      if (collected[e.name]) continue;
      try {
        var url = new URL(e.name, location.href);
        collected[e.name] = {
          url: e.name,
          resource_type: mapType(e.initiatorType),
          domain: url.hostname || null,
        };
      } catch (_) {
        collected[e.name] = {
          url: e.name,
          resource_type: mapType(e.initiatorType),
          domain: null,
        };
      }
    }
  }

  // Read the cxid from the Server-Timing response header via the Resource
  // Timing API's serverTiming property (the only response header readable by
  // JS). HAProxy inserts "Server-Timing: total;dur=<ms>,cxid;desc="<uuid>""
  // on HTML responses. The cxid proves the IP received a real response and
  // is validated by HAProxy on the beacon POST to prevent spoofing.
  function getCxid() {
    try {
      var entries = performance.getEntries ? performance.getEntries() : [];
      for (var i = 0; i < entries.length; i++) {
        var e = entries[i];
        if (e.serverTiming) {
          for (var j = 0; j < e.serverTiming.length; j++) {
            if (e.serverTiming[j].name === 'cxid' && e.serverTiming[j].description) {
              return e.serverTiming[j].description;
            }
          }
        }
      }
    } catch (_) {}
    return null;
  }

  function byteLength(value) {
    try {
      if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(value).length;
      return unescape(encodeURIComponent(value)).length;
    } catch (_) {
      return value.length;
    }
  }

  function makePayload(resources, cxid) {
    return JSON.stringify({
      page: location.href,
      resources: resources,
      ts: Date.now(),
      cxid: cxid,
    });
  }

  function postPayload(payload) {
    var body = payload;
    try {
      body = new Blob([payload], { type: 'application/json' });
    } catch (_) {}
    // Use sendBeacon for reliability (survives page unload). Batches are
    // deliberately small enough that both the browser beacon/fetch-keepalive
    // limits and HAProxy's single-buffer req.body capture can accept them.
    if (navigator.sendBeacon) {
      try {
        if (navigator.sendBeacon(BEACON_URL, body)) return;
      } catch (_) {}
    }
    try {
      fetch(BEACON_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload,
        keepalive: true,
      }).catch(function () {});
    } catch (_) {}
  }

  function sendBeacon() {
    if (sent) return;
    sent = true;
    var resources = [];
    for (var key in collected) {
      if (collected.hasOwnProperty(key)) resources.push(collected[key]);
    }
    var cxid = getCxid();
    // Skip only if there's nothing to send at all — no resources AND no cxid.
    // The cxid must be submitted even when the resource list is empty so the
    // IP can be beacon-trusted regardless of whether the page loaded assets.
    if (resources.length === 0 && !cxid) return;

    // Split large inventories into multiple POSTs. A single monolithic POST
    // silently disappears once it outgrows HAProxy's request buffer (or is
    // truncated before the JSON parser sees it), which is why busy pages
    // otherwise produce no beacon inventory at all.
    var batches = [];
    var batch = [];
    var baseBytes = byteLength(makePayload([], cxid));
    var batchBytes = baseBytes;
    for (var i = 0; i < resources.length; i++) {
      var encoded = JSON.stringify(resources[i]);
      var encodedBytes = byteLength(encoded);
      // A single enormous URL (often a long tracking query string) can exceed
      // the capture budget by itself. Drop that entry rather than letting it
      // poison the whole inventory report.
      if (baseBytes + encodedBytes > MAX_PAYLOAD_BYTES) continue;
      var itemBytes = encodedBytes + (batch.length ? 1 : 0);
      if (batch.length && batchBytes + itemBytes > MAX_PAYLOAD_BYTES) {
        batches.push(batch);
        batch = [];
        batchBytes = baseBytes;
        itemBytes = byteLength(encoded);
      }
      batch.push(resources[i]);
      batchBytes += itemBytes;
    }
    if (batch.length) batches.push(batch);
    else if (!batches.length && cxid) batches.push(batch);
    if (!batches.length) return;

    for (var j = 0; j < batches.length; j++) {
      postPayload(makePayload(batches[j], cxid));
    }
  }

  // Collect existing resource entries
  if (performance && performance.getEntriesByType) {
    try {
      collectEntries(performance.getEntriesByType('resource'));
    } catch (_) {}
  }

  // Observe dynamically loaded resources
  if (typeof PerformanceObserver !== 'undefined') {
    try {
      var observer = new PerformanceObserver(function (list) {
        collectEntries(list.getEntries());
      });
      observer.observe({ type: 'resource', buffered: true });
    } catch (_) {}
  }

  // Send on pagehide (most reliable for capturing late-loaded resources)
  if ('addEventListener' in window) {
    window.addEventListener('pagehide', sendBeacon, { once: true });
    // Also send on visibilitychange (mobile backgrounding)
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'hidden') sendBeacon();
    }, { once: true });
  }
  // Also send after a delay in case the user stays on the page (pagehide
  // may not fire for a while). The sent flag prevents duplicate sends.
  setTimeout(sendBeacon, 5000);
})();
