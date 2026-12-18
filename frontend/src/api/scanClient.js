const API_BASE = import.meta.env.VITE_API_BASE_URL || "http://localhost:4000";

async function parseErrorMessage(response, fallback) {
  try {
    const data = await response.json();
    if (data?.error) return data.error;
    if (data?.message) return data.message;
  } catch {
    // Ignore non-JSON error bodies
  }
  return fallback || `Request failed with HTTP ${response.status}`;
}

export async function fetchHealth() {
  try {
    const response = await fetch(`${API_BASE}/health`);
    if (!response.ok) {
      return { status: "offline", recon_engine: "unreachable", cache_ready: false };
    }
    return await response.json();
  } catch {
    return { status: "offline", recon_engine: "unreachable", cache_ready: false };
  }
}

export async function fetchFixtures() {
  const response = await fetch(`${API_BASE}/api/fixtures`);
  if (!response.ok) {
    throw new Error(await parseErrorMessage(response, "Failed to load demo fixtures."));
  }
  const data = await response.json();
  return data.fixtures ?? [];
}

export async function loadFixture(name) {
  const response = await fetch(`${API_BASE}/api/fixtures/${encodeURIComponent(name)}`);
  if (!response.ok) {
    throw new Error(await parseErrorMessage(response, `Failed to load fixture "${name}".`));
  }
  return await response.json();
}

export async function fetchRecentScans() {
  const response = await fetch(`${API_BASE}/api/scans`);
  if (!response.ok) {
    throw new Error(await parseErrorMessage(response, "Failed to load recent scans."));
  }
  const data = await response.json();
  return data.scans ?? [];
}

export async function fetchScanById(scanId) {
  const response = await fetch(`${API_BASE}/api/scans/${encodeURIComponent(scanId)}`);
  if (!response.ok) {
    throw new Error(await parseErrorMessage(response, "Failed to load scan result."));
  }
  return await response.json();
}

export async function startLiveScan(domain, { forceRefresh = false } = {}) {
  const response = await fetch(`${API_BASE}/api/scans`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      domain,
      authorized: true,
      forceRefresh,
    }),
  });

  if (!response.ok) {
    throw new Error(await parseErrorMessage(response, "Unable to start scan."));
  }

  return await response.json();
}

/**
 * Subscribe to SSE progress, stage_complete, complete, and error events for a scan.
 * Returns a cleanup close() function.
 */
export function subscribeScanStream(scanId, handlers = {}) {
  const url = `${API_BASE}/api/scans/${encodeURIComponent(scanId)}/stream`;
  const source = new EventSource(url);
  let settled = false;

  const safeParse = (raw) => {
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  };

  source.addEventListener("progress", (event) => {
    const payload = safeParse(event.data);
    if (payload) {
      handlers.onProgress?.(payload);
    }
  });

  source.addEventListener("stage_complete", (event) => {
    const payload = safeParse(event.data);
    if (payload) {
      handlers.onStageComplete?.(payload);
    }
  });

  source.addEventListener("complete", (event) => {
    settled = true;
    source.close();
    const payload = safeParse(event.data);
    if (payload) {
      handlers.onComplete?.(payload);
    } else {
      handlers.onError?.("Received malformed completion payload from server.");
    }
  });

  source.addEventListener("error", (event) => {
    if (typeof event.data === "string" && event.data.length > 0) {
      settled = true;
      source.close();
      const payload = safeParse(event.data);
      handlers.onError?.(payload?.message || "Recon engine reported an error.");
    }
  });

  source.onerror = () => {
    if (settled) {
      return;
    }
    settled = true;
    source.close();
    handlers.onError?.("Live stream connection dropped before completion.");
  };

  return () => {
    settled = true;
    source.close();
  };
}
