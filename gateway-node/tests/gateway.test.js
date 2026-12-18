import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { createApp } from "../src/server.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "../..");
const SAMPLE_CONTRACT = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, "fixtures", "sample_contract.json"), "utf-8"),
);

/**
 * Parse raw SSE response text into [{ event, data }].
 */
function parseSSEEvents(rawText) {
  const blocks = rawText.split(/\r?\n\r?\n/);
  const parsed = [];
  for (const block of blocks) {
    const trimmed = block.trim();
    if (!trimmed || trimmed.startsWith(":")) {
      continue;
    }
    let eventName = "message";
    let dataLine = "";
    for (const line of trimmed.split(/\r?\n/)) {
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        dataLine += line.slice(5).trim();
      }
    }
    if (dataLine) {
      parsed.push({ event: eventName, data: JSON.parse(dataLine) });
    }
  }
  return parsed;
}

describe("CyberTrace Node.js API Gateway", () => {
  let mockPythonServer;
  let mockPythonUrl;
  let pythonMode = "ok"; // "ok" | "error_500"
  let pythonStreamCalls = 0;

  let gatewayServer;
  let gatewayApp;
  let gatewayUrl;
  let tempDir;

  before(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "cybertrace-gw-test-"));

    mockPythonServer = http.createServer(async (req, res) => {
      if (req.method === "GET" && req.url === "/health") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok", service: "recon-python" }));
        return;
      }

      if (req.method === "POST" && req.url === "/internal/recon/stream") {
        pythonStreamCalls += 1;

        if (pythonMode === "error_500") {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ detail: "Simulated Python failure" }));
          return;
        }

        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        const ev1 = JSON.stringify({
          event: "progress",
          stage: "root_discovery",
          percent: 10,
          message: "Collecting DNS, RDAP, and passive subdomains...",
        });
        const ev2 = JSON.stringify({
          event: "stage_complete",
          stage: "root_discovery",
          percent: 40,
          stats: { subdomains_discovered: 2, live_subdomains: 2 },
        });
        const ev3 = JSON.stringify({
          event: "complete",
          stage: "done",
          percent: 100,
          result: { ...SAMPLE_CONTRACT, mode: "live" },
        });

        // Split an NDJSON line across chunks to verify line-buffering resilience
        const splitIdx = Math.floor(ev2.length / 2);
        res.write(`${ev1}\n${ev2.slice(0, splitIdx)}`);
        await new Promise((r) => setTimeout(r, 25));
        res.write(`${ev2.slice(splitIdx)}\n`);
        await new Promise((r) => setTimeout(r, 25));
        res.write(`${ev3}\n`);
        res.end();
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise((resolve) => {
      mockPythonServer.listen(0, "127.0.0.1", resolve);
    });
    const pyAddr = mockPythonServer.address();
    mockPythonUrl = `http://127.0.0.1:${pyAddr.port}`;

    gatewayApp = createApp({
      pythonReconUrl: mockPythonUrl,
      cacheDbPath: path.join(tempDir, "test_cache.db"),
      fixturesDir: path.join(REPO_ROOT, "fixtures"),
      rateLimitDisabled: true,
    });

    gatewayServer = gatewayApp.listen(0, "127.0.0.1");
    await new Promise((resolve) => gatewayServer.once("listening", resolve));
    const gwAddr = gatewayServer.address();
    gatewayUrl = `http://127.0.0.1:${gwAddr.port}`;
  });

  after(async () => {
    gatewayApp?.locals?.cleanup?.();
    await new Promise((resolve) => gatewayServer.close(resolve));
    if (mockPythonServer?.listening) {
      await new Promise((resolve) => mockPythonServer.close(resolve));
    }
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it("GET /health reports recon_engine reachable and cache_ready true", async () => {
    const res = await fetch(`${gatewayUrl}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body, {
      status: "ok",
      service: "gateway-node",
      recon_engine: "reachable",
      cache_ready: true,
    });
  });

  it("POST /api/scans rejects missing authorization and unsafe/invalid domains", async () => {
    const cases = [
      { domain: "example.edu", authorized: false },
      { domain: "127.0.0.1", authorized: true },
      { domain: "localhost", authorized: true },
      { domain: "printer.local", authorized: true },
    ];

    for (const payload of cases) {
      const res = await fetch(`${gatewayUrl}/api/scans`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      assert.equal(res.status, 400);
      const body = await res.json();
      assert.ok(typeof body.error === "string" && body.error.length > 0);
    }
  });

  it("streams live SSE events, persists scan, and serves cached repeats", async () => {
    pythonMode = "ok";
    pythonStreamCalls = 0;

    // 1. Trigger live scan
    const startRes = await fetch(`${gatewayUrl}/api/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: "https://Example.EDU/portal", authorized: true }),
    });
    assert.equal(startRes.status, 202);
    const startBody = await startRes.json();
    assert.equal(startBody.domain, "example.edu");
    assert.equal(startBody.status, "running");
    assert.equal(startBody.cached, false);
    assert.equal(startBody.stream_url, `/api/scans/${startBody.scan_id}/stream`);

    // 2. Consume SSE stream
    const streamRes = await fetch(`${gatewayUrl}${startBody.stream_url}`);
    assert.equal(streamRes.status, 200);
    assert.ok(streamRes.headers.get("content-type")?.includes("text/event-stream"));
    const sseText = await streamRes.text();
    const events = parseSSEEvents(sseText);

    assert.deepEqual(
      events.map((e) => e.event),
      ["progress", "stage_complete", "complete"],
    );
    const completePayload = events[2].data;
    assert.equal(completePayload.result.scan_id, startBody.scan_id);
    assert.equal(completePayload.result.target_domain, "example.edu");

    // 3. Fetch persisted result by ID & list recent scans
    const getRes = await fetch(`${gatewayUrl}/api/scans/${startBody.scan_id}`);
    assert.equal(getRes.status, 200);
    const persisted = await getRes.json();
    assert.equal(persisted.scan_id, startBody.scan_id);
    assert.equal(persisted.summary.total_nodes, SAMPLE_CONTRACT.summary.total_nodes);

    const listRes = await fetch(`${gatewayUrl}/api/scans`);
    assert.equal(listRes.status, 200);
    const listBody = await listRes.json();
    assert.ok(listBody.scans.some((s) => s.scan_id === startBody.scan_id));

    // 4. Repeat scan for same domain hits 24h cache without calling Python again
    const cachedStartRes = await fetch(`${gatewayUrl}/api/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: "example.edu", authorized: true }),
    });
    assert.equal(cachedStartRes.status, 200);
    const cachedStartBody = await cachedStartRes.json();
    assert.equal(cachedStartBody.cached, true);
    assert.equal(cachedStartBody.scan_id, startBody.scan_id);
    assert.equal(pythonStreamCalls, 1);
  });

  it("serves offline fixtures and blocks path traversal", async () => {
    const listRes = await fetch(`${gatewayUrl}/api/fixtures`);
    assert.equal(listRes.status, 200);
    const listBody = await listRes.json();
    assert.ok(listBody.fixtures.some((f) => f.name === "sample_contract"));

    const getRes = await fetch(`${gatewayUrl}/api/fixtures/sample_contract`);
    assert.equal(getRes.status, 200);
    const fixture = await getRes.json();
    assert.equal(fixture.target_domain, "example.edu");
    assert.equal(fixture.mode, "fixture");

    const traversalRes = await fetch(`${gatewayUrl}/api/fixtures/..%2F.env`);
    assert.ok(traversalRes.status === 400 || traversalRes.status === 404);
  });

  it("emits an SSE error event cleanly when Python returns 500 or is unreachable", async () => {
    // Case A: Python returns HTTP 500
    pythonMode = "error_500";
    const resA = await fetch(`${gatewayUrl}/api/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: "failing-500.example.com", authorized: true }),
    });
    assert.equal(resA.status, 202);
    const bodyA = await resA.json();

    const sseA = await fetch(`${gatewayUrl}${bodyA.stream_url}`);
    assert.equal(sseA.status, 200);
    const eventsA = parseSSEEvents(await sseA.text());
    assert.equal(eventsA[eventsA.length - 1].event, "error");
    assert.ok(eventsA[eventsA.length - 1].data.message.includes("unavailable"));

    // Case B: Python server is completely unreachable
    await new Promise((resolve) => mockPythonServer.close(resolve));

    const resB = await fetch(`${gatewayUrl}/api/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: "unreachable.example.com", authorized: true }),
    });
    assert.equal(resB.status, 202);
    const bodyB = await resB.json();

    const sseB = await fetch(`${gatewayUrl}${bodyB.stream_url}`);
    assert.equal(sseB.status, 200);
    const eventsB = parseSSEEvents(await sseB.text());
    assert.equal(eventsB[eventsB.length - 1].event, "error");

    const healthDown = await fetch(`${gatewayUrl}/health`);
    const healthBody = await healthDown.json();
    assert.equal(healthBody.recon_engine, "unreachable");
  });
});
