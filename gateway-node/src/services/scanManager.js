import crypto from "node:crypto";

import { config } from "../config.js";
import * as defaultCache from "../db/cache.js";

const JOB_RETENTION_MS = 10 * 60 * 1000;
const PYTHON_STREAM_TIMEOUT_MS = 60 * 1000;
const SSE_HEARTBEAT_MS = 15 * 1000;

function sendSSE(res, eventName, dataObj) {
  if (res.writableEnded || res.destroyed) {
    return;
  }
  res.write(`event: ${eventName}\ndata: ${JSON.stringify(dataObj)}\n\n`);
}

function setSSEHeaders(res) {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders();
}

/**
 * Create a scan job manager bridging Node SSE subscribers and Python NDJSON streams.
 */
export function createScanManager({
  pythonReconUrl = config.pythonReconUrl,
  cache = defaultCache,
  streamTimeoutMs = PYTHON_STREAM_TIMEOUT_MS,
  jobRetentionMs = JOB_RETENTION_MS,
} = {}) {
  const jobs = new Map();

  function scheduleCleanup(scanId) {
    const job = jobs.get(scanId);
    if (!job || job.cleanupTimer) {
      return;
    }
    const timer = setTimeout(() => {
      jobs.delete(scanId);
    }, jobRetentionMs);
    timer.unref?.();
    job.cleanupTimer = timer;
  }

  function broadcastAndClose(job, eventName, payload) {
    job.events.push({ eventName, payload });
    for (const res of job.subscribers) {
      sendSSE(res, eventName, payload);
      if (!res.writableEnded) {
        res.end();
      }
    }
    job.subscribers.clear();
    scheduleCleanup(job.scanId);
  }

  function broadcastEvent(job, eventName, payload) {
    job.events.push({ eventName, payload });
    for (const res of job.subscribers) {
      sendSSE(res, eventName, payload);
    }
  }

  async function runPythonStreamJob(job) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), streamTimeoutMs);
    timeoutId.unref?.();

    let terminalEmitted = false;

    try {
      const response = await fetch(`${pythonReconUrl}/internal/recon/stream`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: job.domain, authorized: true }),
        signal: controller.signal,
      });

      if (!response.ok || !response.body) {
        throw new Error(`Recon engine returned HTTP ${response.status}`);
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      const processLine = (rawLine) => {
        const line = rawLine.trim();
        if (!line) {
          return;
        }
        const payload = JSON.parse(line);
        const eventName = payload.event || "progress";

        if (eventName === "complete" && payload.result) {
          payload.result.scan_id = job.scanId;
          cache.saveScan(payload.result);
          job.status = "completed";
          job.result = payload.result;
          terminalEmitted = true;
          broadcastAndClose(job, "complete", payload);
          return;
        }

        if (eventName === "error") {
          job.status = "failed";
          job.error = payload.message || "Recon engine reported an error.";
          terminalEmitted = true;
          broadcastAndClose(job, "error", payload);
          return;
        }

        broadcastEvent(job, eventName, payload);
      };

      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          buffer += decoder.decode();
          break;
        }
        buffer += decoder.decode(value, { stream: true });

        let newlineIdx = buffer.indexOf("\n");
        while (newlineIdx !== -1) {
          const line = buffer.slice(0, newlineIdx);
          buffer = buffer.slice(newlineIdx + 1);
          processLine(line);
          newlineIdx = buffer.indexOf("\n");
        }
      }

      if (buffer.trim()) {
        processLine(buffer);
      }

      if (!terminalEmitted) {
        job.status = "failed";
        job.error = "Recon engine stream ended without completion.";
        broadcastAndClose(job, "error", {
          event: "error",
          message: "Recon engine unavailable or timed out.",
        });
      }
    } catch (err) {
      if (!terminalEmitted) {
        job.status = "failed";
        job.error = err instanceof Error ? err.message : "Recon engine error";
        broadcastAndClose(job, "error", {
          event: "error",
          message: "Recon engine unavailable or timed out.",
        });
      }
    } finally {
      clearTimeout(timeoutId);
    }
  }

  function startScan(domain, { forceRefresh = false } = {}) {
    if (!forceRefresh) {
      const cached = cache.getCachedByDomain(domain);
      if (cached) {
        return {
          scan_id: cached.scan_id,
          domain,
          status: "completed",
          cached: true,
          result: cached,
        };
      }
    }

    for (const existing of jobs.values()) {
      if (existing.domain === domain && existing.status === "running") {
        return {
          scan_id: existing.scanId,
          domain,
          status: "running",
          cached: false,
        };
      }
    }

    const scanId = `ct_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
    const job = {
      scanId,
      domain,
      status: "running",
      events: [],
      subscribers: new Set(),
      result: null,
      error: null,
      createdAt: Date.now(),
      cleanupTimer: null,
    };

    jobs.set(scanId, job);
    void runPythonStreamJob(job);

    return {
      scan_id: scanId,
      domain,
      status: "running",
      cached: false,
    };
  }

  function subscribeToStream(scanId, req, res) {
    const job = jobs.get(scanId);

    if (!job) {
      const cached = cache.getScanById(scanId);
      if (!cached) {
        return res.status(404).json({ error: "Scan not found" });
      }

      setSSEHeaders(res);
      sendSSE(res, "progress", {
        event: "progress",
        stage: "cache",
        percent: 100,
        cached: true,
        message: "Loaded cached scan result.",
      });
      sendSSE(res, "complete", {
        event: "complete",
        stage: "done",
        percent: 100,
        cached: true,
        result: cached,
      });
      return res.end();
    }

    setSSEHeaders(res);

    for (const item of job.events) {
      sendSSE(res, item.eventName, item.payload);
    }

    if (job.status === "completed" || job.status === "failed") {
      return res.end();
    }

    job.subscribers.add(res);

    const heartbeat = setInterval(() => {
      if (!res.writableEnded && !res.destroyed) {
        res.write(": heartbeat\n\n");
      }
    }, SSE_HEARTBEAT_MS);
    heartbeat.unref?.();

    req.on("close", () => {
      clearInterval(heartbeat);
      job.subscribers.delete(res);
    });
  }

  function getJob(scanId) {
    return jobs.get(scanId) ?? null;
  }

  function shutdown() {
    for (const job of jobs.values()) {
      if (job.cleanupTimer) {
        clearTimeout(job.cleanupTimer);
      }
      for (const res of job.subscribers) {
        if (!res.writableEnded) {
          res.end();
        }
      }
      job.subscribers.clear();
    }
    jobs.clear();
  }

  return {
    startScan,
    subscribeToStream,
    getJob,
    shutdown,
  };
}

const defaultManager = createScanManager();

export const startScan = defaultManager.startScan;
export const subscribeToStream = defaultManager.subscribeToStream;
export const getJob = defaultManager.getJob;
export const shutdownScanManager = defaultManager.shutdown;
