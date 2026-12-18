import { Router } from "express";

import * as defaultCache from "../db/cache.js";
import { scanRateLimiter } from "../middleware/rateLimiter.js";
import { validateDomain } from "../middleware/validateDomain.js";
import * as defaultScanManager from "../services/scanManager.js";

/**
 * Create the /api/scans Express router.
 */
export function createScansRouter({
  scanManager = defaultScanManager,
  cache = defaultCache,
  rateLimiter = scanRateLimiter,
} = {}) {
  const router = Router();

  router.post("/", rateLimiter, validateDomain, (req, res) => {
    const forceRefresh = Boolean(req.body?.forceRefresh);
    const jobInfo = scanManager.startScan(req.cleanDomain, { forceRefresh });
    const statusCode = jobInfo.cached ? 200 : 202;

    return res.status(statusCode).json({
      scan_id: jobInfo.scan_id,
      domain: jobInfo.domain,
      status: jobInfo.status,
      cached: jobInfo.cached,
      stream_url: `/api/scans/${jobInfo.scan_id}/stream`,
    });
  });

  router.get("/", (_req, res) => {
    const scans = cache.listRecentScans(10);
    return res.json({ scans });
  });

  router.get("/:id/stream", (req, res) => {
    return scanManager.subscribeToStream(req.params.id, req, res);
  });

  router.get("/:id", (req, res) => {
    const scanId = req.params.id;
    const job = scanManager.getJob(scanId);

    if (job) {
      if (job.status === "running") {
        return res.status(202).json({ scan_id: job.scanId, status: "running" });
      }
      if (job.status === "completed" && job.result) {
        return res.status(200).json(job.result);
      }
    }

    const cached = cache.getScanById(scanId);
    if (cached) {
      return res.status(200).json(cached);
    }

    return res.status(404).json({ error: "Scan not found" });
  });

  return router;
}
