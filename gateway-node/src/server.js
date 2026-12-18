import path from "node:path";
import { fileURLToPath } from "node:url";
import cors from "cors";
import express from "express";
import helmet from "helmet";

import { config } from "./config.js";
import { createScanCache } from "./db/cache.js";
import { createScanRateLimiter } from "./middleware/rateLimiter.js";
import { createFixturesRouter } from "./routes/fixtures.js";
import { createScansRouter } from "./routes/scans.js";
import { createScanManager } from "./services/scanManager.js";

/**
 * Construct an isolated CyberTrace API Gateway Express application.
 */
export function createApp({
  pythonReconUrl = config.pythonReconUrl,
  frontendOrigin = config.frontendOrigin,
  cacheDbPath = config.cacheDbPath,
  cacheTtlHours = config.cacheTtlHours,
  fixturesDir = config.fixturesDir,
  rateLimitMax = config.rateLimitMax,
  rateLimitWindowMs = config.rateLimitWindowMs,
  rateLimitDisabled = process.env.NODE_ENV === "test",
} = {}) {
  const app = express();
  app.set("trust proxy", 1);
  const cache = createScanCache({ dbPath: cacheDbPath, ttlHours: cacheTtlHours });
  cache.initCache();
  cache.clearExpiredScans();

  const scanManager = createScanManager({ pythonReconUrl, cache });
  const rateLimiter = createScanRateLimiter({
    max: rateLimitMax,
    windowMs: rateLimitWindowMs,
    disabled: rateLimitDisabled,
  });

  app.use(helmet({ crossOriginResourcePolicy: false }));
  app.use(cors({ origin: frontendOrigin }));
  app.use(express.json({ limit: "64kb" }));

  app.get("/health", async (_req, res) => {
    let reconEngine = "unreachable";

    try {
      const response = await fetch(`${pythonReconUrl}/health`, {
        signal: AbortSignal.timeout(2000),
      });
      if (response.ok) {
        reconEngine = "reachable";
      }
    } catch {
      reconEngine = "unreachable";
    }

    return res.json({
      status: "ok",
      service: "gateway-node",
      recon_engine: reconEngine,
      cache_ready: true,
    });
  });

  app.use("/api/scans", createScansRouter({ scanManager, cache, rateLimiter }));
  app.use("/api/fixtures", createFixturesRouter({ fixturesDir }));

  // 404 fallback
  app.use((_req, res) => {
    res.status(404).json({ error: "Endpoint not found" });
  });

  // Global JSON error handler (never leak stack traces)
  app.use((err, _req, res, _next) => {
    if (err instanceof SyntaxError && "body" in err) {
      return res.status(400).json({ error: "Invalid JSON request body." });
    }
    return res.status(500).json({ error: "Internal server error" });
  });

  app.locals.cleanup = () => {
    scanManager.shutdown();
    cache.closeCache();
  };

  return app;
}

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const app = createApp();
  const server = app.listen(config.nodePort, () => {
    console.log(
      `CyberTrace API Gateway listening on http://localhost:${config.nodePort}`,
    );
  });

  const gracefulShutdown = () => {
    server.close(() => {
      app.locals.cleanup?.();
      process.exit(0);
    });
  };

  process.on("SIGINT", gracefulShutdown);
  process.on("SIGTERM", gracefulShutdown);
}
