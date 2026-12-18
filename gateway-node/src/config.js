import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const GATEWAY_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(GATEWAY_ROOT, "..");

// Load root .env if present (safe no-op when absent).
dotenv.config({ path: path.join(REPO_ROOT, ".env") });

export const config = {
  nodePort: Number(process.env.PORT || process.env.NODE_PORT) || 4000,
  pythonReconUrl: process.env.PYTHON_RECON_URL || "http://127.0.0.1:8000",
  frontendOrigin: process.env.FRONTEND_ORIGIN || "http://localhost:5173",
  cacheTtlHours: Number(process.env.CACHE_TTL_HOURS) || 24,
  rateLimitMax:
    process.env.RATE_LIMIT_MAX !== undefined
      ? Number(process.env.RATE_LIMIT_MAX)
      : 15,
  rateLimitWindowMs: Number(process.env.RATE_LIMIT_WINDOW_MS) || 3600000,
  fixturesDir: process.env.FIXTURES_DIR
    ? path.resolve(process.env.FIXTURES_DIR)
    : path.join(REPO_ROOT, "fixtures"),
  cacheDbPath: process.env.CACHE_DB_PATH
    ? path.resolve(process.env.CACHE_DB_PATH)
    : path.join(GATEWAY_ROOT, "data", "cybertrace_cache.db"),
};
