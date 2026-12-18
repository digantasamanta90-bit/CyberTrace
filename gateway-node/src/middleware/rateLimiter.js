import rateLimit from "express-rate-limit";

import { config } from "../config.js";

/**
 * Create a rate limiter middleware for live scan creation (POST /api/scans).
 */
export function createScanRateLimiter({
  windowMs = config.rateLimitWindowMs,
  max = config.rateLimitMax,
  disabled = process.env.NODE_ENV === "test",
} = {}) {
  return rateLimit({
    windowMs,
    limit: max,
    standardHeaders: true,
    legacyHeaders: false,
    skip: () => disabled || max <= 0,
    message: {
      error: "Rate limit exceeded. Try again later or use Demo Mode.",
    },
  });
}

export const scanRateLimiter = createScanRateLimiter();
