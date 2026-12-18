import fs from "node:fs";
import path from "node:path";
import { Router } from "express";

import { config } from "../config.js";

const SAFE_FIXTURE_NAME_RE = /^[a-zA-Z0-9_-]+$/;

/**
 * Create the /api/fixtures Express router for offline demo datasets.
 */
export function createFixturesRouter({ fixturesDir = config.fixturesDir } = {}) {
  const router = Router();
  const resolvedFixturesDir = path.resolve(fixturesDir);

  router.get("/", (_req, res, next) => {
    try {
      if (!fs.existsSync(resolvedFixturesDir)) {
        return res.json({ fixtures: [] });
      }

      const files = fs
        .readdirSync(resolvedFixturesDir)
        .filter((file) => file.endsWith(".json"))
        .sort();

      const fixtures = files.map((filename) => {
        const filePath = path.join(resolvedFixturesDir, filename);
        const raw = fs.readFileSync(filePath, "utf-8");
        const parsed = JSON.parse(raw);
        const summary = parsed.summary ?? {};

        return {
          name: filename.slice(0, -5),
          filename,
          target_domain: parsed.target_domain ?? "unknown",
          mode: "fixture",
          exposure_score: Number(summary.exposure_score ?? 0),
          risk_level: String(summary.risk_level ?? "Low"),
          total_nodes: Number(summary.total_nodes ?? 0),
          total_edges: Number(summary.total_edges ?? 0),
        };
      });

      return res.json({ fixtures });
    } catch (err) {
      return next(err);
    }
  });

  router.get("/:name", (req, res, next) => {
    const { name } = req.params;
    if (!SAFE_FIXTURE_NAME_RE.test(name)) {
      return res.status(400).json({
        error: "Invalid fixture name. Only alphanumeric characters, underscores, and hyphens are allowed.",
      });
    }

    const targetPath = path.resolve(resolvedFixturesDir, `${name}.json`);
    if (!targetPath.startsWith(resolvedFixturesDir + path.sep)) {
      return res.status(400).json({ error: "Invalid fixture path." });
    }

    if (!fs.existsSync(targetPath)) {
      return res.status(404).json({ error: "Fixture not found" });
    }

    try {
      const raw = fs.readFileSync(targetPath, "utf-8");
      const parsed = JSON.parse(raw);
      return res.json({
        ...parsed,
        mode: "fixture",
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
