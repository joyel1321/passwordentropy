const express = require("express");
const { analyzePassword } = require("../utils/passwordAnalyzer");

const router = express.Router();

/**
 * POST /api/analyze
 * Body: { "password": "string" }
 *
 * Analyzes a password for entropy, strength, character sets, and
 * estimated brute-force crack time. The password is used only in
 * memory for this single request — it is never logged, stored, or
 * written to disk.
 */
router.post("/analyze", (req, res) => {
  try {
    const { password } = req.body ?? {};

    if (password === undefined || password === null) {
      return res.status(400).json({
        error: "Bad Request",
        message: "Missing required field: 'password'.",
      });
    }

    if (typeof password !== "string") {
      return res.status(400).json({
        error: "Bad Request",
        message: "'password' must be a string.",
      });
    }

    if (password.length === 0) {
      return res.status(400).json({
        error: "Bad Request",
        message: "Password cannot be empty.",
      });
    }

    if (password.length > 512) {
      return res.status(400).json({
        error: "Bad Request",
        message: "Password is too long (max 512 characters).",
      });
    }

    const result = analyzePassword(password);
    return res.status(200).json(result);
  } catch (err) {
    // Never leak the password or internals in error responses/logs.
    console.error("Error analyzing password:", err.message);
    return res.status(500).json({
      error: "Internal Server Error",
      message: "Something went wrong while analyzing the password.",
    });
  }
});

/**
 * GET /health
 * Simple liveness/health check endpoint.
 */
router.get("/health", (req, res) => {
  res.status(200).json({
    status: "ok",
    uptimeSeconds: Math.round(process.uptime()),
    timestamp: new Date().toISOString(),
  });
});

module.exports = router;