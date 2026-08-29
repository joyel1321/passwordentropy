const express = require("express");
const cors = require("cors");
const rateLimiter = require("./middleware/rateLimiter");
const apiRoutes = require("./routes/api");

const app = express();
const PORT = process.env.PORT || 5000;

// --- Global middleware ---
app.use(cors()); // allow the React frontend (different origin/port) to call this API
app.use(express.json({ limit: "10kb" })); // small body limit — passwords are short strings

// Basic malformed-JSON handling (express.json throws a SyntaxError on bad JSON)
app.use((err, req, res, next) => {
  if (err.type === "entity.parse.failed") {
    return res.status(400).json({
      error: "Bad Request",
      message: "Invalid JSON in request body.",
    });
  }
  next(err);
});

// --- Health check is NOT rate-limited, so monitoring tools always get through ---
app.get("/health", (req, res) => {
  res.status(200).json({
    status: "ok",
    uptimeSeconds: Math.round(process.uptime()),
    timestamp: new Date().toISOString(),
  });
});

// --- Rate limiter applies to all /api routes ---
app.use("/api", rateLimiter, apiRoutes);

// --- 404 handler ---
app.use((req, res) => {
  res.status(404).json({
    error: "Not Found",
    message: `No route for ${req.method} ${req.originalUrl}`,
  });
});

// --- Centralized error handler (catch-all) ---
app.use((err, req, res, next) => {
  console.error("Unhandled error:", err.message);
  res.status(500).json({
    error: "Internal Server Error",
    message: "An unexpected error occurred.",
  });
});

app.listen(PORT, () => {
  console.log(`Password security API listening on http://localhost:${PORT}`);
});

module.exports = app;