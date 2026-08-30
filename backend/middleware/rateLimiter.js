/**
 * rateLimiter.js
 * Custom in-memory rate limiter, keyed by a per-browser client ID
 * (falls back to IP if no client ID is sent).
 *
 * Rules:
 *  - Max 5 requests within a 10 second sliding window per client.
 *  - If exceeded, that client is blocked for 5 minutes.
 *  - While blocked, every request gets a 429 with the remaining block time.
 *
 * NOTE: In-memory storage means limits reset if the server restarts,
 * and won't be shared across multiple server instances/processes.
 * For a multi-instance deployment, back this with Redis instead.
 */

const WINDOW_MS = 10 * 1000; // 10 seconds
const MAX_REQUESTS_PER_WINDOW = 5;
const BLOCK_DURATION_MS = 5 * 60 * 1000; // 5 minutes

// Map<clientKey, { timestamps: number[], blockedUntil: number|null }>
const store = new Map();

function getClientKey(req) {
  const clientId = req.headers["x-client-id"];
  if (clientId) {
    return clientId;
  }
  const forwarded = req.headers["x-forwarded-for"];
  if (forwarded) {
    return forwarded.split(",")[0].trim();
  }
  return req.ip || req.socket.remoteAddress || "unknown";
}

function getOrCreateEntry(key) {
  let entry = store.get(key);
  if (!entry) {
    entry = { timestamps: [], blockedUntil: null };
    store.set(key, entry);
  }
  return entry;
}

function rateLimiter(req, res, next) {
  const key = getClientKey(req);
  const now = Date.now();
  const entry = getOrCreateEntry(key);

  if (entry.blockedUntil && now < entry.blockedUntil) {
    const remainingMs = entry.blockedUntil - now;
    return res.status(429).json({
      error: "Too Many Requests",
      message: "You have been temporarily blocked due to too many requests. Please try again later.",
      remainingBlockSeconds: Math.ceil(remainingMs / 1000),
    });
  }

  if (entry.blockedUntil && now >= entry.blockedUntil) {
    entry.blockedUntil = null;
    entry.timestamps = [];
  }

  entry.timestamps = entry.timestamps.filter((t) => now - t < WINDOW_MS);

  if (entry.timestamps.length >= MAX_REQUESTS_PER_WINDOW) {
    entry.blockedUntil = now + BLOCK_DURATION_MS;
    return res.status(429).json({
      error: "Too Many Requests",
      message: "Rate limit exceeded. You are now blocked for 5 minutes.",
      remainingBlockSeconds: Math.ceil(BLOCK_DURATION_MS / 1000),
    });
  }

  entry.timestamps.push(now);
  res.setHeader("X-RateLimit-Limit", MAX_REQUESTS_PER_WINDOW);
  res.setHeader("X-RateLimit-Remaining", Math.max(0, MAX_REQUESTS_PER_WINDOW - entry.timestamps.length));
  next();
}

setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of store.entries()) {
    const stillBlocked = entry.blockedUntil && now < entry.blockedUntil;
    const hasRecentActivity = entry.timestamps.some((t) => now - t < WINDOW_MS);
    if (!stillBlocked && !hasRecentActivity) {
      store.delete(key);
    }
  }
}, 60 * 1000).unref();

module.exports = rateLimiter;
