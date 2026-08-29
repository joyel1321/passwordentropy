/**
 * rateLimiter.js
 * Custom in-memory, IP-based rate limiter (no external library).
 *
 * Rules:
 *  - Max 5 requests within a 10 second sliding window per IP.
 *  - If exceeded, the IP is blocked for 5 minutes.
 *  - While blocked, every request gets a 429 with the remaining block time.
 *
 * NOTE: In-memory storage means limits reset if the server restarts,
 * and won't be shared across multiple server instances/processes.
 * For a multi-instance deployment, back this with Redis instead.
 */

const WINDOW_MS = 10 * 1000; // 10 seconds
const MAX_REQUESTS_PER_WINDOW = 5;
const BLOCK_DURATION_MS = 5 * 60 * 1000; // 5 minutes

// Map<ip, { timestamps: number[], blockedUntil: number|null }>
const store = new Map();

function getClientIp(req) {
  // Respect X-Forwarded-For when behind a proxy/load balancer, else fall back.
  const forwarded = req.headers["x-forwarded-for"];
  if (forwarded) {
    return forwarded.split(",")[0].trim();
  }
  return req.ip || req.socket.remoteAddress || "unknown";
}

function getOrCreateEntry(ip) {
  let entry = store.get(ip);
  if (!entry) {
    entry = { timestamps: [], blockedUntil: null };
    store.set(ip, entry);
  }
  return entry;
}

function rateLimiter(req, res, next) {
  const ip = getClientIp(req);
  const now = Date.now();
  const entry = getOrCreateEntry(ip);

  // Currently blocked?
  if (entry.blockedUntil && now < entry.blockedUntil) {
    const remainingMs = entry.blockedUntil - now;
    return res.status(429).json({
      error: "Too Many Requests",
      message: "You have been temporarily blocked due to too many requests. Please try again later.",
      remainingBlockSeconds: Math.ceil(remainingMs / 1000),
    });
  }

  // Block expired — reset it
  if (entry.blockedUntil && now >= entry.blockedUntil) {
    entry.blockedUntil = null;
    entry.timestamps = [];
  }

  // Drop timestamps outside the current sliding window
  entry.timestamps = entry.timestamps.filter((t) => now - t < WINDOW_MS);

  if (entry.timestamps.length >= MAX_REQUESTS_PER_WINDOW) {
    // Exceeded the limit -> block this IP
    entry.blockedUntil = now + BLOCK_DURATION_MS;
    return res.status(429).json({
      error: "Too Many Requests",
      message: `Rate limit exceeded (${MAX_REQUESTS_PER_WINDOW} requests per ${WINDOW_MS / 1000}s). You are now blocked for ${BLOCK_DURATION_MS / 60000} minutes.`,
      remainingBlockSeconds: Math.ceil(BLOCK_DURATION_MS / 1000),
    });
  }

  // Record this request and continue
  entry.timestamps.push(now);
  res.setHeader("X-RateLimit-Limit", MAX_REQUESTS_PER_WINDOW);
  res.setHeader("X-RateLimit-Remaining", Math.max(0, MAX_REQUESTS_PER_WINDOW - entry.timestamps.length));
  next();
}

// Periodic cleanup so the Map doesn't grow unbounded with stale IPs.
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of store.entries()) {
    const stillBlocked = entry.blockedUntil && now < entry.blockedUntil;
    const hasRecentActivity = entry.timestamps.some((t) => now - t < WINDOW_MS);
    if (!stillBlocked && !hasRecentActivity) {
      store.delete(ip);
    }
  }
}, 60 * 1000).unref();

module.exports = rateLimiter;