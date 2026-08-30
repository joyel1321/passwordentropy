const requests = {};
const blocked = {};

const WINDOW_MS = 10 * 1000; // 10 seconds
const MAX_REQUESTS_PER_WINDOW = 5;
const BLOCK_DURATION_MS = 5 * 60 * 1000; // 5 minutes

function rateLimiter(req, res, next) {
  const ip = req.ip;
  const now = Date.now();

  if (blocked[ip] && now < blocked[ip]) {
    const secondsLeft = Math.ceil((blocked[ip] - now) / 1000);
    return res.status(429).json({
      error: "You are temporarily blocked. Try again later.",
      remainingBlockSeconds: secondsLeft,
    });
  }

  requests[ip] = (requests[ip] || []).filter((t) => now - t < WINDOW);

  if (requests[ip].length >= MAX_REQUESTS) {
    blocked[ip] = now + BLOCK_TIME;
    return res.status(429).json({
      error: "Too many requests. You are now blocked for 5 minutes.",
      remainingBlockSeconds: BLOCK_TIME / 1000,
    });
  }

  requests[ip].push(now);
  next();
}

module.exports = rateLimiter;
