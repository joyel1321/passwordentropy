/**
 * passwordAnalyzer.js
 * Pure functions for password entropy, character-set detection,
 * brute-force time estimation, and strength classification.
 *
 * IMPORTANT: These functions never log, store, or persist the password.
 * The password only ever lives in memory for the duration of the request.
 */

// A small, common-password blocklist used to flag obviously weak passwords.
// (Not exhaustive — just enough to catch the most common offenders.)
const COMMON_PASSWORDS = new Set([
  "123456", "password", "123456789", "12345678", "12345", "1234567",
  "qwerty", "abc123", "password1", "111111", "123123", "admin",
  "letmein", "welcome", "monkey", "iloveyou", "qwerty123", "dragon",
  "football", "1234567890", "000000", "passw0rd", "master", "hello",
]);

const SPECIAL_CHARS = "!@#$%^&*()_+-=[]{}|;:'\",.<>/?`~\\";

/**
 * Detects which character classes are present in a password and
 * computes the effective character pool size used for entropy math.
 */
function detectCharacterSets(password) {
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  // Anything not a letter/digit counts as "special" (covers unicode symbols too)
  const hasSpecial = /[^a-zA-Z0-9]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasNumber) poolSize += 10;
  if (hasSpecial) poolSize += SPECIAL_CHARS.length; // approx. 32

  return {
    hasLower,
    hasUpper,
    hasNumber,
    hasSpecial,
    poolSize,
  };
}

/**
 * Shannon-style entropy estimate: bits = length * log2(poolSize)
 * This is the standard "worst case, random password" entropy formula.
 */
function calculateEntropy(password) {
  const { poolSize } = detectCharacterSets(password);
  if (password.length === 0 || poolSize === 0) return 0;
  return password.length * Math.log2(poolSize);
}

/**
 * Classifies strength based on entropy bits.
 * Thresholds are a common industry rule-of-thumb, not a formal standard.
 */
function classifyStrength(entropyBits, isCommon) {
  if (isCommon) return "Weak";
  if (entropyBits < 40) return "Weak";
  if (entropyBits < 60) return "Medium";
  if (entropyBits < 80) return "Strong";
  return "Very Strong";
}

/**
 * Estimates brute-force crack time in seconds, then formats it into a
 * human-readable string (seconds -> minutes -> hours -> days -> years).
 *
 * guessesPerSecond defaults to 1e9 (1 billion/sec), a commonly cited
 * figure for an offline attack using modern GPU hardware. We also
 * divide by 2 to represent the *average* case (attacker finds it
 * halfway through the keyspace on average).
 */
function estimateCrackTime(password, guessesPerSecond = 1_000_000_000) {
  const { poolSize } = detectCharacterSets(password);
  const length = password.length;

  if (length === 0 || poolSize === 0) {
    return { seconds: 0, humanReadable: "instantly" };
  }

  // combinations = poolSize^length, computed in log-space to avoid overflow
  const log2Combinations = length * Math.log2(poolSize);
  const log2AverageSeconds =
    log2Combinations - 1 - Math.log2(guessesPerSecond); // -1 == divide by 2

  // Convert back out of log-space safely, capping to avoid Infinity display issues
  let seconds;
  if (log2AverageSeconds > 1024) {
    seconds = Number.MAX_VALUE; // effectively "forever"
  } else {
    seconds = Math.pow(2, log2AverageSeconds);
  }

  return { seconds, humanReadable: formatDuration(seconds) };
}

/**
 * Converts a duration in seconds into a friendly string using the
 * largest sensible unit (seconds, minutes, hours, days, years, centuries...).
 */
function formatDuration(seconds) {
  if (!isFinite(seconds) || seconds >= 1e12) return "centuries";
  if (seconds < 1) return "instantly";

  const units = [
    { label: "second", secs: 1 },
    { label: "minute", secs: 60 },
    { label: "hour", secs: 3600 },
    { label: "day", secs: 86400 },
    { label: "month", secs: 2_629_800 }, // avg month
    { label: "year", secs: 31_557_600 }, // avg year (365.25 days)
    { label: "century", secs: 3_155_760_000 },
  ];

  // Find the biggest unit that the value still comfortably fits (>= 1)
  let chosen = units[0];
  for (const unit of units) {
    if (seconds >= unit.secs) {
      chosen = unit;
    } else {
      break;
    }
  }

  const value = seconds / chosen.secs;
  const rounded = value >= 100 ? Math.round(value) : Math.round(value * 100) / 100;
  const plural = rounded === 1 ? "" : "s";
  return `${rounded.toLocaleString()} ${chosen.label}${plural}`;
}

/**
 * Generates plain-language security recommendations based on the
 * detected weaknesses of the password.
 */
function generateRecommendations(password, charSets, entropyBits, isCommon) {
  const recs = [];

  if (isCommon) {
    recs.push("This password appears in common password lists — avoid it entirely.");
  }
  if (password.length < 12) {
    recs.push("Increase the length to at least 12 characters — length is the single biggest factor in password strength.");
  }
  if (!charSets.hasLower) recs.push("Add lowercase letters (a-z).");
  if (!charSets.hasUpper) recs.push("Add uppercase letters (A-Z).");
  if (!charSets.hasNumber) recs.push("Add numbers (0-9).");
  if (!charSets.hasSpecial) recs.push("Add special characters (e.g. !@#$%^&*).");
  if (/(.)\1{2,}/.test(password)) {
    recs.push("Avoid repeating the same character three or more times in a row.");
  }
  if (/^(?:0123456789|abcdefgh|qwerty|asdfgh)/i.test(password)) {
    recs.push("Avoid keyboard patterns or sequential characters.");
  }
  if (entropyBits < 60 && recs.length === 0) {
    recs.push("Consider using a longer passphrase (e.g. four random words) for stronger, more memorable security.");
  }
  if (recs.length === 0) {
    recs.push("This password looks strong. Consider using a password manager to keep it unique per account.");
  }

  return recs;
}

/**
 * Full analysis pipeline — the single function the API route calls.
 * The password itself is never included in the returned object.
 */
function analyzePassword(password) {
  if (typeof password !== "string") {
    throw new Error("Password must be a string.");
  }

  const charSets = detectCharacterSets(password);
  const entropyBits = calculateEntropy(password);
  const isCommon = COMMON_PASSWORDS.has(password.toLowerCase());
  const strength = classifyStrength(entropyBits, isCommon);
  const crackTimeOffline = estimateCrackTime(password, 1_000_000_000); // 1B/s (GPU, offline)
  const crackTimeOnline = estimateCrackTime(password, 10); // 10/s (throttled online attack)
  const recommendations = generateRecommendations(password, charSets, entropyBits, isCommon);

  return {
    length: password.length,
    entropyBits: Math.round(entropyBits * 100) / 100,
    strength,
    isCommonPassword: isCommon,
    characterSets: {
      hasLowercase: charSets.hasLower,
      hasUppercase: charSets.hasUpper,
      hasNumbers: charSets.hasNumber,
      hasSpecialChars: charSets.hasSpecial,
      poolSize: charSets.poolSize,
    },
    crackTime: {
      offlineFastAttack: crackTimeOffline.humanReadable, // 1B guesses/sec
      onlineThrottled: crackTimeOnline.humanReadable, // 10 guesses/sec
      offlineSeconds: crackTimeOffline.seconds,
    },
    recommendations,
  };
}

module.exports = {
  analyzePassword,
  detectCharacterSets,
  calculateEntropy,
  estimateCrackTime,
  classifyStrength,
  formatDuration,
};