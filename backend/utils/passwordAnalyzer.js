const COMMON_PASSWORDS = ["123456", "password", "12345678", "qwerty", "abc123", "111111", "admin"];

function analyzePassword(password) {
  const length = password.length;

  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSpecial = /[^a-zA-Z0-9]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasNumber) poolSize += 10;
  if (hasSpecial) poolSize += 32;

  const entropy = poolSize > 0 ? Math.round(length * Math.log2(poolSize) * 100) / 100 : 0;

  const isCommon = COMMON_PASSWORDS.includes(password.toLowerCase());
  let strength = "Weak";
  if (!isCommon) {
    if (entropy >= 80) strength = "Very Strong";
    else if (entropy >= 60) strength = "Strong";
    else if (entropy >= 40) strength = "Medium";
  }

 
  const guessesPerSecond = 1_000_000_000;
  const totalGuesses = Math.pow(poolSize, length);
  const seconds = totalGuesses / guessesPerSecond;
  const crackTime = formatTime(seconds);


  const recommendations = [];
  if (isCommon) recommendations.push("This is a very common password. Avoid it.");
  if (length < 12) recommendations.push("Make it longer (12+ characters is best).");
  if (!hasLower) recommendations.push("Add lowercase letters.");
  if (!hasUpper) recommendations.push("Add uppercase letters.");
  if (!hasNumber) recommendations.push("Add numbers.");
  if (!hasSpecial) recommendations.push("Add special characters like ! @ # $.");
  if (recommendations.length === 0) recommendations.push("Looks good!");

  return {
    length,
    entropy,
    strength,
    poolSize,
    hasLower,
    hasUpper,
    hasNumber,
    hasSpecial,
    crackTime,
    recommendations,
  };
}
function formatTime(seconds) {
  if (seconds < 1) return "instantly";
  const units = [
    ["seconds", 1],
    ["minutes", 60],
    ["hours", 3600],
    ["days", 86400],
    ["years", 31557600],
  ];

  let result = `${Math.round(seconds)} seconds`;
  for (const [name, secs] of units) {
    if (seconds >= secs) {
      result = `${Math.round(seconds / secs)} ${name}`;
    }
  }
  return result;
}

module.exports = { analyzePassword };