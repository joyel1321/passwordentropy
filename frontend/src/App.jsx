import React, { useState, useEffect, useRef } from "react";

const STRENGTH_COLORS = {
  Weak: "#dc2626",
  Medium: "#d97706",
  Strong: "#059669",
  "Very Strong": "#15803d",
};

const STRENGTH_PERCENT = {
  Weak: 25,
  Medium: 50,
  Strong: 75,
  "Very Strong": 100,
};

function App() {
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [blockedSeconds, setBlockedSeconds] = useState(0);
  const [copied, setCopied] = useState(false);

  const debounceRef = useRef(null);

  useEffect(() => {
    clearTimeout(debounceRef.current);

    if (password.length === 0) {
      setResult(null);
      setError("");
      return;
    }

    debounceRef.current = setTimeout(() => checkPassword(password), 350);
    return () => clearTimeout(debounceRef.current);
  }, [password]);

  useEffect(() => {
    if (blockedSeconds <= 0) return;
    const timer = setTimeout(() => setBlockedSeconds((s) => s - 1), 1000);
    return () => clearTimeout(timer);
  }, [blockedSeconds]);

  async function checkPassword(pwd) {
    setLoading(true);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: pwd }),
      });
      const data = await res.json();

      if (res.status === 429) {
        setError(data.error);
        setBlockedSeconds(data.remainingBlockSeconds || 300);
        setResult(null);
        return;
      }
      if (!res.ok) {
        setError(data.error || "Something went wrong.");
        setResult(null);
        return;
      }

      setError("");
      setResult(data);
    } catch (err) {
      setError("Could not reach the server. Is the backend running?");
      setResult(null);
    } finally {
      setLoading(false);
    }
  }

  function handleReset() {
    setPassword("");
    setResult(null);
    setError("");
  }

  function handleCopy() {
    if (!result) return;
    const summary = `Length: ${result.length}
Entropy: ${result.entropy} bits
Strength: ${result.strength}
Estimated crack time: ${result.crackTime}`;
    navigator.clipboard.writeText(summary);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  const isBlocked = blockedSeconds > 0;

  return (
    <div className="app-shell">
      <div className="card">
        <header className="header">
          <h1>Password Strength Analyzer</h1>
          <p className="subtitle">
            Real-time entropy, strength, and brute-force crack-time estimates.
            Nothing you type is ever stored.
          </p>
        </header>

        <div className="input-wrapper">
          <input
            type={showPassword ? "text" : "password"}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Enter a password to analyze..."
            autoComplete="new-password"
            disabled={isBlocked}
            className="password-input"
          />
          <button
            type="button"
            className="icon-btn"
            onClick={() => setShowPassword((s) => !s)}
            aria-label="Toggle password visibility"
          >
            {showPassword ? "Hide" : "Show"}
          </button>
        </div>

        <div className="button-row">
          <button className="btn btn-secondary" onClick={handleReset} disabled={!password}>
            Clear
          </button>
          <button className="btn btn-secondary" onClick={handleCopy} disabled={!result}>
            {copied ? "Copied ✓" : "Copy Result"}
          </button>
        </div>

        {loading && <p className="status-text">Analyzing…</p>}

        {isBlocked && (
          <div className="alert alert-error">
            <strong>Temporarily blocked.</strong> Too many requests.
            <br />
            Try again in{" "}
            <strong>
              {Math.floor(blockedSeconds / 60)}m {blockedSeconds % 60}s
            </strong>
            .
          </div>
        )}

        {!isBlocked && error && <div className="alert alert-error">{error}</div>}

        {!isBlocked && result && (
          <div className="results">
            <div className="strength-meter">
              <div className="strength-meter-track">
                <div
                  className="strength-meter-fill"
                  style={{
                    width: `${STRENGTH_PERCENT[result.strength] ?? 0}%`,
                    backgroundColor: STRENGTH_COLORS[result.strength] ?? "#ccc",
                  }}
                />
              </div>
              <span
                className="strength-label"
                style={{ color: STRENGTH_COLORS[result.strength] ?? "#333" }}
              >
                {result.strength}
              </span>
            </div>

            <div className="stat-grid">
              <div className="stat">
                <span className="stat-label">Length</span>
                <span className="stat-value">{result.length} characters</span>
              </div>
              <div className="stat">
                <span className="stat-label">Entropy</span>
                <span className="stat-value">{result.entropy} bits</span>
              </div>
              <div className="stat">
                <span className="stat-label">Character pool</span>
                <span className="stat-value">{result.poolSize} possible chars</span>
              </div>
              <div className="stat">
                <span className="stat-label">Crack time (est.)</span>
                <span className="stat-value">{result.crackTime}</span>
              </div>
            </div>

            <div className="charset-badges">
              <span className={`badge ${result.hasLower ? "badge-active" : "badge-inactive"}`}>a-z</span>
              <span className={`badge ${result.hasUpper ? "badge-active" : "badge-inactive"}`}>A-Z</span>
              <span className={`badge ${result.hasNumber ? "badge-active" : "badge-inactive"}`}>0-9</span>
              <span className={`badge ${result.hasSpecial ? "badge-active" : "badge-inactive"}`}>!@#$%</span>
            </div>

            <div className="recommendations">
              <h2>Recommendations</h2>
              <ul>
                {result.recommendations.map((rec, i) => (
                  <li key={i}>{rec}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {!result && !error && !loading && password.length === 0 && (
          <p className="empty-state">Start typing above to see your password's strength.</p>
        )}
      </div>

      <footer className="footer">Passwords are analyzed in memory only and are never saved.</footer>
    </div>
  );
}

export default App;