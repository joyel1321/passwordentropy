const express = require("express");
const { analyzePassword } = require("../utils/passwordAnalyzer");

const router = express.Router();

// POST /api/analyze  -> { password: "..." }
router.post("/analyze", (req, res) => {
  const password = req.body.password;

  if (!password || typeof password !== "string") {
    return res.status(400).json({ error: "Please provide a password." });
  }

  try {
    const result = analyzePassword(password);
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: "Something went wrong." });
  }
});

module.exports = router;