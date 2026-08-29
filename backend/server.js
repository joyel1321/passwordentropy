const express = require("express");
const cors = require("cors");
const rateLimiter = require("./middleware/rateLimiter");
const apiRoutes = require("./routes/api");

const app = express();
const PORT = 5000;

app.use(cors());
app.use(express.json());

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});
app.use("/api", rateLimiter, apiRoutes);

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});