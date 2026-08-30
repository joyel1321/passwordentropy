const express = require("express");
const cors = require("cors");
const rateLimiter = require("./middleware/rateLimiter");
const apiRoutes = require("./routes/api");

const app = express();
const PORT = process.env.PORT || 5000;

app.set("trust proxy", 1); // <-- ADD THIS LINE — fixes shared-IP issue on Render

app.use(cors());
app.use(express.json());

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.use("/api", rateLimiter, apiRoutes);

app.listen(PORT, () => {
  console.log("Server running on port " + PORT);
});
