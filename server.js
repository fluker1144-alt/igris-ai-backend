
require("dotenv").config();

const express = require("express");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors({
  origin: process.env.FRONTEND_URL || "*"
}));

app.use(express.json());

app.get("/", (req, res) => {
  res.json({
    name: "IGRIS AI Manager",
    status: "Backend running",
    version: "1.0.0"
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    youtube: "Not connected",
    publishing: "Approval required"
  });
});

app.listen(PORT, () => {
  console.log(`IGRIS backend running on port ${PORT}`);
});
