
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const { google } = require("googleapis");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors({
  origin: process.env.FRONTEND_URL || "*"
}));

app.use(express.json());

const oauth2Client = new google.auth.OAuth2(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI
);

const pendingStates = new Map();
let youtubeTokens = null;

const scopes = [
  "https://www.googleapis.com/auth/youtube.readonly",
  "https://www.googleapis.com/auth/youtube.upload",
  "https://www.googleapis.com/auth/yt-analytics.readonly"
];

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
    youtube: youtubeTokens ? "Connected" : "Not connected",
    publishing: "Approval required"
  });
});

// Start Google authorization
app.get("/auth/google", (req, res) => {
  if (!process.env.GOOGLE_CLIENT_ID ||
      !process.env.GOOGLE_CLIENT_SECRET ||
      !process.env.GOOGLE_REDIRECT_URI) {
    return res.status(500).send("Google OAuth environment variables are missing.");
  }

  const state = crypto.randomBytes(32).toString("hex");

  pendingStates.set(state, Date.now());

  const authUrl = oauth2Client.generateAuthUrl({
    access_type: "offline",
    prompt: "consent",
    scope: scopes,
    state
  });

  res.redirect(authUrl);
});

// Google OAuth callback
app.get("/auth/google/callback", async (req, res) => {
  const { code, state, error } = req.query;

  if (error) {
    return res.status(400).send("Google authorization was not completed.");
  }

  const createdAt = pendingStates.get(state);
  pendingStates.delete(state);

  if (!createdAt || Date.now() - createdAt > 10 * 60 * 1000) {
    return res.status(400).send("Invalid or expired authorization request. Please try again.");
  }

  if (!code) {
    return res.status(400).send("Authorization code missing.");
  }

  try {
    const { tokens } = await oauth2Client.getToken(code);

    youtubeTokens = tokens;

    res.send(`
      <!DOCTYPE html>
      <html>
      <head><meta name="viewport" content="width=device-width, initial-scale=1"></head>
      <body style="background:#090910;color:white;font-family:Arial;text-align:center;padding:40px">
        <h2>IGRIS Google Authorization Successful</h2>
        <p>Your Google authorization was received.</p>
        <p>YouTube publishing still requires your approval.</p>
      </body>
      </html>
    `);
  } catch (err) {
    console.error("Google OAuth error:", err.message);
    res.status(500).send("Google authorization failed. Check backend configuration.");
  }
});

app.listen(PORT, () => {
  console.log(`IGRIS backend running on port ${PORT}`);
});
