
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

const required = [
  "GOOGLE_CLIENT_ID",
  "GOOGLE_CLIENT_SECRET",
  "GOOGLE_REDIRECT_URI",
  "SUPABASE_URL",
  "SUPABASE_SECRET_KEY",
  "TOKEN_ENCRYPTION_KEY"
];

for (const name of required) {
  if (!process.env[name]) {
    throw new Error(`Missing environment variable: ${name}`);
  }
}

const encryptionKey = Buffer.from(
  process.env.TOKEN_ENCRYPTION_KEY,
  "hex"
);

if (
  encryptionKey.length !== 32 ||
  !/^[a-fA-F0-9]{64}$/.test(process.env.TOKEN_ENCRYPTION_KEY)
) {
  throw new Error("TOKEN_ENCRYPTION_KEY must be 64 hexadecimal characters.");
}

const supabaseUrl = process.env.SUPABASE_URL.replace(/\/$/, "");
const supabaseKey = process.env.SUPABASE_SECRET_KEY;
const tableUrl = `${supabaseUrl}/rest/v1/igris_google_tokens`;

const oauth2Client = new google.auth.OAuth2(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI
);

let youtubeTokens = null;
let storageReady = false;
const pendingStates = new Map();

const scopes = [
  "https://www.googleapis.com/auth/youtube.readonly",
  "https://www.googleapis.com/auth/youtube.upload",
  "https://www.googleapis.com/auth/yt-analytics.readonly"
];

function supabaseHeaders(extra = {}) {
  return {
    apikey: supabaseKey,
    Authorization: `Bearer ${supabaseKey}`,
    "Content-Type": "application/json",
    ...extra
  };
}

function encryptTokens(tokens) {
  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    encryptionKey,
    iv
  );

  let encrypted = cipher.update(
    JSON.stringify(tokens),
    "utf8",
    "hex"
  );

  encrypted += cipher.final("hex");

  return {
    encrypted_tokens: encrypted,
    iv: iv.toString("hex"),
    auth_tag: cipher.getAuthTag().toString("hex")
  };
}

function decryptTokens(row) {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    encryptionKey,
    Buffer.from(row.iv, "hex")
  );

  decipher.setAuthTag(
    Buffer.from(row.auth_tag, "hex")
  );

  let decrypted = decipher.update(
    row.encrypted_tokens,
    "hex",
    "utf8"
  );

  decrypted += decipher.final("utf8");

  return JSON.parse(decrypted);
}

async function loadTokens() {
  const response = await fetch(
    `${tableUrl}?id=eq.google&select=encrypted_tokens,iv,auth_tag`,
    {
      headers: supabaseHeaders(),
      signal: AbortSignal.timeout(10000)
    }
  );

  if (!response.ok) {
    throw new Error(`Supabase load failed: ${response.status}`);
  }

  const rows = await response.json();

  if (!rows.length) {
    console.log("No saved Google authorization found.");
    return null;
  }

  const tokens = decryptTokens(rows[0]);
  storageReady = true;
  return tokens;
}

async function saveTokens(tokens) {
  const encrypted = encryptTokens(tokens);

  const response = await fetch(
    `${tableUrl}?on_conflict=id`,
    {
      method: "POST",
      headers: supabaseHeaders({
        Prefer: "resolution=merge-duplicates,return=minimal"
      }),
      body: JSON.stringify({
        id: "google",
        ...encrypted,
        updated_at: new Date().toISOString()
      }),
      signal: AbortSignal.timeout(10000)
    }
  );

  if (!response.ok) {
    throw new Error(`Supabase save failed: ${response.status}`);
  }

  storageReady = true;
}

app.get("/", (req, res) => {
  res.json({
    name: "IGRIS AI Manager",
    status: "Backend running",
    version: "2.0.0"
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    youtube: youtubeTokens ? "Connected" : "Not connected",
    storage: storageReady ? "Verified" : "Not verified",
    publishing: "Approval required"
  });
});

app.get("/api/storage-check", async (req, res) => {
  try {
    const savedTokens = await loadTokens();

    res.json({
      success: true,
      saved: Boolean(savedTokens),
      decryptable: Boolean(savedTokens),
      refreshTokenSaved: Boolean(savedTokens?.refresh_token),
      storage: "Supabase encrypted token record checked"
    });
  } catch (err) {
    console.error("Storage check failed:", err.message);
    res.status(503).json({
      success: false,
      saved: false,
      storage: "Storage check failed"
    });
  }
});

app.get("/api/channel", async (req, res) => {
  if (!youtubeTokens) {
    return res.status(401).json({
      success: false,
      error: "YouTube is not connected"
    });
  }

  try {
    oauth2Client.setCredentials(youtubeTokens);

    const youtube = google.youtube({
      version: "v3",
      auth: oauth2Client
    });

    const response = await youtube.channels.list({
      part: ["snippet", "statistics", "contentDetails"],
      mine: true
    });

    const channel = response.data.items?.[0];

    if (!channel) {
      return res.status(404).json({
        success: false,
        error: "No YouTube channel was found for this Google account"
      });
    }

    res.json({
      success: true,
      channel: {
        id: channel.id,
        title: channel.snippet?.title || "",
        description: channel.snippet?.description || "",
        customUrl: channel.snippet?.customUrl || "",
        thumbnail: channel.snippet?.thumbnails?.default?.url || "",
        subscribers: channel.statistics?.subscriberCount || "0",
        views: channel.statistics?.viewCount || "0",
        videoCount: channel.statistics?.videoCount || "0",
        uploadsPlaylistId: channel.contentDetails?.relatedPlaylists?.uploads || ""
      }
    });
  } catch (err) {
    console.error("YouTube channel request failed:", err.message);
    res.status(502).json({
      success: false,
      error: "Could not retrieve YouTube channel information. Check API access and Render logs."
    });
  }
});

app.get("/api/analytics", async (req, res) => {
  if (!youtubeTokens) {
    return res.status(401).json({
      success: false,
      error: "YouTube is not connected"
    });
  }

  try {
    oauth2Client.setCredentials(youtubeTokens);

    const analytics = google.youtubeAnalytics({
      version: "v2",
      auth: oauth2Client
    });

    const end = new Date(Date.now() - 86400000);
    const start = new Date(Date.now() - 28 * 86400000);
    const formatDate = (date) => date.toISOString().slice(0, 10);

    const response = await analytics.reports.query({
      ids: "channel==MINE",
      startDate: formatDate(start),
      endDate: formatDate(end),
      metrics: "views,estimatedMinutesWatched,averageViewDuration,subscribersGained,subscribersLost",
      dimensions: "day",
      sort: "day"
    });

    res.json({
      success: true,
      period: {
        startDate: formatDate(start),
        endDate: formatDate(end)
      },
      columnHeaders: response.data.columnHeaders || [],
      rows: response.data.rows || []
    });
  } catch (err) {
    console.error("YouTube analytics request failed:", err.message);
    res.status(502).json({
      success: false,
      error: "Could not retrieve YouTube analytics. Confirm YouTube Analytics API is enabled in Google Cloud and try again."
    });
  }
});

app.get("/auth/google", (req, res) => {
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

app.get("/auth/google/callback", async (req, res) => {
  const { code, state, error } = req.query;

  if (error) {
    return res.status(400).send(
      "Google authorization was not completed."
    );
  }

  const createdAt = pendingStates.get(state);
  pendingStates.delete(state);

  if (
    !createdAt ||
    Date.now() - createdAt > 10 * 60 * 1000
  ) {
    return res.status(400).send(
      "Invalid or expired authorization. Please try again."
    );
  }

  if (!code) {
    return res.status(400).send(
      "Authorization code missing."
    );
  }

  try {
    const { tokens } = await oauth2Client.getToken(code);

    const previousTokens = youtubeTokens || await loadTokens();

    if (!tokens.refresh_token && previousTokens?.refresh_token) {
      tokens.refresh_token = previousTokens.refresh_token;
    }

    await saveTokens(tokens);

    youtubeTokens = tokens;
    oauth2Client.setCredentials(tokens);

    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <meta name="viewport" content="width=device-width, initial-scale=1">
      </head>
      <body style="background:#090910;color:white;font-family:Arial;text-align:center;padding:40px">
        <h2>IGRIS Google Authorization Successful</h2>
        <p>Your encrypted Google tokens were saved.</p>
        <p>YouTube publishing still requires your approval.</p>
      </body>
      </html>
    `);
  } catch (err) {
    console.error("Google authorization or storage failed:", err.message);

    res.status(500).send(
      "Authorization or secure storage failed. Check Render logs."
    );
  }
});

function startServer() {
  app.listen(PORT, () => {
    console.log(`IGRIS backend listening on port ${PORT}`);

    // Restore saved credentials after the HTTP server is listening.
    // This prevents a slow storage request from causing deployment timeouts.
    loadTokens()
      .then((savedTokens) => {
        if (savedTokens) {
          youtubeTokens = savedTokens;
          oauth2Client.setCredentials(savedTokens);
          console.log("Saved Google authorization restored.");
        } else {
          console.log("No saved Google authorization found.");
        }
      })
      .catch((err) => {
        console.error("Could not restore saved tokens:", err.message);
      });
  });
}

startServer();
