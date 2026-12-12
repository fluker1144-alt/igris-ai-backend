require("dotenv").config();

const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const { google } = require("googleapis");
const multer = require("multer");
const fs = require("fs");
const os = require("os");
const path = require("path");
const sharp = require("sharp");
const { EdgeTTS } = require("node-edge-tts");
const ffmpegPath = require("ffmpeg-static");
const { execFile } = require("child_process");
const { promisify } = require("util");
const runFile = promisify(execFile);

const app = express();
const PORT = process.env.PORT || 3000;

// GitHub Pages dashboard calls this API from a different origin.
// Reflect the requesting origin; no cookies or credentialed CORS are used.
const allowedOrigin = new URL(process.env.FRONTEND_URL || "https://fluker1144-alt.github.io/igris-ai-manager/").origin;
app.use(cors({ origin: (origin, callback) => callback(null, !origin || origin === allowedOrigin), methods: ["GET", "POST", "PUT", "OPTIONS"], allowedHeaders: ["Content-Type", "Authorization"], exposedHeaders: ["X-IGRIS-Stock-Credits"] }));

app.use(express.json({ limit: "5mb" }));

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

const encryptionKey = Buffer.from(process.env.TOKEN_ENCRYPTION_KEY, "hex");
if (encryptionKey.length !== 32 || !/^[a-fA-F0-9]{64}$/.test(process.env.TOKEN_ENCRYPTION_KEY)) {
  throw new Error("TOKEN_ENCRYPTION_KEY must be 64 hexadecimal characters.");
}

const supabaseUrl = process.env.SUPABASE_URL.replace(/\/$/, "");
const supabaseKey = process.env.SUPABASE_SECRET_KEY;
const tableUrl = `${supabaseUrl}/rest/v1/igris_google_tokens`;
const oauth2Client = new google.auth.OAuth2(process.env.GOOGLE_CLIENT_ID, process.env.GOOGLE_CLIENT_SECRET, process.env.GOOGLE_REDIRECT_URI);

let youtubeTokens = null;
let storageReady = false;
const pendingStates = new Map();
const ownerSessions = new Map();
const OWNER_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const videoUpload = multer({ dest: os.tmpdir(), limits: { fileSize: 512 * 1024 * 1024 }, fileFilter: (req, file, cb) => cb(null, /^video\//i.test(file.mimetype) || file.mimetype === "image/png") });

function requireOwnerSession(req, res, next) {
  const supplied = String(req.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
  const session = supplied ? ownerSessions.get(supplied) : null;
  if (!session || session.expiresAt <= Date.now()) {
    if (supplied) ownerSessions.delete(supplied);
    return res.status(401).json({ success: false, error: "Google sign-in required or session expired. Sign in with the owner Google account." });
  }
  req.ownerSessionToken = supplied;
  req.ownerEmail = session.email;
  next();
}
const scopes = [
  "openid",
  "email",
  "profile",
  "https://www.googleapis.com/auth/youtube.readonly",
  "https://www.googleapis.com/auth/youtube.upload",
  "https://www.googleapis.com/auth/yt-analytics.readonly"
];

function supabaseHeaders(extra = {}) {
  return { apikey: supabaseKey, Authorization: `Bearer ${supabaseKey}`, "Content-Type": "application/json", ...extra };
}

function encryptTokens(tokens) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey, iv);
  let encrypted = cipher.update(JSON.stringify(tokens), "utf8", "hex");
  encrypted += cipher.final("hex");
  return { encrypted_tokens: encrypted, iv: iv.toString("hex"), auth_tag: cipher.getAuthTag().toString("hex") };
}

function decryptTokens(row) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", encryptionKey, Buffer.from(row.iv, "hex"));
  decipher.setAuthTag(Buffer.from(row.auth_tag, "hex"));
  let decrypted = decipher.update(row.encrypted_tokens, "hex", "utf8");
  decrypted += decipher.final("utf8");
  return JSON.parse(decrypted);
}

async function loadTokens() {
  const response = await fetch(`${tableUrl}?id=eq.google&select=encrypted_tokens,iv,auth_tag`, { headers: supabaseHeaders(), signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw new Error(`Supabase load failed: ${response.status}`);
  const rows = await response.json();
  if (!rows.length) { console.log("No saved Google authorization found."); return null; }
  const tokens = decryptTokens(rows[0]);
  storageReady = true;
  return tokens;
}

async function saveTokens(tokens) {
  const encrypted = encryptTokens(tokens);
  const response = await fetch(`${tableUrl}?on_conflict=id`, {
    method: "POST",
    headers: supabaseHeaders({ Prefer: "resolution=merge-duplicates,return=minimal" }),
    body: JSON.stringify({ id: "google", ...encrypted, updated_at: new Date().toISOString() }),
    signal: AbortSignal.timeout(10000)
  });
  if (!response.ok) throw new Error(`Supabase save failed: ${response.status}`);
  storageReady = true;
}

app.get("/", (req, res) => res.json({ name: "IGRIS AI Manager", status: "Backend running", version: "2.0.0" }));
app.get("/api/health", (req, res) => res.json({ success: true, youtube: youtubeTokens ? "Connected" : "Not connected", storage: storageReady ? "Verified" : "Not verified", ai: process.env.GEMINI_API_KEY ? "Configured" : "Not configured", videoUpload: Boolean(youtubeTokens), analytics: Boolean(youtubeTokens), publishing: "Approval required", cinematicEngine: process.env.IGRIS_MEDIA_ENGINE_URL ? "Configured" : "Not configured", publicAutoPublish: false }));

let hfCheckLastAt = 0;
app.get("/api/huggingface/check", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const token = String(process.env.HF_TOKEN || "").trim();
  if (!token) return res.status(200).json({ success: true, configured: false, authenticated: false, message: "HF_TOKEN is not configured in Render." });
  if (Date.now() - hfCheckLastAt < 30000) return res.status(429).json({ success: false, message: "Please wait 30 seconds before checking again." });
  hfCheckLastAt = Date.now();
  try {
    const response = await fetch("https://huggingface.co/api/whoami-v2", {
      headers: { Authorization: "Bearer " + token, Accept: "application/json" },
      signal: AbortSignal.timeout(12000)
    });
    if (!response.ok) {
      return res.status(200).json({
        success: true, configured: true, authenticated: false,
        status: response.status,
        message: response.status === 401 || response.status === 403
          ? "Hugging Face rejected this token. Check that it is active and correctly saved in Render."
          : "Hugging Face identity check could not be completed. Try again later."
      });
    }
    const identity = await response.json();
    return res.json({
      success: true, configured: true, authenticated: Boolean(identity && identity.name),
      message: identity && identity.name ? "Hugging Face token is valid. This check does not test video-generation access." : "Hugging Face did not return a valid account identity."
    });
  } catch (err) {
    console.error("Hugging Face authentication check failed:", err.name || "request error");
    return res.status(200).json({ success: true, configured: true, authenticated: false, message: "Could not reach Hugging Face. Check again later." });
  }
});

app.get("/api/auth/session", requireOwnerSession, (req, res) => {
  res.set("Cache-Control", "no-store").json({ success: true, email: req.ownerEmail, expiresAt: ownerSessions.get(req.ownerSessionToken).expiresAt });
});
app.post("/api/auth/logout", requireOwnerSession, (req, res) => {
  ownerSessions.delete(req.ownerSessionToken);
  res.json({ success: true });
});

app.get("/api/storage-check", requireOwnerSession, async (req, res) => {
  try {
    const savedTokens = await loadTokens();
    res.json({ success: true, saved: Boolean(savedTokens), decryptable: Boolean(savedTokens), refreshTokenSaved: Boolean(savedTokens?.refresh_token), storage: "Supabase encrypted token record checked" });
  } catch (err) {
    console.error("Storage check failed:", err.message);
    res.status(503).json({ success: false, saved: false, storage: "Storage check failed" });
  }
});


const IGRIS_PROJECT_BUCKET = "igris-private";
const IGRIS_PROJECT_OBJECT = "projects/owner-projects.json";

async function ensureProjectsBucket() {
  const bucketUrl = `${supabaseUrl}/storage/v1/bucket/${IGRIS_PROJECT_BUCKET}`;
  const check = await fetch(bucketUrl, { headers: supabaseHeaders(), signal: AbortSignal.timeout(10000) });
  if (check.ok) return;
  if (check.status !== 404) throw new Error(`Supabase project bucket check failed: ${check.status}`);
  const created = await fetch(`${supabaseUrl}/storage/v1/bucket`, {
    method: "POST",
    headers: supabaseHeaders(),
    body: JSON.stringify({ id: IGRIS_PROJECT_BUCKET, name: IGRIS_PROJECT_BUCKET, public: false, file_size_limit: 4194304, allowed_mime_types: ["application/json"] }),
    signal: AbortSignal.timeout(10000)
  });
  if (!created.ok && created.status !== 409) throw new Error(`Supabase project bucket creation failed: ${created.status}`);
}

app.get("/api/projects", requireOwnerSession, async (req, res) => {
  try {
    await ensureProjectsBucket();
    const response = await fetch(`${supabaseUrl}/storage/v1/object/${IGRIS_PROJECT_BUCKET}/${IGRIS_PROJECT_OBJECT}`, {
      headers: supabaseHeaders(),
      signal: AbortSignal.timeout(15000)
    });
    if (response.status === 404) return res.json({ success: true, projects: [], updatedAt: null });
    if (!response.ok) throw new Error(`Supabase project download failed: ${response.status}`);
    const saved = await response.json();
    res.json({ success: true, projects: Array.isArray(saved.projects) ? saved.projects : [], updatedAt: saved.updatedAt || null });
  } catch (err) {
    console.error("IGRIS project load failed:", err.message);
    res.status(503).json({ success: false, error: "Secure project sync is unavailable. Your local projects remain on this device." });
  }
});

app.put("/api/projects", requireOwnerSession, async (req, res) => {
  try {
    const projects = req.body?.projects;
    if (!Array.isArray(projects) || projects.length > 100) return res.status(400).json({ success: false, error: "Send a project list containing at most 100 items." });
    const payload = JSON.stringify({ projects, updatedAt: new Date().toISOString() });
    if (Buffer.byteLength(payload, "utf8") > 4 * 1024 * 1024) return res.status(413).json({ success: false, error: "Project backup exceeds the 4 MB limit. Export older projects first." });
    await ensureProjectsBucket();
    const response = await fetch(`${supabaseUrl}/storage/v1/object/${IGRIS_PROJECT_BUCKET}/${IGRIS_PROJECT_OBJECT}`, {
      method: "POST",
      headers: supabaseHeaders({ "x-upsert": "true", "Content-Type": "application/json" }),
      body: payload,
      signal: AbortSignal.timeout(20000)
    });
    if (!response.ok) throw new Error(`Supabase project upload failed: ${response.status}`);
    res.json({ success: true, count: projects.length, updatedAt: JSON.parse(payload).updatedAt });
  } catch (err) {
    console.error("IGRIS project save failed:", err.message);
    res.status(503).json({ success: false, error: "Secure project sync failed. Your local projects remain on this device." });
  }
});

app.get("/api/channel", requireOwnerSession, async (req, res) => {
  if (!youtubeTokens) return res.status(401).json({ success: false, error: "YouTube is not connected" });
  try {
    oauth2Client.setCredentials(youtubeTokens);
    const youtube = google.youtube({ version: "v3", auth: oauth2Client });
    const response = await youtube.channels.list({ part: ["snippet", "statistics", "contentDetails"], mine: true });
    const channel = response.data.items?.[0];
    if (!channel) return res.status(404).json({ success: false, error: "No YouTube channel was found for this Google account" });
    res.json({ success: true, channel: {
      id: channel.id, title: channel.snippet?.title || "", description: channel.snippet?.description || "", customUrl: channel.snippet?.customUrl || "", thumbnail: channel.snippet?.thumbnails?.default?.url || "", subscribers: channel.statistics?.subscriberCount || "0", views: channel.statistics?.viewCount || "0", videoCount: channel.statistics?.videoCount || "0", uploadsPlaylistId: channel.contentDetails?.relatedPlaylists?.uploads || ""
    }});
  } catch (err) {
    console.error("YouTube channel request failed:", err.message);
    res.status(502).json({ success: false, error: "Could not retrieve YouTube channel information. Check API access and Render logs." });
  }
});

app.get("/api/trends", requireOwnerSession, async (req, res) => {
  if (!youtubeTokens) return res.status(401).json({ success: false, error: "Connect YouTube first." });
  try {
    oauth2Client.setCredentials(youtubeTokens);
    const youtube = google.youtube({ version: "v3", auth: oauth2Client });
    const response = await youtube.videos.list({ part: ["snippet", "statistics"], chart: "mostPopular", regionCode: "IN", maxResults: 15 });
    const trends = (response.data.items || []).map(item => ({ title: item.snippet?.title || "", channel: item.snippet?.channelTitle || "", categoryId: item.snippet?.categoryId || "", views: Number(item.statistics?.viewCount || 0) })).filter(item => item.title);
    res.json({ success: true, region: "IN", source: "YouTube mostPopular", checkedAt: new Date().toISOString(), trends });
  } catch (err) {
    console.error("YouTube trend request failed:", err.message);
    res.status(502).json({ success: false, error: "YouTube trend data is temporarily unavailable. Try again later." });
  }
});
app.get("/api/analytics", requireOwnerSession, async (req, res) => {
  if (!youtubeTokens) return res.status(401).json({ success: false, error: "YouTube is not connected" });
  try {
    oauth2Client.setCredentials(youtubeTokens);
    const analytics = google.youtubeAnalytics({ version: "v2", auth: oauth2Client });
    const end = new Date(Date.now() - 86400000);
    const start = new Date(Date.now() - 28 * 86400000);
    const formatDate = date => date.toISOString().slice(0, 10);
    const response = await analytics.reports.query({ ids: "channel==MINE", startDate: formatDate(start), endDate: formatDate(end), metrics: "views,estimatedMinutesWatched,averageViewDuration,subscribersGained,subscribersLost", dimensions: "day", sort: "day" });
    res.json({ success: true, period: { startDate: formatDate(start), endDate: formatDate(end) }, columnHeaders: response.data.columnHeaders || [], rows: response.data.rows || [] });
  } catch (err) {
    console.error("YouTube analytics request failed:", err.message);
    res.status(502).json({ success: false, error: "Could not retrieve YouTube analytics. Confirm YouTube Analytics API is enabled in Google Cloud and try again." });
  }
});



app.post("/api/ai/generate", requireOwnerSession, async (req, res) => {
  try {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) return res.status(503).json({ success: false, error: "AI provider is not configured yet. Add GEMINI_API_KEY in Render Environment to enable real AI generation." });
    const kind = String(req.body.kind || "script");
    const idea = String(req.body.idea || "").trim();
    const language = String(req.body.language || "Hindi and English");
    const format = String(req.body.format || "Long cinematic film");
    const genre = String(req.body.genre || "Cinematic adventure");
    if (!idea || idea.length > 3000) return res.status(400).json({ success: false, error: "Enter a story idea (maximum 3,000 characters)." });
    const tasks = {
      story: "Create an original cinematic story outline with a strong hook, characters, conflict, 3-act structure, climax, and emotional ending.",
      script: "Write a production-ready screenplay with scene headings, visual action, dialogue, sound cues, and a powerful opening and ending. Include narration only where useful.",
      metadata: "Create 5 clickable but honest YouTube titles, a compelling description, relevant search keywords, hashtags, and a pinned comment. Avoid misleading claims.",
      scenes: "Create a scene-by-scene visual production plan. For each scene include duration, location, camera framing, action, dialogue or voiceover, sound design, and a detailed text-to-video prompt.",
      complete: "Create a COMPLETE READY-TO-PRODUCE YouTube package in one response. Use exact headings: 1 TREND ANGLE; 2 ORIGINAL TITLE; 3 STORY LOGLINE; 4 FULL SCREENPLAY with scene headings, visual action, dialogue, voiceover and sound cues; 5 SCENE-BY-SCENE VIDEO PROMPTS with continuity, aspect ratio, duration and camera movement; 6 COMPLETE VOICEOVER SCRIPT; 7 FIVE YOUTUBE TITLE OPTIONS; 8 DESCRIPTION (write a complete ready-to-paste YouTube description with hook, synopsis, credits/AI disclosure where appropriate, chapters with timestamps only when justified, call to action and hashtags); 9 COMMA-SEPARATED TAGS (15-20 relevant tags, no #); 10 HASHTAGS (3-5); 11 THUMBNAIL PROMPT; 12 FINAL PRODUCTION CHECKLIST. Make it complete enough to produce without extra writing. Keep language consistent with requested language and adapt length to format. Never claim a video file has been rendered."
    };
    if (!tasks[kind]) return res.status(400).json({ success: false, error: "Unsupported generation type." });
    const prompt = [
      "You are IGRIS, a professional original-film and YouTube production assistant.",
      "Create original material only. Do not imitate living artists or existing copyrighted franchises.",
      "Channel strategy: cover a broad mix of original movies, Shorts, episodic series, business and entrepreneurship, money and career education, technology, science, facts, history, travel, culture, entertainment explainers, and timely trend-led topics. Choose the best content category and format from the supplied India trend signals and channel settings. Keep factual topics accurate, distinguish facts from opinion, and do not invent current events or financial claims.",
      "For entertainment: original cinematic stories in Hindi and English across mafia/gangster, action, science fiction, horror, mystery, fantasy, superhero, and adventure. Sheru Bhai is an original character: a white, muscular, lion-faced trillionaire mafia boss. Use him only when relevant to the idea.",
      "Sheru Bhai is an original character: a white, muscular, lion-faced trillionaire mafia boss. Use him only when relevant to the idea.",
      "Language: " + language + ". Format: " + format + ". Genre: " + genre + ".",
      "Task: " + tasks[kind],
      "Current India YouTube trend signals (use only for broad themes, do not copy titles, scripts, characters, or thumbnails; choose an original angle and explain why it fits): " + String(req.body.trendContext || "No trend feed supplied; use broad durable audience interests.").slice(0, 4000),
      "Story idea: " + idea,
      "Make the result practical for a small creator and clearly label any assumptions."
    ].join("\n\n");
    const endpoint = "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent?key=" + encodeURIComponent(apiKey);
    const requestBody = JSON.stringify({ contents: [{ role: "user", parts: [{ text: prompt }] }], generationConfig: { temperature: 0.85, maxOutputTokens: 7000 } });
    let response = null;
    let data = null;
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        response = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: requestBody,
          signal: AbortSignal.timeout(25000)
        });
        data = await response.json();
        if (response.ok) break;
        const retryable = [429, 500, 502, 503, 504].includes(response.status);
        if (!retryable || attempt === 3) break;
        console.warn("Gemini temporarily unavailable; retrying attempt", attempt + 1, "after status", response.status);
      } catch (requestError) {
        if (attempt === 3) {
          console.error("Gemini request timed out or failed:", requestError.name || "request error");
          return res.status(504).json({ success: false, error: "AI generation timed out after retries. Please try again; the free AI provider may be busy." });
        }
        console.warn("Gemini request interrupted; retrying attempt", attempt + 1);
      }
      await new Promise(resolve => setTimeout(resolve, attempt * 1500));
    }
    if (!response || !response.ok) {
      console.error("Gemini generation failed after retries:", response?.status || "no response", JSON.stringify(data || {}).slice(0, 800));
      return res.status(502).json({ success: false, error: "The free AI provider is temporarily busy or unavailable after 3 attempts. Please try again shortly." });
    }
    const text = (data.candidates?.[0]?.content?.parts || []).map(p => p.text || "").join("\n").trim();
    if (!text) return res.status(502).json({ success: false, error: "AI returned an empty response. Try again." });
    res.json({ success: true, kind, text, model: "gemini-3.8-flash" });
  } catch (err) {
    console.error("IGRIS AI generation error:", err.message);
    res.status(502).json({ success: false, error: "AI generation failed or timed out. Try again." });
  }
});


function xmlSafe(value) {
  return String(value || "").replace(/[&<>"']/g, ch => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&apos;" }[ch]));
}
function cardSvg(title, body, index, total) {
  const lines = String(body || "").replace(/\s+/g, " ").trim().slice(0, 420);
  return `<svg width="1920" height="1080" xmlns="http://www.w3.org/2000/svg">
    <defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#080808"/><stop offset="1" stop-color="#300000"/></linearGradient></defs>
    <rect width="1920" height="1080" fill="url(#g)"/><path d="M0 870 L1920 550 L1920 1080 L0 1080Z" fill="#a00000" opacity=".22"/>
    <rect x="100" y="100" width="12" height="880" fill="#e00000"/>
    <text x="160" y="180" fill="#ff2525" font-family="Arial" font-size="32" letter-spacing="8">IGRIS ORIGINAL CINEMA</text>
    <text x="160" y="390" fill="white" font-family="Arial" font-size="76" font-weight="bold">${xmlSafe(title).slice(0,48)}</text>
    <foreignObject x="165" y="470" width="1550" height="390"><div xmlns="http://www.w3.org/1999/xhtml" style="color:#eeeeee;font:38px Arial;line-height:1.35">${xmlSafe(lines)}</div></foreignObject>
    <text x="160" y="970" fill="#aaaaaa" font-family="Arial" font-size="28">SCENE ${index} / ${total}</text>
    <text x="1720" y="970" text-anchor="end" fill="#ff3030" font-family="Arial" font-size="28">IGRIS AI</text>
  </svg>`;
}
function productionScenes(content) {
  const raw = String(content || "").split(/(?=\b(?:SCENE\s+\d+|INT\.|EXT\.|SCENE\s*[-:]))/i).map(x => x.trim()).filter(Boolean);
  const selected = raw.filter(x => x.length > 80).slice(0, 6);
  if (selected.length) return selected;
  const paragraphs = String(content || "").split(/\n\s*\n/).map(x => x.trim()).filter(x => x.length > 70);
  return (paragraphs.length ? paragraphs : ["An original cinematic opening.", "The central conflict rises.", "A decisive confrontation changes everything.", "The story reaches its climax.", "A powerful final image closes the film."]).slice(0, 6);
}

app.get("/api/production/thumbnail", requireOwnerSession, async (req, res) => {
  try {
    const title = String(req.query.title || "IGRIS ORIGINAL FILM").slice(0, 100);
    const prompt = String(req.query.prompt || "A dramatic cinematic story begins.").slice(0, 500);
    const svg = cardSvg(title, prompt, 1, 1);
    const png = await sharp(Buffer.from(svg)).png().toBuffer();
    res.set("Content-Type", "image/png").set("Cache-Control", "no-store").send(png);
  } catch (err) {
    console.error("Thumbnail generation failed:", err.message);
    res.status(500).json({ success:false, error:"Thumbnail generation failed on the server." });
  }
});



// Free-first production: openly licensed Wikimedia Commons video + Microsoft Edge online TTS.
// This uses CPU-only FFmpeg; it is not generative AI footage and the free TTS service is availability-dependent.
app.post("/api/production/render-free", requireOwnerSession, async (req, res) => {
  const workDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "igris-free-"));
  try {
    const title = String(req.body.title || "IGRIS Original Film").slice(0, 100);
    const content = String(req.body.content || "").slice(0, 30000);
    const language = String(req.body.language || "Hindi and English");
    const match = content.match(/(?:COMPLETE VOICEOVER SCRIPT|VOICEOVER SCRIPT)\s*:?\s*([\s\S]*?)(?=\n\s*(?:7\.?\s*)?(?:FIVE YOUTUBE TITLE OPTIONS|YOUTUBE TITLE)|$)/i);
    const voiceover = String(req.body.voiceover || (match ? match[1] : "")).trim().slice(0, 4000);
    const query = String(req.body.query || title).replace(/[^\p{L}\p{N}\s-]/gu, " ").trim().slice(0, 100);
    if (voiceover.length < 40) return res.status(422).json({ success:false, error:"A complete voiceover script is required (at least 40 characters)." });
    if (!query) return res.status(400).json({ success:false, error:"A stock-footage search topic is required." });

    const voice = /hindi/i.test(language) ? "hi-IN-MadhurNeural" : "en-GB-RyanNeural";
    const lang = /hindi/i.test(language) ? "hi-IN" : "en-GB";
    const tts = new EdgeTTS({ voice, lang, outputFormat:"audio-24khz-96kbitrate-mono-mp3", timeout:90000 });
    const narrationPath = path.join(workDir, "narration.mp3");
    await tts.ttsPromise(voiceover, narrationPath);

    const searchUrl = new URL("https://commons.wikimedia.org/w/api.php");
    searchUrl.search = new URLSearchParams({
      action:"query", generator:"search", gsrsearch: query + " filetype:video",
      gsrnamespace:"6", gsrlimit:"12", prop:"imageinfo",
      iiprop:"url|mime|extmetadata", format:"json"
    }).toString();
    const searchResponse = await fetch(searchUrl, {
      headers: { "User-Agent":"IGRIS-AI-Manager/1.0 (free creator video tool)" },
      signal: AbortSignal.timeout(20000)
    });
    if (!searchResponse.ok) throw new Error("Free stock-footage search is temporarily unavailable.");
    const searchData = await searchResponse.json();
    const pages = Object.values(searchData.query?.pages || {});
    const candidates = pages.map(page => {
      const info = page.imageinfo?.[0] || {};
      const meta = info.extmetadata || {};
      const license = String(meta.LicenseShortName?.value || meta.License?.value || "");
      const clean = value => String(value || "").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
      return { title: page.title, url: info.url, mime: info.mime || "", license: clean(license), artist: clean(meta.Artist?.value || "Unknown author"), description: clean(meta.ImageDescription?.value || "") };
    }).filter(item => item.url && item.mime.startsWith("video/") &&
      /CC0|Public domain|CC BY(?:-| )|CC-BY/i.test(item.license) &&
      !/NC|NonCommercial|ND|NoDerivatives/i.test(item.license));

    if (!candidates.length) throw new Error("No suitable openly licensed video clips were found for this topic. Try a simpler search topic.");
    const selected = candidates.slice(0, 4);
    const normalized = [];
    const credits = [];
    for (let i = 0; i < selected.length; i++) {
      const item = selected[i];
      const response = await fetch(item.url, { headers: { "User-Agent":"IGRIS-AI-Manager/1.0" }, signal: AbortSignal.timeout(45000) });
      if (!response.ok) continue;
      const declared = Number(response.headers.get("content-length") || 0);
      if (declared > 40 * 1024 * 1024) continue;
      const bytes = Buffer.from(await response.arrayBuffer());
      if (!bytes.length || bytes.length > 40 * 1024 * 1024) continue;
      const inputPath = path.join(workDir, "source-" + i);
      const outputPath = path.join(workDir, "clip-" + i + ".mp4");
      await fs.promises.writeFile(inputPath, bytes);
      try {
        await runFile(ffmpegPath, ["-y","-i",inputPath,"-t","7","-vf","scale=1280:720:force_original_aspect_ratio=increase,crop=1280:720,fps=24,setsar=1","-an","-c:v","libx264","-preset","ultrafast","-crf","29","-pix_fmt","yuv420p",outputPath], { timeout:120000, maxBuffer:2*1024*1024 });
        normalized.push(outputPath);
        credits.push({ title:item.title.replace(/^File:/,""), author:item.artist, license:item.license, source:item.url });
      } catch (error) {
        console.error("Skipping unsupported Commons clip:", error.message);
      }
    }
    if (!normalized.length) throw new Error("The selected free video clips could not be converted on this server. Try another topic.");
    const listPath = path.join(workDir, "clips.txt");
    await fs.promises.writeFile(listPath, normalized.map(file => "file '" + file.replace(/'/g, "'\\''") + "'").join("\n"));
    const joinedPath = path.join(workDir, "joined.mp4");
    await runFile(ffmpegPath, ["-y","-f","concat","-safe","0","-i",listPath,"-c","copy",joinedPath], { timeout:120000, maxBuffer:2*1024*1024 });
    const outputPath = path.join(workDir, "igris-free-film.mp4");
    await runFile(ffmpegPath, ["-y","-stream_loop","-1","-i",joinedPath,"-i",narrationPath,"-map","0:v:0","-map","1:a:0","-shortest","-c:v","libx264","-preset","ultrafast","-crf","28","-pix_fmt","yuv420p","-c:a","aac","-b:a","128k","-movflags","+faststart",outputPath], { timeout:240000, maxBuffer:2*1024*1024 });
    const video = await fs.promises.readFile(outputPath);
    if (!video.length || video.length > 512 * 1024 * 1024) throw new Error("The finished video is empty or exceeds the 512 MB upload limit.");
    res.set("Content-Type","video/mp4")
      .set("Content-Length",String(video.length))
      .set("Content-Disposition",'attachment; filename="igris-free-stock-film.mp4"')
      .set("X-IGRIS-Stock-Credits",Buffer.from(JSON.stringify(credits)).toString("base64"))
      .set("X-IGRIS-Production-Type","free-stock-footage-with-ai-narration")
      .send(video);
  } catch (err) {
    console.error("IGRIS free production failed:", err.name || "error", err.message);
    if (!res.headersSent) res.status(502).json({ success:false, error:err.message || "Free stock video production failed. Try again with a simpler topic." });
  } finally {
    fs.promises.rm(workDir, { recursive:true, force:true }).catch(() => {});
  }
});

app.post("/api/production/render", requireOwnerSession, async (req, res) => {
  try {
    const engineUrl = String(process.env.IGRIS_MEDIA_ENGINE_URL || "").trim().replace(/\/$/, "");
    if (!engineUrl) {
      return res.status(503).json({
        success: false,
        code: "CINEMATIC_ENGINE_NOT_CONFIGURED",
        error: "Real AI video and spoken-audio engine is not connected. The storyboard renderer is disabled so IGRIS cannot upload a slideshow as a finished film. Connect a free self-hosted AI media engine with a GPU, then set IGRIS_MEDIA_ENGINE_URL in Render."
      });
    }
    const title = String(req.body.title || "IGRIS ORIGINAL FILM").slice(0, 100);
    const content = String(req.body.content || "").slice(0, 30000);
    if (content.length < 100) return res.status(400).json({ success:false, error:"Generate and save a complete production package first." });
    const voiceMatch = content.match(/(?:COMPLETE VOICEOVER SCRIPT|VOICEOVER SCRIPT)\s*:?\s*([\s\S]*?)(?=\n\s*(?:7\.?\s*)?(?:FIVE YOUTUBE TITLE OPTIONS|YOUTUBE TITLE)|$)/i);
    const voiceover = voiceMatch ? voiceMatch[1].trim().slice(0, 12000) : "";
    if (voiceover.length < 30) return res.status(422).json({ success:false, error:"The AI package does not contain a usable spoken voiceover script. Regenerate the complete package." });
    const payload = {
      title,
      screenplay: content,
      scenes: productionScenes(content),
      voiceover,
      language: String(req.body.language || "Hindi and English").slice(0, 80),
      aspectRatio: "16:9",
      outputFormat: "mp4",
      requireGeneratedFootage: true,
      requireSpokenAudio: true
    };
    const headers = { "Content-Type": "application/json", "Accept": "video/mp4" };
    if (process.env.IGRIS_MEDIA_ENGINE_TOKEN) headers.Authorization = "Bearer " + process.env.IGRIS_MEDIA_ENGINE_TOKEN;
    const engineResponse = await fetch(engineUrl + "/generate", {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15 * 60 * 1000)
    });
    if (!engineResponse.ok) {
      const detail = (await engineResponse.text()).slice(0, 1200);
      console.error("Cinematic media engine failed:", engineResponse.status, detail);
      return res.status(502).json({ success:false, error:"The self-hosted cinematic engine failed (" + engineResponse.status + "). Check that its video model, voice model and GPU are ready." });
    }
    const contentType = String(engineResponse.headers.get("content-type") || "").toLowerCase();
    const audioIncluded = String(engineResponse.headers.get("x-igris-audio-included") || "").toLowerCase() === "true";
    if (!contentType.includes("video/mp4") || !audioIncluded) {
      return res.status(502).json({ success:false, error:"The media engine did not confirm an MP4 containing spoken audio. IGRIS stopped publishing to avoid uploading an incomplete film." });
    }
    const declaredLength = Number(engineResponse.headers.get("content-length") || 0);
    if (declaredLength > 512 * 1024 * 1024) return res.status(413).json({ success:false, error:"Generated film exceeds the 512 MB upload limit." });
    const video = Buffer.from(await engineResponse.arrayBuffer());
    if (!video.length || video.length > 512 * 1024 * 1024) return res.status(413).json({ success:false, error:"Generated film is empty or exceeds the 512 MB upload limit." });
    res.set("Content-Type", "video/mp4")
      .set("Content-Length", String(video.length))
      .set("Content-Disposition", 'attachment; filename="igris-cinematic-film.mp4"')
      .set("X-IGRIS-Production-Type", "ai-cinematic-with-spoken-audio")
      .send(video);
  } catch (err) {
    console.error("IGRIS cinematic production failed:", err.message);
    if (!res.headersSent) res.status(502).json({ success:false, error:"Cinematic video generation failed or timed out. Keep the local GPU engine online and try again." });
  }
});

app.post("/api/videos/upload", requireOwnerSession, videoUpload.fields([{ name: "video", maxCount: 1 }, { name: "thumbnail", maxCount: 1 }]), async (req, res) => {
  const videoFile = req.files?.video?.[0];
  const thumbnailFile = req.files?.thumbnail?.[0];
  const tempPath = videoFile?.path;
  try {
    if (!youtubeTokens) return res.status(401).json({ success: false, error: "YouTube is not connected." });
    if (!videoFile) return res.status(400).json({ success: false, error: "Choose a video file first." });
    const title = String(req.body.title || "").trim();
    const description = String(req.body.description || "").trim();
    const privacyStatus = String(req.body.privacyStatus || "private");
    const publicApproved = req.body.publicApproved === "true";
    if (!title || title.length > 100) return res.status(400).json({ success: false, error: "Title is required and must be 100 characters or fewer." });
    if (description.length > 5000) return res.status(400).json({ success: false, error: "Description must be 5,000 characters or fewer." });
    if (!["private", "unlisted", "public"].includes(privacyStatus)) return res.status(400).json({ success: false, error: "Invalid privacy setting." });
    if (privacyStatus === "public" && !publicApproved) return res.status(403).json({ success: false, error: "Public upload requires a separate owner approval." });
    oauth2Client.setCredentials(youtubeTokens);
    const youtube = google.youtube({ version: "v3", auth: oauth2Client });
    const result = await youtube.videos.insert({
      part: ["snippet", "status"],
      requestBody: {
        snippet: { title, description, tags: String(req.body.tags || "").split(",").map(tag => tag.trim()).filter(Boolean).slice(0, 30), categoryId: "24" },
        status: { privacyStatus, selfDeclaredMadeForKids: false }
      },
      media: { mimeType: videoFile.mimetype, body: fs.createReadStream(videoFile.path) }
    });
    let thumbnailUploaded = false;
    if (thumbnailFile && result.data.id) {
      try {
        await youtube.thumbnails.set({ videoId: result.data.id, media: { mimeType: "image/png", body: fs.createReadStream(thumbnailFile.path) } });
        thumbnailUploaded = true;
      } catch (thumbnailError) {
        console.error("YouTube thumbnail upload failed:", thumbnailError.message);
      }
    }
    res.status(201).json({
      success: true,
      video: {
        id: result.data.id,
        title: result.data.snippet?.title || title,
        privacyStatus: result.data.status?.privacyStatus || privacyStatus,
        url: result.data.id ? "https://www.youtube.com/watch?v=" + result.data.id : null
      },
      thumbnailUploaded,
      message: privacyStatus === "public" ? "Video uploaded publicly after owner approval." : "Video uploaded. It is not public."
    });
  } catch (err) {
    console.error("YouTube video upload failed:", err.message);
    res.status(502).json({ success: false, error: "YouTube upload failed. Check file format, file size, OAuth permissions, and Render logs." });
  } finally {
    if (tempPath) fs.promises.unlink(tempPath).catch(() => {});
    if (thumbnailFile?.path) fs.promises.unlink(thumbnailFile.path).catch(() => {});
  }
});

app.get("/auth/google", (req, res) => {
  const state = crypto.randomBytes(32).toString("hex");
  pendingStates.set(state, Date.now());
  if (!process.env.IGRIS_OWNER_EMAIL) return res.status(503).send("IGRIS owner sign-in is not configured.");
  const authUrl = oauth2Client.generateAuthUrl({ access_type: "offline", prompt: "select_account consent", scope: scopes, state });
  res.redirect(authUrl);
});

app.get("/auth/google/callback", async (req, res) => {
  const { code, state, error } = req.query;
  if (error) return res.status(400).send("Google authorization was not completed.");
  const createdAt = pendingStates.get(state);
  pendingStates.delete(state);
  if (!createdAt || Date.now() - createdAt > 10 * 60 * 1000) return res.status(400).send("Invalid or expired authorization. Please try again.");
  if (!code) return res.status(400).send("Authorization code missing.");
  try {
    const { tokens } = await oauth2Client.getToken(code);
    if (!tokens.id_token) throw new Error("Google did not return a verified identity token.");
    const ticket = await oauth2Client.verifyIdToken({ idToken: tokens.id_token, audience: process.env.GOOGLE_CLIENT_ID });
    const identity = ticket.getPayload();
    const ownerEmail = String(process.env.IGRIS_OWNER_EMAIL || "").trim().toLowerCase();
    const signedInEmail = String(identity?.email || "").trim().toLowerCase();
    if (!identity?.email_verified || !ownerEmail || signedInEmail !== ownerEmail) {
      return res.status(403).send("This Google account is not authorized to access IGRIS. Sign in with the approved owner account.");
    }
    const previousTokens = youtubeTokens || await loadTokens();
    if (!tokens.refresh_token && previousTokens?.refresh_token) tokens.refresh_token = previousTokens.refresh_token;
    await saveTokens(tokens);
    youtubeTokens = tokens;
    oauth2Client.setCredentials(tokens);
    const sessionToken = crypto.randomBytes(32).toString("hex");
    ownerSessions.set(sessionToken, { email: signedInEmail, expiresAt: Date.now() + OWNER_SESSION_TTL_MS });
    const frontendUrl = new URL(process.env.FRONTEND_URL || "https://fluker1144-alt.github.io/igris-ai-manager/");
    frontendUrl.hash = "igris_session=" + encodeURIComponent(sessionToken);
    res.redirect(303, frontendUrl.toString());
  } catch (err) {
    console.error("Google authorization or storage failed:", err.message);
    res.status(500).send("Authorization or secure storage failed. Check Render logs.");
  }
});

function startServer() {
  app.listen(PORT, () => {
    console.log(`IGRIS backend listening on port ${PORT}`);
    loadTokens().then(savedTokens => {
      if (savedTokens) { youtubeTokens = savedTokens; oauth2Client.setCredentials(savedTokens); console.log("Saved Google authorization restored."); }
      else console.log("No saved Google authorization found.");
    }).catch(err => console.error("Could not restore saved tokens:", err.message));
  });
}
startServer();
