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
const { Readable } = require("stream");
const { pipeline } = require("stream/promises");
const runFile = promisify(execFile);

const app = express();
const PORT = process.env.PORT || 3000;
let freeRenderInProgress = false;

// GitHub Pages dashboard calls this API from a different origin.
// Reflect the requesting origin; no cookies or credentialed CORS are used.
const allowedOrigin = new URL(process.env.FRONTEND_URL || "https://fluker1144-alt.github.io/igris-ai-manager/").origin;
app.use(cors({ origin: (origin, callback) => callback(null, !origin || origin === allowedOrigin), methods: ["GET", "POST", "PUT", "OPTIONS"], allowedHeaders: ["Content-Type", "Authorization"], exposedHeaders: ["X-IGRIS-Stock-Credits", "X-IGRIS-Production-Type", "X-IGRIS-Visual-Mode", "X-IGRIS-Video-Duration", "X-IGRIS-Video-Width", "X-IGRIS-Video-Height", "X-IGRIS-Audio-Verified"] }));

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
const GOOGLE_STATE_TTL_MS = 10 * 60 * 1000;

function createGoogleState() {
  const payload = `${Date.now()}.${crypto.randomBytes(16).toString("hex")}`;
  const signature = crypto.createHmac("sha256", encryptionKey).update(payload).digest("hex");
  return `${payload}.${signature}`;
}

function verifyGoogleState(state) {
  if (typeof state !== "string") return false;
  const parts = state.split(".");
  if (parts.length !== 3 || !/^\d{13}$/.test(parts[0]) || !/^[a-f0-9]{32}$/i.test(parts[1]) || !/^[a-f0-9]{64}$/i.test(parts[2])) return false;
  const timestamp = Number(parts[0]);
  if (!Number.isFinite(timestamp) || timestamp > Date.now() + 60000 || Date.now() - timestamp > GOOGLE_STATE_TTL_MS) return false;
  const payload = `${parts[0]}.${parts[1]}`;
  const expected = crypto.createHmac("sha256", encryptionKey).update(payload).digest();
  const supplied = Buffer.from(parts[2], "hex");
  return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}
const OWNER_SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const sessionTableUrl = `${supabaseUrl}/rest/v1/igris_owner_sessions`;

function hashOwnerSession(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

async function createOwnerSession(email) {
  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = new Date(Date.now() + OWNER_SESSION_TTL_MS).toISOString();
  const response = await fetch(`${sessionTableUrl}?on_conflict=token_hash`, {
    method: "POST",
    headers: supabaseHeaders({ Prefer: "resolution=merge-duplicates,return=minimal" }),
    body: JSON.stringify({ token_hash: hashOwnerSession(token), email, expires_at: expiresAt, last_seen_at: new Date().toISOString() }),
    signal: AbortSignal.timeout(10000)
  });
  if (!response.ok) throw new Error(`Could not create persistent owner session: ${response.status}`);
  return { token, expiresAt };
}
const videoUpload = multer({ dest: os.tmpdir(), limits: { fileSize: 512 * 1024 * 1024 }, fileFilter: (req, file, cb) => cb(null, /^video\//i.test(file.mimetype) || file.mimetype === "image/png") });

async function requireOwnerSession(req, res, next) {
  const supplied = String(req.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
  if (!/^[a-f0-9]{64}$/i.test(supplied)) {
    return res.status(401).json({ success: false, error: "Google sign-in required or session expired. Sign in with the owner Google account." });
  }
  try {
    const tokenHash = hashOwnerSession(supplied);
    const lookup = await fetch(`${sessionTableUrl}?token_hash=eq.${tokenHash}&select=email,expires_at,last_seen_at`, {
      headers: supabaseHeaders(), signal: AbortSignal.timeout(10000)
    });
    if (!lookup.ok) throw new Error(`Persistent session lookup failed: ${lookup.status}`);
    const rows = await lookup.json();
    const session = rows[0];
    if (!session || Date.parse(session.expires_at) <= Date.now()) {
      return res.status(401).json({ success: false, error: "Google sign-in required or session expired. Sign in with the owner Google account." });
    }
    req.ownerSessionToken = supplied;
    req.ownerEmail = session.email;
    req.ownerSessionExpiresAt = Date.parse(session.expires_at);
    if (!session.last_seen_at || Date.now() - Date.parse(session.last_seen_at) > 10 * 24 * 60 * 60 * 1000) {
      const nextExpiry = new Date(Date.now() + OWNER_SESSION_TTL_MS).toISOString();
      const touch = await fetch(`${sessionTableUrl}?token_hash=eq.${tokenHash}`, {
        method: "PATCH",
        headers: supabaseHeaders({ Prefer: "return=minimal" }),
        body: JSON.stringify({ expires_at: nextExpiry, last_seen_at: new Date().toISOString() }),
        signal: AbortSignal.timeout(10000)
      });
      if (!touch.ok) throw new Error(`Persistent session renewal failed: ${touch.status}`);
      req.ownerSessionExpiresAt = Date.parse(nextExpiry);
    }
    next();
  } catch (err) {
    console.error("Persistent owner session check failed:", err.message);
    return res.status(503).json({ success: false, error: "Secure login storage is temporarily unavailable. Please try again." });
  }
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
  res.set("Cache-Control", "no-store").json({ success: true, email: req.ownerEmail, expiresAt: req.ownerSessionExpiresAt });
});
app.post("/api/auth/logout", requireOwnerSession, async (req, res) => {
  try {
    const response = await fetch(`${sessionTableUrl}?token_hash=eq.${hashOwnerSession(req.ownerSessionToken)}`, {
      method: "DELETE", headers: supabaseHeaders({ Prefer: "return=minimal" }), signal: AbortSignal.timeout(10000)
    });
    if (!response.ok) throw new Error(`Persistent logout failed: ${response.status}`);
    res.json({ success: true });
  } catch (err) {
    console.error("Owner logout failed:", err.message);
    res.status(502).json({ success: false, error: "Could not securely end the session. Please retry." });
  }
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


const projectsTableUrl = `${supabaseUrl}/rest/v1/igris_projects`;

app.get("/api/projects", requireOwnerSession, async (req, res) => {
  try {
    const response = await fetch(`${projectsTableUrl}?id=eq.owner&select=projects,updated_at`, {
      headers: supabaseHeaders(),
      signal: AbortSignal.timeout(15000)
    });
    if (!response.ok) throw new Error(`Supabase project list failed: ${response.status}`);
    const rows = await response.json();
    const saved = rows[0] || {};
    res.json({ success: true, projects: Array.isArray(saved.projects) ? saved.projects : [], updatedAt: saved.updated_at || null });
  } catch (err) {
    console.error("IGRIS project load failed:", err.message);
    res.status(503).json({ success: false, error: "Secure project sync is unavailable. Your local projects remain on this device." });
  }
});

app.put("/api/projects", requireOwnerSession, async (req, res) => {
  try {
    const projects = req.body?.projects;
    if (!Array.isArray(projects) || projects.length > 100) return res.status(400).json({ success: false, error: "Send a project list containing at most 100 items." });
    const updatedAt = new Date().toISOString();
    const payload = JSON.stringify({ id: "owner", projects, updated_at: updatedAt });
    if (Buffer.byteLength(payload, "utf8") > 4 * 1024 * 1024) return res.status(413).json({ success: false, error: "Project backup exceeds the 4 MB limit. Export older projects first." });
    const response = await fetch(`${projectsTableUrl}?on_conflict=id`, {
      method: "POST",
      headers: supabaseHeaders({ Prefer: "resolution=merge-duplicates,return=minimal" }),
      body: payload,
      signal: AbortSignal.timeout(20000)
    });
    if (!response.ok) throw new Error(`Supabase project save failed: ${response.status}`);
    res.json({ success: true, count: projects.length, updatedAt });
  } catch (err) {
    console.error("IGRIS project save failed:", err.message);
    res.status(503).json({ success: false, error: "Secure project sync failed. Your local projects remain on this device." });
  }
});

function buildOfflinePackage({ idea, language, format, genre, trendContext }) {
  const seed = String(idea || "An unexpected discovery changes one person's life").trim().slice(0, 500);
  const short = /short/i.test(format);
  const title = seed.length > 58 ? seed.slice(0, 55).trim() + "..." : seed;
  const beats = [
    ["THE HOOK", "A striking opening image introduces the central mystery. The main character notices one detail that everyone else has ignored. The camera moves slowly closer as the stakes become clear."],
    ["THE SETUP", "We meet the people and place behind the mystery. A small decision reveals a much larger problem, and the character realises there is no easy way back."],
    ["THE FIRST TURN", "New evidence changes what the audience thought was true. The character takes a risk, discovers an unexpected ally, and sets a clear plan in motion."],
    ["THE PRESSURE", "The plan begins to fail. A difficult choice tests the character's courage, while a visual clue quietly points toward the real answer."],
    ["THE CLIMAX", "The character faces the central challenge directly. Earlier clues now make sense, and a brave decision resolves the main conflict."],
    ["THE PAYOFF", "The final scene shows the cost of the journey and what has changed. End on one memorable image and a question that invites viewers to discuss the story."]
  ];
  const scenes = beats.map((b,i) => "SCENE " + (i+1) + " — " + b[0] + "\nVisual: " + b[1] + "\nVoiceover: " + seed + ". Every choice brings the story closer to its turning point.").join("\n\n");
  const voice = short
    ? "Imagine discovering that " + seed + ". At first it seems impossible, but one clue changes everything. The truth is hidden in plain sight. A difficult choice must be made, and there is no time to turn back. What happens next changes the story forever. Would you have made the same decision? Tell us in the comments and follow for the next original story."
    : ("Imagine a world where " + seed + ". At first, everything appears ordinary. Then one small detail refuses to make sense. Our main character follows that clue, not knowing that it will change everything. " +
      "The first discovery raises more questions than it answers. People offer easy explanations, but the evidence points in another direction. The character must decide whether to stay safe or take a chance on the truth. " +
      "As the journey continues, every new clue reveals another layer. An unexpected ally appears, but trust is not easy. The plan seems simple until the pressure rises and an important choice must be made. " +
      "At the turning point, the character finally understands what has been happening. The answer was closer than anyone imagined. There is only one way forward: face the challenge, accept the consequences, and act with courage. " +
      "The final decision changes the future. What began as a mystery becomes a lesson about persistence, responsibility, and the power of one choice. The ending leaves one question for the audience: what would you do in the same situation? " +
      "If this original story kept you watching, share your interpretation in the comments and subscribe for more films, mysteries, and surprising stories.").repeat(2);
  return [
    "1 TREND ANGLE\nA story-first take on a durable audience interest. Trend feed supplied: " + (trendContext ? "yes; use as inspiration only." : "no; evergreen angle used."),
    "2 ORIGINAL TITLE\n" + title,
    "3 STORY LOGLINE\n" + seed + " — an original " + genre + " story about discovery, difficult choices, and consequences.",
    "4 FULL SCREENPLAY\n" + scenes,
    "5 SCENE-BY-SCENE VIDEO PROMPTS\n" + beats.map((b,i) => "Scene " + (i+1) + ": " + b[1] + " Cinematic composition, consistent characters, deliberate camera movement, dramatic lighting, " + (short ? "vertical 9:16, 5–8 seconds." : "widescreen 16:9, 8–12 seconds.") ).join("\n"),
    "6 COMPLETE VOICEOVER SCRIPT\n" + voice,
    "7 FIVE YOUTUBE TITLE OPTIONS\n" + title + "\nThe Clue Nobody Noticed\nOne Decision Changed Everything\nThe Mystery Behind " + title + "\nAn Original " + genre + " Story",
    "8 DESCRIPTION\nAn original " + genre + " story inspired by: " + seed + ". Watch until the end and share your theory. This package uses IGRIS's built-in fallback because the external free AI service was unavailable.",
    "9 COMMA-SEPARATED TAGS\nIGRIS, original story, " + genre + ", cinematic story, short film, storytelling, mystery, adventure, Hindi film, English film, original content, YouTube video, " + title.replace(/[^\p{L}\p{N} ]/gu,""),
    "10 HASHTAGS\n#IGRIS #OriginalStory #Cinematic",
    "11 THUMBNAIL PROMPT\nA dramatic cinematic image representing " + seed + ", high contrast, expressive subject, no logos, clear focal point.",
    "12 FINAL PRODUCTION CHECKLIST\nConfirm factual claims; review script and pronunciation; check footage rights; review final video and thumbnail before publishing."
  ].join("\n\n");
}

app.post("/api/ai/generate", requireOwnerSession, async (req, res) => {
  try {
    const apiKey = process.env.GEMINI_API_KEY;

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
      complete: "Create a COMPLETE READY-TO-PRODUCE YouTube SHORT package only. Use exact headings: 1 TREND ANGLE; 2 ORIGINAL TITLE; 3 STORY LOGLINE; 4 FULL SCREENPLAY with 4-5 short numbered scenes, visual action and brief dialogue; 5 SCENE-BY-SCENE VIDEO PROMPTS for each scene with continuity, vertical 9:16 aspect ratio, 6-8 second duration and camera movement; 6 COMPLETE VOICEOVER SCRIPT of 60-70 spoken words, designed for 32-38 seconds at natural narration pace; 7 FIVE YOUTUBE TITLE OPTIONS; 8 DESCRIPTION; 9 COMMA-SEPARATED TAGS (15-20); 10 HASHTAGS (3-5); 11 THUMBNAIL PROMPT; 12 FINAL PRODUCTION CHECKLIST. Never write a long-film script. Keep language consistent with requested language. Never claim a video file has been rendered."
    };
    if (!tasks[kind]) return res.status(400).json({ success: false, error: "Unsupported generation type." });
    const prompt = [
      "You are IGRIS, a professional original-film and YouTube production assistant.",
      "Create original material only. Do not imitate living artists or existing copyrighted franchises.",
      "Channel strategy: cover original movies, Shorts, episodic series, business and entrepreneurship, money and career education, technology, science, facts, history, travel, culture, entertainment explainers, and timely trend-led topics. Choose an original angle, verify factual claims, and do not invent current events.",
      "Sheru Bhai is an original character: a white, muscular, lion-faced trillionaire mafia boss. Use only when relevant.",
      "Language: " + language + ". Format: " + format + ". Genre: " + genre + ".",
      "IGRIS is Shorts-only: the finished MP4 MUST be portrait 9:16 and between 30 and 40 seconds. Target 35 seconds. Write 60-70 spoken words, paced for a natural 32-38 second narration. Never create long-form narration.",
      "Task: " + tasks[kind],
      "Current India YouTube trend signals (inspiration only; do not copy): " + String(req.body.trendContext || "No trend feed supplied; use durable audience interests.").slice(0, 2500),
      "Story idea: " + idea,
      "Make the result practical for a small creator and clearly label assumptions."
    ].join("\n\n");
    const preferred = String(process.env.GEMINI_MODEL || "gemini-3.5-flash-lite").trim();
    const models = apiKey ? [...new Set([preferred, "gemini-3.8-flash"])] : [];
    const failures = [];
    for (const model of models) {
      const endpoint = "https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(model) + ":generateContent?key=" + encodeURIComponent(apiKey);
      try {
        const response = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ contents: [{ role: "user", parts: [{ text: prompt }] }], generationConfig: { temperature: 0.75, maxOutputTokens: kind === "complete" ? 6000 : 3500 } }),
          signal: AbortSignal.timeout(42000)
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
          failures.push(model + ": HTTP " + response.status);
          console.warn("Gemini model failed; trying fallback:", model, response.status);
          continue;
        }
        const generated = (data.candidates?.[0]?.content?.parts || []).map(part => part.text || "").join("\n").trim();
        if (!generated) {
          failures.push(model + ": empty response");
          continue;
        }
        return res.json({ success: true, kind, text: generated, model });
      } catch (requestError) {
        failures.push(model + ": " + (requestError.name || "request failed"));
        console.warn("Gemini model timed out or failed; trying fallback:", model, requestError.name || "error");
      }
    }
    console.error("External AI unavailable; using built-in package fallback:", failures.join("; ") || "No API key configured");
    const fallbackText = buildOfflinePackage({ idea, language, format, genre, trendContext: req.body.trendContext });
    return res.json({ success: true, kind, text: fallbackText, model: "built-in-fallback", notice: "External AI was unavailable. IGRIS created a structured fallback package; review it carefully before publishing." });
  } catch (err) {
    console.error("IGRIS AI generation error:", err.message);
    res.status(502).json({ success: false, error: "AI generation failed. Please try again." });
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
function sceneOverlaySvg(title, body, index, total, width, height) {
  const heading = xmlSafe(String(title || "IGRIS ORIGINAL").slice(0, 52));
  const caption = xmlSafe(String(body || "").replace(/\s+/g, " ").trim().slice(0, 180));
  return `<svg width="${width}" height="${height}" xmlns="http://www.w3.org/2000/svg">
    <defs><linearGradient id="shade" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#000" stop-opacity=".08"/><stop offset="1" stop-color="#000" stop-opacity=".88"/></linearGradient></defs>
    <rect width="${width}" height="${height}" fill="url(#shade)"/>
    <rect x="22" y="22" width="7" height="${height-44}" fill="#ff2525"/>
    <text x="48" y="62" fill="#ff3030" font-family="Arial" font-size="18" letter-spacing="3">IGRIS ORIGINAL CINEMA</text>
    <text x="48" y="${height-116}" fill="#fff" font-family="Arial" font-size="30" font-weight="bold">${heading}</text>
    <foreignObject x="48" y="${height-100}" width="${width-90}" height="80"><div xmlns="http://www.w3.org/1999/xhtml" style="color:#f5f5f5;font:16px Arial;line-height:1.3">${caption}</div></foreignObject>
    <text x="${width-30}" y="${height-22}" text-anchor="end" fill="#fff" font-family="Arial" font-size="13">SCENE ${index}/${total}</text>
  </svg>`;
}
function srtTimestamp(seconds) {
  const ms = Math.max(0, Math.round(seconds * 1000));
  const h = Math.floor(ms / 3600000);
  const m = Math.floor((ms % 3600000) / 60000);
  const sec = Math.floor((ms % 60000) / 1000);
  const milli = ms % 1000;
  return String(h).padStart(2,"0") + ":" + String(m).padStart(2,"0") + ":" + String(sec).padStart(2,"0") + "," + String(milli).padStart(3,"0");
}
function buildNarrationSrt(script, durationSeconds) {
  const words = String(script || "").replace(/\s+/g," ").trim().split(" ").filter(Boolean);
  if (!words.length || !Number.isFinite(durationSeconds) || durationSeconds <= 0) return "";
  const chunks = [];
  for (let i=0; i<words.length; i+=8) chunks.push(words.slice(i,i+8).join(" "));
  const totalWeight = chunks.reduce((sum, chunk) => sum + chunk.split(" ").length, 0);
  let elapsed = 0;
  return chunks.map((chunk,index) => {
    const weight = chunk.split(" ").length / totalWeight;
    const start = elapsed;
    elapsed += durationSeconds * weight;
    return (index+1) + "\n" + srtTimestamp(start) + " --> " + srtTimestamp(Math.min(durationSeconds, elapsed)) + "\n" + chunk + "\n";
  }).join("\n");
}
async function getMediaDuration(filePath) {
  const result = await runFile(ffmpegPath, ["-i", filePath, "-f", "null", "-"], { timeout:60000, maxBuffer:2*1024*1024 });
  const match = String(result.stderr || "").match(/Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)/);
  if (!match) throw new Error("Could not read the narration duration for subtitle timing.");
  return Number(match[1])*3600 + Number(match[2])*60 + Number(match[3]);
}

async function inspectRenderedMp4(filePath) {
  const result = await runFile(ffmpegPath, ["-hide_banner","-i",filePath,"-f","null","-"], { timeout:60000, maxBuffer:4*1024*1024 });
  const details = String(result.stderr || "") + "\n" + String(result.stdout || "");
  const durationMatch = details.match(/Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)/);
  const videoMatch = details.match(/Video:.*?(\d{2,5})x(\d{2,5})/s);
  const hasAudio = /Audio:/i.test(details);
  if (!durationMatch || !videoMatch || !hasAudio) throw new Error("MP4 verification failed: the file must contain readable video and spoken-audio streams.");
  const duration = Number(durationMatch[1])*3600 + Number(durationMatch[2])*60 + Number(durationMatch[3]);
  const width = Number(videoMatch[1]), height = Number(videoMatch[2]);
  if (duration < 29.5 || duration > 40.5) throw new Error("MP4 verification failed: final duration is " + duration.toFixed(1) + " seconds; IGRIS requires 30-40 seconds.");
  if (width !== 480 || height !== 854) throw new Error("MP4 verification failed: expected 480x854 low-memory portrait video, got " + width + "x" + height + ".");
  const handle = await fs.promises.open(filePath,"r");
  const header = Buffer.alloc(12);
  await handle.read(header,0,12,0);
  await handle.close();
  if (header.subarray(4,8).toString() !== "ftyp") throw new Error("MP4 verification failed: missing MP4 file signature.");
  return {duration,width,height,audio:true};
}

function trimShortVoiceover(text, maxWords = 55) {
  const words = String(text || "").replace(/\\s+/g, " ").trim().split(" ").filter(Boolean);
  if (words.length <= maxWords) return words.join(" ");
  const clipped = words.slice(0, maxWords).join(" ");
  const lastSentence = Math.max(clipped.lastIndexOf("."), clipped.lastIndexOf("!"), clipped.lastIndexOf("?"), clipped.lastIndexOf("।"));
  if (lastSentence >= clipped.length * 0.55) return clipped.slice(0, lastSentence + 1).trim();
  return clipped.replace(/[,:;—-]+$/, "").trim() + ".";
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
  return res.status(410).json({ success:false, code:"CLIP_RENDERER_DISABLED", error:"The stock-clip renderer has been retired because it did not meet IGRIS cinematic quality requirements. Connect a genuine AI video engine to generate this Short. No video was uploaded." });
  if (freeRenderInProgress) return res.status(429).json({ success:false, error:"IGRIS is already rendering a Short. Please wait for that render to finish before starting another." });
  freeRenderInProgress = true;
  let workDir;
  try {
    workDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "igris-free-"));
    const title = String(req.body.title || "IGRIS Original Film").slice(0, 100);
    const content = String(req.body.content || "").slice(0, 30000);
    const language = String(req.body.language || "Hindi and English");
    const match = content.match(/(?:COMPLETE VOICEOVER SCRIPT|VOICEOVER SCRIPT)\s*:?\s*([\s\S]*?)(?=\n\s*(?:7\.?\s*)?(?:FIVE YOUTUBE TITLE OPTIONS|YOUTUBE TITLE)|$)/i);
    const voiceover = trimShortVoiceover(String(req.body.voiceover || (match ? match[1] : "")).trim(), 75);
    const query = String(req.body.query || title).replace(/[^\p{L}\p{N}\s-]/gu, " ").trim().slice(0, 100);
    if (voiceover.length < 40) return res.status(422).json({ success:false, error:"A complete voiceover script is required (at least 40 characters)." });
    if (!query) return res.status(400).json({ success:false, error:"A stock-footage search topic is required." });

    const isHindi = /hindi/i.test(language);
    const voice = isHindi ? "hi-IN-MadhurNeural" : "en-US-ChristopherNeural";
    const lang = isHindi ? "hi-IN" : "en-US";
    const narrationPath = path.join(workDir, "narration.mp3");
    let ttsError;
    // Edge neural TTS supports 24 kHz MP3; unsupported 48 kHz output formats can close
    // the service websocket with protocol error 1007.
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const tts = new EdgeTTS({ voice, lang, rate:"-5%", pitch:"-3Hz", volume:"+8%", outputFormat:"audio-24khz-96kbitrate-mono-mp3", timeout:60000 });
        await tts.ttsPromise(voiceover, narrationPath);
        const stat = await fs.promises.stat(narrationPath);
        if (stat.size < 1000) throw new Error("Narration audio was unexpectedly empty.");
        ttsError = null;
        break;
      } catch (error) {
        ttsError = error;
        await fs.promises.rm(narrationPath,{force:true}).catch(()=>{});
        if (attempt < 2) await new Promise(resolve => setTimeout(resolve, 1200 * (attempt + 1)));
      }
    }
    // Backup free narration provider: Google Translate TTS, split into short safe chunks.
    // This is a fallback voice, not a claim of neural/cinematic voice quality.
    if (ttsError) {
      try {
        const chunks = voiceover.match(/[^.!?。！？]+[.!?。！？]?/g)?.map(x=>x.trim()).filter(Boolean) || [voiceover];
        const parts = [];
        let current = "";
        for (const chunk of chunks) {
          if ((current + " " + chunk).trim().length > 180 && current) { parts.push(current); current = chunk; }
          else current = (current + " " + chunk).trim();
        }
        if (current) parts.push(current);
        const audioFiles = [];
        for (let i=0;i<parts.length;i++) {
          const url = new URL("https://translate.google.com/translate_tts");
          url.search = new URLSearchParams({ie:"UTF-8",client:"tw-ob",tl:isHindi?"hi":"en",q:parts[i]}).toString();
          const response = await fetch(url,{headers:{"User-Agent":"Mozilla/5.0","Referer":"https://translate.google.com/"},signal:AbortSignal.timeout(25000)});
          if (!response.ok) throw new Error("Backup narration provider returned HTTP "+response.status);
          const bytes = Buffer.from(await response.arrayBuffer());
          if (bytes.length < 500) throw new Error("Backup narration returned empty audio.");
          const file = path.join(workDir,"narration-part-"+i+".mp3");
          await fs.promises.writeFile(file,bytes);
          audioFiles.push(file);
        }
        const list = path.join(workDir,"narration-parts.txt");
        await fs.promises.writeFile(list,audioFiles.map(file=>"file '"+file.replace(/'/g,"'\\''")+"'").join("\n"));
        await runFile(ffmpegPath,["-y","-f","concat","-safe","0","-i",list,"-c","copy",narrationPath],{timeout:90000,maxBuffer:2*1024*1024});
        const stat = await fs.promises.stat(narrationPath);
        if (stat.size < 1000) throw new Error("Backup narration audio was unexpectedly empty.");
        console.warn("IGRIS used backup Google TTS narration after Edge neural TTS failed:",String(ttsError.message||ttsError));
      } catch (fallbackError) {
        throw new Error("Both free narration services failed. Neural TTS: "+String(ttsError.message||ttsError).slice(0,100)+". Backup TTS: "+String(fallbackError.message||fallbackError).slice(0,120));
      }
    }

    // Search in parallel so a slow Commons query cannot hold the whole browser request open.
    const clean = value => String(value || "").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
    const topicWords = (query + " " + title).toLowerCase().match(/[\p{L}\p{N}]{4,}/gu) || [];
    const stopWords = new Set(["this","that","with","from","your","about","story","film","video","original","complete","youtube","igris","must","before","after","when","where","what","will","their","they","into","over","under","against","hidden","secret"]);
    const keywords = [...new Set(topicWords.filter(word => !stopWords.has(word)))].slice(0, 3);
    const isShort = true;
    const width = 480;
    const height = 854;
    const sceneTexts = productionScenes(content).slice(0, 6);
    const sceneQueries = sceneTexts.map((scene, index) => {
      const words = (scene.replace(/<[^>]*>/g, " ").toLowerCase().match(/[\p{L}\p{N}]{4,}/gu) || [])
        .filter(word => !stopWords.has(word));
      return [...new Set(words)].slice(0, 4).join(" ") || query;
    });
    const searchTerms = [...new Set([query, ...sceneQueries, title].filter(Boolean))].slice(0, 8);
    const foundPages = new Map();
    let searchWorked = false;
    // Query Commons gently and sequentially; eight parallel searches were triggering rate limits.
    const broadTerms = [...new Set([...searchTerms.slice(0,5), ...keywords.slice(0,2), "nature landscape city technology people"])].slice(0,7);
    for (const term of broadTerms) {
      const searchUrl = new URL("https://commons.wikimedia.org/w/api.php");
      searchUrl.search = new URLSearchParams({
        action:"query", generator:"search", gsrsearch:term,
        gsrnamespace:"6", gsrlimit:"30", prop:"imageinfo",
        iiprop:"url|mime|extmetadata", format:"json"
      }).toString();
      let response;
      for (let attempt=0; attempt<3; attempt++) {
        try {
          response = await fetch(searchUrl, {
            headers: { "User-Agent":"IGRIS-AI-Manager/1.0 (free creator video tool; contact: support@igris.app)" },
            signal: AbortSignal.timeout(15000)
          });
          if (response.status === 429 || response.status >= 500) {
            if (attempt < 2) { await new Promise(resolve => setTimeout(resolve, 1200 * (attempt+1))); continue; }
          }
          break;
        } catch (error) {
          if (attempt === 2) console.warn("Commons search failed:", term, error.name || error.message);
          else await new Promise(resolve => setTimeout(resolve, 900 * (attempt+1)));
        }
      }
      if (response && response.ok) {
        searchWorked = true;
        try {
          const data = await response.json();
          for (const page of Object.values(data.query?.pages || {})) if (page.pageid) foundPages.set(page.pageid,page);
        } catch (error) { console.warn("Commons returned invalid search data:",error.message); }
      }
      if (foundPages.size >= 12) break;
      await new Promise(resolve => setTimeout(resolve, 350));
    }
    if (!searchWorked) throw new Error("Wikimedia Commons is temporarily rate-limited or unavailable. Please wait a few minutes and try again.");
    const mediaCandidates = [...foundPages.values()].map(page => {
      const info = page.imageinfo?.[0] || {};
      const meta = info.extmetadata || {};
      const license = String(meta.LicenseShortName?.value || meta.License?.value || "");
      return { title: page.title, url: info.url, mime: info.mime || "", license: clean(license), artist: clean(meta.Artist?.value || "Unknown author"), description: clean(meta.ImageDescription?.value || "") };
    }).filter(item => item.url &&
      /CC0|Public domain|CC BY(?:-| )|CC-BY/i.test(item.license) &&
      !/NC|NonCommercial|ND|NoDerivatives/i.test(item.license));
    const candidates = mediaCandidates.filter(item => item.mime.startsWith("video/"));
    const stillCandidates = mediaCandidates.filter(item => /^image\/(jpeg|png|webp)$/i.test(item.mime));
    // Prefer real moving footage. When Commons has no reusable video, animate distinct licensed scene photographs.
    const useVisualFallback = !candidates.length;
    const selected = useVisualFallback ? [] : candidates.slice(0, 6);
    const normalized = [];
    const credits = [];
    for (let i = 0; i < selected.length; i++) {
      const item = selected[i];
      let response;
      for (let attempt=0; attempt<3; attempt++) {
        try {
          response = await fetch(item.url, { headers: { "User-Agent":"IGRIS-AI-Manager/1.0 (free creator video tool)" }, signal: AbortSignal.timeout(45000) });
          if (response.status === 429 && attempt < 2) { await new Promise(resolve => setTimeout(resolve, 1500 * (attempt+1))); continue; }
          break;
        } catch (error) {
          if (attempt === 2) console.warn("Commons video download failed:",error.message);
          else await new Promise(resolve => setTimeout(resolve, 1000 * (attempt+1)));
        }
      }
      if (!response || !response.ok) continue;
      const declared = Number(response.headers.get("content-length") || 0);
      if (declared > 40 * 1024 * 1024) continue;
      const bytes = Buffer.from(await response.arrayBuffer());
      if (!bytes.length || bytes.length > 40 * 1024 * 1024) continue;
      const inputPath = path.join(workDir, "source-" + i);
      const outputPath = path.join(workDir, "clip-" + i + ".mp4");
      await fs.promises.writeFile(inputPath, bytes);
      try {
        const filter = "scale=" + width + ":" + height + ":force_original_aspect_ratio=increase,crop=" + width + ":" + height + ",fps=15,setsar=1";
        await runFile(ffmpegPath, ["-y","-i",inputPath,"-t","8","-vf",filter,"-an","-c:v","libx264","-preset","ultrafast","-crf","30","-pix_fmt","yuv420p",outputPath], { timeout:60000, maxBuffer:2*1024*1024 });
        normalized.push(outputPath);
        credits.push({ title:item.title.replace(/^File:/,""), author:item.artist, license:item.license, source:item.url });
      } catch (error) {
        console.error("Skipping unsupported Commons clip:", error.message);
      }
    }
    // Third free source: NASA Image and Video Library (no API key).
    // Use NASA-center videos only; reject descriptions indicating third-party/copyright restrictions.
    if (!normalized.length) {
      const nasaTerms = [...new Set([...keywords.slice(0,2), "NASA Earth", "NASA science", "NASA wildlife"])].slice(0,4);
      for (const term of nasaTerms) {
        if (normalized.length >= 3) break;
        try {
          const searchUrl = new URL("https://images-api.nasa.gov/search");
          searchUrl.search = new URLSearchParams({q:term,media_type:"video",page:"1",page_size:"12"}).toString();
          const searchResponse = await fetch(searchUrl,{headers:{"User-Agent":"IGRIS-AI-Manager/1.0"},signal:AbortSignal.timeout(25000)});
          if (!searchResponse.ok) continue;
          const searchData = await searchResponse.json();
          const items = searchData.collection?.items || [];
          for (const item of items) {
            if (normalized.length >= 3) break;
            const data = item.data?.[0] || {};
            const nasaId = String(data.nasa_id || "");
            const center = String(data.center || "").toUpperCase();
            const description = String(data.description || "");
            const titleText = String(data.title || "");
            if (!nasaId || data.media_type !== "video") continue;
            if (!["GSFC","JSC","KSC","MSFC","ARC","GRC","LARC","AFRC","NASA HQ"].includes(center)) continue;
            if (/third.?party|not.?for.?use|copyright|all rights reserved|courtesy of|licensed material|permission required/i.test(description + " " + titleText)) continue;
            try {
              const manifestResponse = await fetch("https://images-api.nasa.gov/asset/" + encodeURIComponent(nasaId),{headers:{"User-Agent":"IGRIS-AI-Manager/1.0"},signal:AbortSignal.timeout(25000)});
              if (!manifestResponse.ok) continue;
              const manifest = await manifestResponse.json();
              const assetItems = manifest.collection?.items || [];
              const videoAsset = assetItems.map(entry=>entry.href).filter(href=>typeof href==="string" && (href.toLowerCase().endsWith(".mp4") || href.toLowerCase().endsWith(".mov"))).sort((a,b)=>a.length-b.length)[0];
              if (!videoAsset) continue;
              const mediaResponse = await fetch(videoAsset,{headers:{"User-Agent":"IGRIS-AI-Manager/1.0"},signal:AbortSignal.timeout(60000)});
              if (!mediaResponse.ok) continue;
              const declared = Number(mediaResponse.headers.get("content-length") || 0);
              if (declared > 40 * 1024 * 1024) continue;
              const bytes = Buffer.from(await mediaResponse.arrayBuffer());
              if (!bytes.length || bytes.length > 40 * 1024 * 1024) continue;
              const inputPath = path.join(workDir,"nasa-source-" + normalized.length);
              const outputPath = path.join(workDir,"nasa-clip-" + normalized.length + ".mp4");
              await fs.promises.writeFile(inputPath,bytes);
              try {
                const filter = "scale=" + width + ":" + height + ":force_original_aspect_ratio=increase,crop=" + width + ":" + height + ",fps=20,setsar=1";
                await runFile(ffmpegPath,["-y","-i",inputPath,"-t","8","-vf",filter,"-an","-c:v","libx264","-preset","ultrafast","-crf","30","-pix_fmt","yuv420p",outputPath],{timeout:60000,maxBuffer:2*1024*1024});
                normalized.push(outputPath);
                credits.push({title:clean(titleText || nasaId),author:"NASA / " + center,license:"NASA media; subject to NASA media usage guidelines",source:"https://images.nasa.gov/details/" + nasaId});
                console.log("IGRIS selected NASA video:",nasaId);
              } catch (clipError) { console.warn("Skipping unsupported NASA video:",clipError.message); }
            } catch (assetError) { console.warn("NASA asset skipped:",nasaId,assetError.message); }
          }
        } catch (nasaError) { console.warn("NASA video search failed:",term,nasaError.message); }
      }
    }
    // Second free source: Internet Archive moving-image collection.
    // Keep license checks strict, but tolerate slow Archive metadata endpoints.
    if (!normalized.length) {
      const archiveTerms = [...new Set([...keywords.slice(0,2), "nature", "wildlife", "city", "technology", "space"])].slice(0,5);
      for (const term of archiveTerms) {
        if (normalized.length >= 3) break;
        try {
          const words = term.toLowerCase().match(/[a-z0-9]{3,}/g) || [];
          const queryText = words.length
            ? "mediatype:movies AND (" + words.map(word => "(title:" + word + " OR description:" + word + ")").join(" OR ") + ")"
            : "mediatype:movies";
          const searchUrl = new URL("https://archive.org/advancedsearch.php");
          searchUrl.search = new URLSearchParams({q:queryText,"fl[]":"identifier,title",rows:"20",page:"1",output:"json"}).toString();
          let searchResponse;
          for (let attempt=0; attempt<2; attempt++) {
            try {
              searchResponse = await fetch(searchUrl,{headers:{"User-Agent":"IGRIS-AI-Manager/1.0 (free creator video tool)"},signal:AbortSignal.timeout(35000)});
              if (searchResponse.ok) break;
            } catch (searchError) {
              if (attempt === 1) console.warn("Internet Archive search timed out:",term,searchError.message);
              else await new Promise(resolve => setTimeout(resolve,1000));
            }
          }
          if (!searchResponse || !searchResponse.ok) continue;
          const searchData = await searchResponse.json();
          const docs = (searchData.response?.docs || []).slice(0,7);
          for (const doc of docs) {
            if (normalized.length >= 3) break;
            if (!doc.identifier) continue;
            try {
              let metaResponse;
              for (let attempt=0; attempt<2; attempt++) {
                try {
                  metaResponse = await fetch("https://archive.org/metadata/" + encodeURIComponent(doc.identifier),{headers:{"User-Agent":"IGRIS-AI-Manager/1.0 (free creator video tool)"},signal:AbortSignal.timeout(35000)});
                  if (metaResponse.ok) break;
                } catch (metaError) {
                  if (attempt === 1) console.warn("Internet Archive metadata timed out:",doc.identifier,metaError.message);
                  else await new Promise(resolve => setTimeout(resolve,900));
                }
              }
              if (!metaResponse || !metaResponse.ok) continue;
              const record = await metaResponse.json();
              const metadata = record.metadata || {};
              const licenseText = [metadata.licenseurl,metadata.license,metadata.rights].flat().filter(Boolean).join(" ").toLowerCase();
              const allowedLicense = /creativecommons.org\/(licenses\/(by|by-sa)\/|publicdomain\/)|creativecommons.org\/publicdomain|public domain|cc0/.test(licenseText);
              const forbiddenLicense = /non.?commercial|no.?derivatives|all rights reserved|copyright/.test(licenseText);
              if (!allowedLicense || forbiddenLicense) continue;
              const files = (record.files || []).filter(file => {
                const name = String(file.name || "").toLowerCase();
                const format = String(file.format || "").toLowerCase();
                const size = Number(file.size || 0);
                return (/\.(mp4|m4v|mov|webm|ogv|avi|mkv)$/.test(name) || ["mpeg4","webm","quicktime","ogg video","matroska"].includes(format))
                  && size > 100000 && size <= 40 * 1024 * 1024 && !file.source;
              }).sort((a,b)=>Number(a.size||0)-Number(b.size||0));
              const mediaFile = files[0];
              if (!mediaFile) continue;
              const mediaUrl = "https://archive.org/download/" + encodeURIComponent(doc.identifier) + "/" + mediaFile.name.split("/").map(encodeURIComponent).join("/");
              const mediaResponse = await fetch(mediaUrl,{headers:{"User-Agent":"IGRIS-AI-Manager/1.0 (free creator video tool)"},signal:AbortSignal.timeout(60000)});
              if (!mediaResponse.ok) continue;
              const bytes = Buffer.from(await mediaResponse.arrayBuffer());
              if (!bytes.length || bytes.length > 40 * 1024 * 1024) continue;
              const inputPath = path.join(workDir,"archive-source-" + normalized.length);
              const outputPath = path.join(workDir,"archive-clip-" + normalized.length + ".mp4");
              await fs.promises.writeFile(inputPath,bytes);
              try {
                const filter = "scale=" + width + ":" + height + ":force_original_aspect_ratio=increase,crop=" + width + ":" + height + ",fps=20,setsar=1";
                await runFile(ffmpegPath,["-y","-i",inputPath,"-t","8","-vf",filter,"-an","-c:v","libx264","-preset","ultrafast","-crf","30","-pix_fmt","yuv420p",outputPath],{timeout:60000,maxBuffer:2*1024*1024});
                normalized.push(outputPath);
                credits.push({title:clean(doc.title || doc.identifier),author:clean(metadata.creator || "Internet Archive contributor"),license:clean(metadata.license || metadata.licenseurl || metadata.rights),source:"https://archive.org/details/" + doc.identifier});
                console.log("IGRIS selected licensed Internet Archive video:",doc.identifier);
              } catch (clipError) { console.warn("Skipping unsupported Internet Archive clip:",clipError.message); }
            } catch (recordError) { console.warn("Internet Archive record skipped:",doc.identifier,recordError.message); }
          }
        } catch (archiveError) { console.warn("Internet Archive search failed:",term,archiveError.message); }
      }
    }
    if (!normalized.length) {
      const archiveTerms = [...new Set([...keywords.slice(0,2), "nature", "wildlife", "city", "technology", "space"])].slice(0,6);
      for (const term of archiveTerms) {
        try {
          const words = term.toLowerCase().match(/[a-z0-9]{3,}/g) || [];
          const queryText = words.length
            ? "mediatype:movies AND (" + words.map(word => "(title:" + word + " OR description:" + word + ")").join(" OR ") + ")"
            : "mediatype:movies";
          const searchUrl = new URL("https://archive.org/advancedsearch.php");
          searchUrl.search = new URLSearchParams({q:queryText,"fl[]":"identifier,title",rows:"12",page:"1",output:"json"}).toString();
          const searchResponse = await fetch(searchUrl,{headers:{"User-Agent":"IGRIS-AI-Manager/1.0"},signal:AbortSignal.timeout(20000)});
          if (!searchResponse.ok) continue;
          const searchData = await searchResponse.json();
          const docs = searchData.response?.docs || [];
          for (const doc of docs) {
            if (normalized.length >= 6) break;
            if (!doc.identifier) continue;
            try {
              const metaResponse = await fetch("https://archive.org/metadata/" + encodeURIComponent(doc.identifier),{headers:{"User-Agent":"IGRIS-AI-Manager/1.0"},signal:AbortSignal.timeout(20000)});
              if (!metaResponse.ok) continue;
              const record = await metaResponse.json();
              const metadata = record.metadata || {};
              const licenseText = String(metadata.licenseurl || metadata.license || metadata.rights || "").toLowerCase();
              const allowedLicense = /creativecommons.org\/(licenses\/(by|by-sa)\/|publicdomain\/)|creativecommons.org\/publicdomain|public domain|cc0/.test(licenseText);
              const forbiddenLicense = /non.?commercial|no.?derivatives|all rights reserved|copyright/.test(licenseText);
              if (!allowedLicense || forbiddenLicense) continue;
              const files = (record.files || []).filter(file => {
                const name = String(file.name || "").toLowerCase();
                const format = String(file.format || "").toLowerCase();
                const size = Number(file.size || 0);
                return (name.endsWith(".mp4") || name.endsWith(".mov") || format === "mpeg4")
                  && size > 100000 && size <= 40 * 1024 * 1024 && !file.source;
              }).sort((a,b)=>Number(a.size||0)-Number(b.size||0));
              const mediaFile = files[0];
              if (!mediaFile) continue;
              const mediaUrl = "https://archive.org/download/" + encodeURIComponent(doc.identifier) + "/" + mediaFile.name.split("/").map(encodeURIComponent).join("/");
              const mediaResponse = await fetch(mediaUrl,{headers:{"User-Agent":"IGRIS-AI-Manager/1.0"},signal:AbortSignal.timeout(45000)});
              if (!mediaResponse.ok) continue;
              const bytes = Buffer.from(await mediaResponse.arrayBuffer());
              if (!bytes.length || bytes.length > 40 * 1024 * 1024) continue;
              const inputPath = path.join(workDir,"archive-source-" + normalized.length);
              const outputPath = path.join(workDir,"archive-clip-" + normalized.length + ".mp4");
              await fs.promises.writeFile(inputPath,bytes);
              try {
                const filter = "scale=" + width + ":" + height + ":force_original_aspect_ratio=increase,crop=" + width + ":" + height + ",fps=20,setsar=1";
                await runFile(ffmpegPath,["-y","-i",inputPath,"-t","8","-vf",filter,"-an","-c:v","libx264","-preset","ultrafast","-crf","30","-pix_fmt","yuv420p",outputPath],{timeout:60000,maxBuffer:2*1024*1024});
                normalized.push(outputPath);
                credits.push({title:clean(doc.title || doc.identifier),author:clean(metadata.creator || "Internet Archive contributor"),license:clean(metadata.license || metadata.licenseurl || metadata.rights),source:"https://archive.org/details/" + doc.identifier});
              } catch (clipError) { console.warn("Skipping unsupported Internet Archive clip:",clipError.message); }
            } catch (recordError) { console.warn("Internet Archive record skipped:",recordError.message); }
          }
          if (normalized.length >= 3) break;
        } catch (archiveError) { console.warn("Internet Archive search failed:",archiveError.message); }
      }
    }
    if (!normalized.length) {
      throw new Error("No reusable moving footage was found in Wikimedia Commons or Internet Archive for this topic. Try a broader topic such as nature, city, business or technology.");
    }
    if (false) {
      // Disabled legacy still-image slideshow fallback.
      const fallbackScenes = sceneTexts.length ? sceneTexts : productionScenes(content);
      let stillIndex = 0;
      for (let i = 0; i < fallbackScenes.length; i++) {
        const imagePath = path.join(workDir, "visual-scene-" + i + ".png");
        const clipPath = path.join(workDir, "visual-clip-" + i + ".mp4");
        const sceneText = String(fallbackScenes[i] || "").replace(/\s+/g, " ").slice(0, 420);
        let background = null;
        while (stillIndex < stillCandidates.length && !background) {
          const item = stillCandidates[stillIndex++];
          try {
            const imageResponse = await fetch(item.url, { headers: { "User-Agent":"IGRIS-AI-Manager/1.0 (free creator video tool)" }, signal: AbortSignal.timeout(30000) });
            if (!imageResponse.ok) continue;
            const bytes = Buffer.from(await imageResponse.arrayBuffer());
            if (!bytes.length || bytes.length > 8 * 1024 * 1024) continue;
            background = await sharp(bytes).rotate().resize(width, height, { fit:"cover" }).png().toBuffer();
            credits.push({ title:item.title.replace(/^File:/,""), author:item.artist, license:item.license, source:item.url });
          } catch (imageError) { console.warn("Skipping Commons still image:", imageError.message); }
        }
        if (background) {
          const overlay = Buffer.from(sceneOverlaySvg(title, sceneText, i + 1, fallbackScenes.length, width, height));
          await sharp(background).composite([{ input: overlay }]).png().toFile(imagePath);
        } else {
          const svg = cardSvg(title, sceneText, i + 1, fallbackScenes.length);
          await sharp(Buffer.from(svg)).resize(width, height, { fit:"cover" }).png().toFile(imagePath);
        }
        const filter = "scale=" + width + ":" + height + ",zoompan=z='min(zoom+0.0007,1.08)':d=160:s=" + width + "x" + height + ":fps=20,setsar=1";
        await runFile(ffmpegPath, ["-y","-loop","1","-i",imagePath,"-t","8","-vf",filter,"-an","-c:v","libx264","-preset","ultrafast","-crf","27","-pix_fmt","yuv420p",clipPath], { timeout:90000, maxBuffer:2*1024*1024 });
        normalized.push(clipPath);
      }
      console.warn("IGRIS used animated Commons scene-photo fallback because no reusable Commons video was available.");
    }
    const listPath = path.join(workDir, "clips.txt");
    await fs.promises.writeFile(listPath, normalized.map(file => "file '" + file.replace(/'/g, "'\\''") + "'").join("\n"));
    const joinedPath = path.join(workDir, "joined.mp4");
    await runFile(ffmpegPath, ["-y","-f","concat","-safe","0","-i",listPath,"-c","copy",joinedPath], { timeout:120000, maxBuffer:2*1024*1024 });
    const outputPath = path.join(workDir, "igris-free-film.mp4");
    // Add the exact spoken wording as a selectable caption track without re-encoding the video.
    const narrationDuration = await getMediaDuration(narrationPath);
    const subtitlesPath = path.join(workDir, "narration.srt");
    await fs.promises.writeFile(subtitlesPath, buildNarrationSrt(voiceover, narrationDuration), "utf8");
    // Fit narration into a 30-40 second window, then mux and verify every required stream.
    const targetDuration = Math.min(40, Math.max(30, narrationDuration));
    const tempo = narrationDuration / targetDuration;
    if (tempo < 0.75 || tempo > 1.25) throw new Error("Narration timing is outside the 30-40 second production range. Regenerate the Short with a 60-70 word voiceover.");
    await fs.promises.writeFile(subtitlesPath, buildNarrationSrt(voiceover, targetDuration), "utf8");
    await runFile(ffmpegPath, ["-y","-stream_loop","-1","-i",joinedPath,"-i",narrationPath,"-i",subtitlesPath,"-map","0:v:0","-map","1:a:0","-map","2:0","-vf","scale=480:854:force_original_aspect_ratio=increase,crop=480:854,fps=15,setsar=1,setdar=9/16","-af","atempo="+tempo.toFixed(4),"-t",targetDuration.toFixed(3),"-shortest","-c:v","libx264","-preset","ultrafast","-threads","1","-crf","30","-pix_fmt","yuv420p","-c:a","aac","-b:a","96k","-c:s","mov_text","-metadata:s:s:0","title=Narration captions","-metadata:s:v:0","rotate=0","-movflags","+faststart",outputPath], { timeout:240000, maxBuffer:2*1024*1024 });
    const verification = await inspectRenderedMp4(outputPath);
    const videoStat = await fs.promises.stat(outputPath);
    if (!videoStat.size || videoStat.size > 512 * 1024 * 1024) throw new Error("The finished video is empty or exceeds the 512 MB upload limit.");
    res.set("Content-Type","video/mp4")
      .set("Content-Length",String(videoStat.size))
      .set("Content-Disposition",'attachment; filename="igris-free-stock-film.mp4"')
      .set("X-IGRIS-Stock-Credits",Buffer.from(JSON.stringify(credits)).toString("base64"))
      .set("X-IGRIS-Production-Type",useVisualFallback || !credits.length ? "original-motion-graphics-with-ai-narration" : "free-stock-footage-with-ai-narration")
      .set("X-IGRIS-Video-Duration",verification.duration.toFixed(2))
      .set("X-IGRIS-Video-Width",String(verification.width))
      .set("X-IGRIS-Video-Height",String(verification.height))
      .set("X-IGRIS-Audio-Verified","true")
      .set("X-IGRIS-Visual-Mode",useVisualFallback ? (credits.length ? "licensed-scene-photos" : "animated-scene-cards") : "licensed-video-clips");
    await new Promise((resolve,reject)=>{
      const outputStream=fs.createReadStream(outputPath);
      outputStream.on("error",reject);
      res.on("finish",resolve);
      res.on("close",resolve);
      outputStream.pipe(res);
    });
  } catch (err) {
    console.error("IGRIS free production failed:", err.name || "error", err.message);
    if (!res.headersSent) res.status(502).json({ success:false, error:err.message || "Free stock video production failed. Try again with a simpler topic." });
  } finally {
    if (workDir) fs.promises.rm(workDir, { recursive:true, force:true }).catch(() => {});
    freeRenderInProgress = false;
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
    const voiceover = voiceMatch ? trimShortVoiceover(voiceMatch[1].trim(), 75) : "";
    if (voiceover.length < 30) return res.status(422).json({ success:false, error:"The AI package does not contain a usable spoken voiceover script. Regenerate the complete package." });
    const payload = {
      title,
      screenplay: content,
      scenes: productionScenes(content),
      voiceover,
      language: String(req.body.language || "Hindi and English").slice(0, 80),
      aspectRatio: "9:16",
      targetDurationSeconds: 35,
      minDurationSeconds: 30,
      maxDurationSeconds: 40,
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
    const tempVideoPath = path.join(os.tmpdir(), "igris-cinematic-" + crypto.randomBytes(12).toString("hex") + ".mp4");
    try {
      if (!engineResponse.body) return res.status(502).json({ success:false, error:"The cinematic engine returned an empty response body." });
      await pipeline(Readable.fromWeb(engineResponse.body), fs.createWriteStream(tempVideoPath));
      const videoStat = await fs.promises.stat(tempVideoPath);
      if (!videoStat.size || videoStat.size > 512 * 1024 * 1024) return res.status(413).json({ success:false, error:"Generated film is empty or exceeds the 512 MB upload limit." });
      const verified = await inspectRenderedMp4(tempVideoPath);
      res.set("Content-Type", "video/mp4")
        .set("Content-Length", String(videoStat.size))
        .set("Content-Disposition", 'attachment; filename="igris-cinematic-film.mp4"')
        .set("X-IGRIS-Production-Type", "ai-cinematic-with-spoken-audio")
        .set("X-IGRIS-Video-Duration", verified.duration.toFixed(2))
        .set("X-IGRIS-Video-Width", String(verified.width))
        .set("X-IGRIS-Video-Height", String(verified.height))
        .set("X-IGRIS-Audio-Verified", "true");
      await new Promise((resolve, reject) => {
        const output = fs.createReadStream(tempVideoPath);
        output.on("error", reject);
        res.on("finish", resolve);
        res.on("close", resolve);
        output.pipe(res);
      });
    } finally {
      await fs.promises.unlink(tempVideoPath).catch(() => {});
    }
  } catch (err) {
    console.error("IGRIS cinematic production failed:", err.message);
    if (!res.headersSent) res.status(502).json({ success:false, error:"Cinematic video generation failed or timed out. Keep the local GPU engine online and try again." });
  }
});

// YouTube channel and analytics endpoints used by the dashboard.
app.get("/api/channel", requireOwnerSession, async (req, res) => {
  try {
    if (!youtubeTokens) return res.status(401).json({ success:false, error:"YouTube authorization is not connected. Sign in with Google again." });
    oauth2Client.setCredentials(youtubeTokens);
    const youtube = google.youtube({ version:"v3", auth:oauth2Client });
    const result = await youtube.channels.list({ part:["snippet","statistics"], mine:true, maxResults:1 });
    const item = result.data.items?.[0];
    if (!item) return res.status(404).json({ success:false, error:"No YouTube channel was found for the connected Google account. Check that this is the channel owner account." });
    const stats = item.statistics || {};
    res.set("Cache-Control","no-store").json({ success:true, channel:{
      id:item.id,
      title:item.snippet?.title || "YouTube channel",
      customUrl:item.snippet?.customUrl || "",
      subscribers:Number(stats.subscriberCount || 0),
      views:Number(stats.viewCount || 0),
      videoCount:Number(stats.videoCount || 0)
    }});
  } catch (err) {
    console.error("YouTube channel lookup failed:", err.message);
    const status = err.code === 401 || err.code === 403 ? 401 : 502;
    res.status(status).json({ success:false, error:status === 401 ? "Google authorization needs to be refreshed. Sign in with Google again and grant YouTube access." : "YouTube could not return channel details. Please retry." });
  }
});

app.get("/api/analytics", requireOwnerSession, async (req, res) => {
  try {
    if (!youtubeTokens) return res.status(401).json({ success:false, error:"YouTube authorization is not connected." });
    oauth2Client.setCredentials(youtubeTokens);
    const youtubeAnalytics = google.youtubeAnalytics({ version:"v2", auth:oauth2Client });
    const end = new Date(Date.now() - 86400000);
    const start = new Date(end.getTime() - 27 * 86400000);
    const fmt = d => d.toISOString().slice(0,10);
    const startDate = fmt(start), endDate = fmt(end);
    const result = await youtubeAnalytics.reports.query({
      ids:"channel==MINE",
      startDate,
      endDate,
      metrics:"views",
      dimensions:"day",
      sort:"day"
    });
    res.set("Cache-Control","no-store").json({
      success:true,
      period:{ startDate, endDate },
      columnHeaders:result.data.columnHeaders || [],
      rows:result.data.rows || []
    });
  } catch (err) {
    console.error("YouTube analytics lookup failed:", err.message);
    res.status(502).json({ success:false, error:"YouTube Analytics is unavailable for this account or date range." });
  }
});

app.post("/api/videos/upload", requireOwnerSession, videoUpload.fields([{ name: "video", maxCount: 1 }, { name: "thumbnail", maxCount: 1 }]), async (req, res) => {
  const videoFile = req.files?.video?.[0];
  const thumbnailFile = req.files?.thumbnail?.[0];
  const tempPath = videoFile?.path;
  try {
    if (!youtubeTokens) return res.status(401).json({ success: false, error: "YouTube is not connected." });
    if (!videoFile) return res.status(400).json({ success: false, error: "Choose a video file first." });
    if (!/^video\/mp4$/i.test(videoFile.mimetype)) return res.status(415).json({ success:false, error:"The selected file is not an MP4 video. Choose the rendered IGRIS video, not the thumbnail image." });
    const uploadHandle = await fs.promises.open(videoFile.path, "r");
    const uploadHead = Buffer.alloc(16);
    await uploadHandle.read(uploadHead, 0, 16, 0);
    await uploadHandle.close();
    if (uploadHead.toString("ascii", 4, 8) !== "ftyp") return res.status(415).json({ success:false, error:"The uploaded file is not a valid MP4 video. IGRIS stopped the upload; a thumbnail cannot be uploaded as a film." });
    const shortCheck = await inspectRenderedMp4(videoFile.path);
    if (shortCheck.width !== 480 || shortCheck.height !== 854 || shortCheck.duration < 29.5 || shortCheck.duration > 40.5 || !shortCheck.audio) {
      return res.status(415).json({ success:false, error:"IGRIS uploads Shorts only: MP4 must be vertical 9:16, 30–40 seconds, and contain spoken audio. This file was rejected." });
    }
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
        snippet: { title, description: (/#shorts/i.test(description) ? description : (description + "\n\n#Shorts")).slice(0, 5000), tags: String(req.body.tags || "").split(",").map(tag => tag.trim()).filter(Boolean).slice(0, 30), categoryId: String(req.body.categoryId || "24").slice(0, 3) },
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
        description: result.data.snippet?.description || description,
        tags: result.data.snippet?.tags || String(req.body.tags || "").split(",").map(tag => tag.trim()).filter(Boolean).slice(0, 30),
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
  if (!process.env.IGRIS_OWNER_EMAIL) return res.status(503).send("IGRIS owner sign-in is not configured.");
  const state = createGoogleState();
  const authUrl = oauth2Client.generateAuthUrl({ access_type: "offline", prompt: "select_account consent", scope: scopes, state });
  res.redirect(authUrl);
});

app.get("/auth/google/callback", async (req, res) => {
  const { code, state, error } = req.query;
  if (error) return res.status(400).send("Google authorization was not completed.");
  if (!verifyGoogleState(state)) return res.status(400).send("Invalid or expired authorization. Please start Google login again and complete it in the same browser.");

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
    const persistentSession = await createOwnerSession(signedInEmail);
    const frontendUrl = new URL(process.env.FRONTEND_URL || "https://fluker1144-alt.github.io/igris-ai-manager/");
    frontendUrl.hash = "igris_session=" + encodeURIComponent(persistentSession.token);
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
