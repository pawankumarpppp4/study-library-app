require("dotenv").config();
const express = require("express");
const dns = require("dns");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const path = require("path");

const { MONGODB_URI, JWT_SECRET } = process.env;
if (!MONGODB_URI || !JWT_SECRET) {
  console.error("Missing required environment variables: MONGODB_URI and JWT_SECRET");
  process.exit(1);
}
if (JWT_SECRET.length < 16) {
  console.warn("Warning: JWT_SECRET should be at least 16 characters long.");
}

const userSchema = new mongoose.Schema({
  email: { type: String, unique: true, required: true, lowercase: true, trim: true },
  passHash: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
});
const User = mongoose.model("User", userSchema);

// One library record per user, found only by that user's id
const librarySchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", unique: true, required: true },
    data: { type: mongoose.Schema.Types.Mixed, default: {} },
  },
  { minimize: false, timestamps: true }
);
const Library = mongoose.model("Library", librarySchema);

const blank = () => ({ name: "Study Library", seats: 150, students: [] });

const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");

// Basic security headers
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});

app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many attempts. Please wait 15 minutes and try again." },
});

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

function isHttps(req) {
  return Boolean(req.secure || req.headers["x-forwarded-proto"] === "https");
}

function cookieOptions(req) {
  return {
    httpOnly: true,
    sameSite: "lax",
    secure: isHttps(req),
    path: "/",
  };
}

function setSession(req, res, user) {
  const token = jwt.sign({ uid: String(user._id) }, JWT_SECRET, { expiresIn: "7d" });
  res.cookie("sid", token, {
    ...cookieOptions(req),
    maxAge: 7 * 24 * 3600 * 1000,
  });
}

function requireAuth(req, res, next) {
  const token = req.cookies && req.cookies.sid;
  if (!token) return res.status(401).json({ error: "Not logged in" });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (!payload || !payload.uid || !mongoose.isValidObjectId(payload.uid)) {
      return res.status(401).json({ error: "Invalid session" });
    }
    req.uid = payload.uid;
    next();
  } catch {
    res.status(401).json({ error: "Session expired. Please log in again." });
  }
}

function creds(req, res) {
  const body = req.body || {};
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!/^\S+@\S+\.\S+$/.test(email) || email.length > 254) {
    res.status(400).json({ error: "Enter a valid email" });
    return null;
  }
  if (password.length < 8 || password.length > 128) {
    res.status(400).json({ error: "Password must be between 8 and 128 characters" });
    return null;
  }
  return { email, password };
}

function sanitizeStudents(arr, maxSeats) {
  const isoRe = /^\d{4}-\d{2}-\d{2}$/;
  const out = [];
  for (const item of arr) {
    if (!item || typeof item !== "object") return null;
    const name = String(item.name || "").trim().slice(0, 100);
    if (!name) return null;
    const seat = parseInt(item.seat, 10);
    if (!(seat >= 1 && seat <= maxSeats)) return null;
    if (!Array.isArray(item.shifts) || item.shifts.length === 0 || item.shifts.length > 6) return null;
    const shifts = [...new Set(item.shifts.map((s) => parseInt(s, 10)))].filter(
      (s) => s >= 0 && s <= 5
    );
    if (shifts.length === 0) return null;
    const due = String(item.due || "");
    if (!isoRe.test(due)) return null;
    const joined = item.joined && isoRe.test(String(item.joined)) ? String(item.joined) : "";
    const phone = String(item.phone || "").trim().slice(0, 30);
    const id = typeof item.id === "number" || typeof item.id === "string" ? item.id : Date.now();
    const fee = Math.max(0, parseInt(item.fee, 10) || 300 * shifts.length);
    out.push({ id, name, phone, seat, shifts, fee, joined, due });
  }
  return out;
}

app.get("/api/health", (req, res) => {
  const dbReady = mongoose.connection.readyState === 1;
  res.status(dbReady ? 200 : 503).json({
    ok: dbReady,
    db: dbReady ? "connected" : "disconnected",
  });
});

app.post(
  "/api/register",
  authLimiter,
  asyncHandler(async (req, res) => {
    const c = creds(req, res);
    if (!c) return;
    if (await User.findOne({ email: c.email })) {
      return res.status(409).json({ error: "This email is already registered" });
    }
    const user = await User.create({
      email: c.email,
      passHash: await bcrypt.hash(c.password, 12),
    });
    await Library.create({ userId: user._id, data: blank() });
    setSession(req, res, user);
    res.json({ ok: true, email: user.email });
  })
);

app.post(
  "/api/login",
  authLimiter,
  asyncHandler(async (req, res) => {
    const c = creds(req, res);
    if (!c) return;
    const user = await User.findOne({ email: c.email });
    if (!user || !(await bcrypt.compare(c.password, user.passHash))) {
      return res.status(401).json({ error: "Wrong email or password" });
    }
    setSession(req, res, user);
    res.json({ ok: true, email: user.email });
  })
);

app.post("/api/logout", (req, res) => {
  res.clearCookie("sid", cookieOptions(req));
  res.json({ ok: true });
});

app.get(
  "/api/data",
  requireAuth,
  asyncHandler(async (req, res) => {
    const lib = await Library.findOne({ userId: req.uid });
    if (!lib) {
      const userExists = await User.exists({ _id: req.uid });
      if (!userExists) {
        res.clearCookie("sid", cookieOptions(req));
        return res.status(401).json({ error: "Account not found. Please log in again." });
      }
      const created = await Library.create({ userId: req.uid, data: blank() });
      return res.json(created.data);
    }
    res.json(lib.data || blank());
  })
);

app.put(
  "/api/data",
  requireAuth,
  asyncHandler(async (req, res) => {
    const b = req.body || {};
    const seats = parseInt(b.seats, 10);
    if (!Array.isArray(b.students) || b.students.length > 3000 || !(seats >= 1 && seats <= 500)) {
      return res.status(400).json({ error: "Invalid library data" });
    }
    const students = sanitizeStudents(b.students, seats);
    if (!students) {
      return res.status(400).json({ error: "Invalid student record format" });
    }
    const name = String(b.name || "Study Library").trim().slice(0, 60) || "Study Library";
    const data = { name, seats, students };
    await Library.findOneAndUpdate({ userId: req.uid }, { data }, { upsert: true });
    res.json({ ok: true });
  })
);

// Global error handler
app.use((err, req, res, next) => {
  if (err && err.code === 11000) {
    return res.status(409).json({ error: "This email is already registered" });
  }
  console.error("Unhandled server error:", err);
  res.status(500).json({ error: "Internal server error" });
});

const port = process.env.PORT || 3000;
let server;

async function connectDB() {
  const opts = { serverSelectionTimeoutMS: 10000, family: 4 };
  try {
    await mongoose.connect(MONGODB_URI, opts);
  } catch (err) {
    if (MONGODB_URI.startsWith("mongodb+srv://") && /querySrv|ECONNREFUSED|ETIMEOUT|ENOTFOUND/i.test(err.message)) {
      console.warn("SRV DNS lookup failed (" + err.message + "). Retrying with public DNS (8.8.8.8, 1.1.1.1)...");
      dns.setServers(["8.8.8.8", "1.1.1.1"]);
      await mongoose.connect(MONGODB_URI, opts);
    } else {
      throw err;
    }
  }
}

connectDB()
  .then(() => {
    console.log("MongoDB connected");
    server = app.listen(port, "0.0.0.0", () => {
      console.log("Running on http://localhost:" + port);
    });
  })
  .catch((e) => {
    console.error("MongoDB connection failed:", e.message);
    if (e.reason && e.reason.servers) {
      for (const [host, desc] of e.reason.servers) {
        console.error(" -", host, ":", desc.error ? desc.error.message : desc.type);
      }
    }
    process.exit(1);
  });

function shutdown() {
  if (server) {
    server.close(() => {
      mongoose.connection.close(false).then(() => process.exit(0));
    });
  } else {
    process.exit(0);
  }
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
