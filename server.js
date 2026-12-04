
const express = require("express");
const cors = require("cors");
const path = require("path");
const crypto = require("crypto");

const { initializeApp, cert, getApps } = require("firebase-admin/app");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");

// ===============================
// LOAD ENVIRONMENT VARIABLES
// ===============================
try {
    if (typeof process.loadEnvFile === "function") {
        process.loadEnvFile();
    }
} catch (err) {
    // Ignore if .env is absent
}

// ===============================
// FIREBASE CONFIGURATION
// ===============================
const serviceAccount = JSON.parse(
    process.env.FIREBASE_SERVICE_ACCOUNT ||
    process.env.serviceAccountkey ||
    "{}"
);

if (!serviceAccount.project_id || !serviceAccount.private_key) {
    throw new Error("Firebase service account environment variable is missing or invalid.");
}

if (getApps().length === 0) {
    initializeApp({
        credential: cert(serviceAccount)
    });
}

const db = getFirestore();

const app = express();

// ===============================
// ACCESS SECRET CODES & SESSION CONFIG
// ===============================
const FRIEND_SECRET_CODE =
    process.env.FRIEND_SECRET_CODE || process.env.friendcode || "";

const FULL_SECRET_CODE =
    process.env.FULL_SECRET_CODE || process.env.fullwebcode || "";

const SESSION_SECRET = process.env.SESSION_SECRET || crypto
    .createHash("sha256")
    .update(JSON.stringify(serviceAccount))
    .digest("hex");

const SESSION_COOKIE_NAME = "convoy_session";
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function safeCompare(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;

    const bufA = Buffer.from(a);
    const bufB = Buffer.from(b);

    if (bufA.length !== bufB.length) return false;

    return crypto.timingSafeEqual(bufA, bufB);
}

function createSessionToken(role) {
    const payload = Buffer.from(JSON.stringify({
        role,
        exp: Date.now() + SESSION_TTL_MS
    })).toString("base64url");

    const sig = crypto
        .createHmac("sha256", SESSION_SECRET)
        .update(payload)
        .digest("base64url");

    return `${payload}.${sig}`;
}

function verifySessionToken(token) {
    if (!token || typeof token !== "string") return null;

    const parts = token.split(".");
    if (parts.length !== 2) return null;

    const [payload, sig] = parts;

    const expectedSig = crypto
        .createHmac("sha256", SESSION_SECRET)
        .update(payload)
        .digest("base64url");

    if (!safeCompare(sig, expectedSig)) return null;

    try {
        const data = JSON.parse(
            Buffer.from(payload, "base64url").toString("utf8")
        );

        if (!data || (data.role !== "friend" && data.role !== "full")) {
            return null;
        }

        if (typeof data.exp !== "number" || data.exp < Date.now()) {
            return null;
        }

        return data;
    } catch (err) {
        return null;
    }
}

function parseCookies(cookieHeader) {
    const cookies = {};

    if (!cookieHeader) return cookies;

    cookieHeader.split(";").forEach(pair => {
        const idx = pair.indexOf("=");

        if (idx === -1) return;

        const key = pair.slice(0, idx).trim();
        const val = pair.slice(idx + 1).trim();

        try {
            cookies[key] = decodeURIComponent(val);
        } catch (err) {
            cookies[key] = val;
        }
    });

    return cookies;
}

function getSessionFromRequest(req) {
    const authHeader = req.headers.authorization || "";

    if (authHeader.startsWith("Bearer ")) {
        const bearerSession = verifySessionToken(
            authHeader.slice(7).trim()
        );

        if (bearerSession) return bearerSession;
    }

    const cookies = parseCookies(req.headers.cookie);

    if (cookies[SESSION_COOKIE_NAME]) {
        return verifySessionToken(cookies[SESSION_COOKIE_NAME]);
    }

    return null;
}

function requireAuth(req, res, next) {
    const session = getSessionFromRequest(req);

    if (!session) {
        return res.status(401).json({
            error: "Authentication required"
        });
    }

    req.userSession = session;
    next();
}

// ===============================
// MIDDLEWARE
// ===============================
app.use(cors({
    origin: true,
    credentials: true
}));

app.use(express.json());

// ===============================
// AUTHENTICATION ENDPOINTS
// ===============================
app.post("/api/auth/login", (req, res) => {
    const { code } = req.body || {};

    const trimmedCode =
        typeof code === "string" ? code.trim() : "";

    if (!trimmedCode) {
        return res.status(400).json({
            error: "Secret code is required"
        });
    }

    const isFull = safeCompare(trimmedCode, FULL_SECRET_CODE);
    const isFriend = safeCompare(trimmedCode, FRIEND_SECRET_CODE);

    const role = isFull ? "full" : isFriend ? "friend" : null;

    if (!role) {
        return res.status(401).json({
            error: "Invalid secret code"
        });
    }

    const token = createSessionToken(role);

    res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Secure=${process.env.NODE_ENV === "production"}; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
    );

    res.json({
        success: true,
        role,
        token
    });
});

app.get("/api/auth/session", (req, res) => {
    const session = getSessionFromRequest(req);

    if (!session) {
        return res.json({
            authenticated: false,
            role: null
        });
    }

    res.json({
        authenticated: true,
        role: session.role
    });
});

app.post("/api/auth/logout", (req, res) => {
    res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`
    );

    res.json({
        success: true
    });
});

// ===============================
// PROTECTED PAGE ROUTES
// ===============================
app.get("/", (req, res) => {
    const session = getSessionFromRequest(req);

    if (!session) return res.redirect("/login.html");

    if (session.role === "friend") {
        return res.redirect("/wishes.html");
    }

    return res.sendFile(
        path.join(__dirname, "public", "index.html")
    );
});

app.get("/index.html", (req, res) => {
    const session = getSessionFromRequest(req);

    if (!session) return res.redirect("/login.html");

    if (session.role === "friend") {
        return res.redirect("/wishes.html");
    }

    return res.sendFile(
        path.join(__dirname, "public", "index.html")
    );
});

app.get("/wishes.html", (req, res) => {
    const session = getSessionFromRequest(req);

    if (!session) return res.redirect("/login.html");

    return res.sendFile(
        path.join(__dirname, "public", "wishes.html")
    );
});

app.get("/login.html", (req, res) => {
    return res.sendFile(
        path.join(__dirname, "public", "login.html")
    );
});

app.use(express.static(path.join(__dirname, "public")));

// ===============================
// GET ALL WISHES
// ===============================
app.get("/api/wishes", requireAuth, async (req, res) => {
    try {
        const snapshot = await db
            .collection("wishes")
            .orderBy("createdAt", "desc")
            .get();

        const wishes = snapshot.docs.map(doc => {
            const data = doc.data();

            return {
                id: doc.id,
                name: data.name,
                message: data.message,
                salutes: typeof data.salutes === "number"
                    ? data.salutes
                    : 1,
                createdAt: data.createdAt
            };
        });

        res.json(wishes);

    } catch (error) {
        console.error("Error loading wishes:", error);

        const message = error && error.code === 5
            ? "Firestore (default) database has not been created yet in Firebase Console."
            : "Unable to load wishes";

        res.status(500).json({
            error: message
        });
    }
});

// ===============================
// ADD NEW WISH
// ===============================
app.post("/api/wishes", requireAuth, async (req, res) => {
    try {
        const { name, message } = req.body;

        if (
            !name ||
            !message ||
            !name.trim() ||
            !message.trim()
        ) {
            return res.status(400).json({
                error: "Name and message are required"
            });
        }

        const docRef = await db.collection("wishes").add({
            name: name.trim(),
            message: message.trim(),
            salutes: 1,
            createdAt: FieldValue.serverTimestamp()
        });

        res.json({
            success: true,
            id: docRef.id
        });

    } catch (error) {
        console.error("Error saving wish:", error);

        const message = error && error.code === 5
            ? "Firestore (default) database has not been created yet in Firebase Console."
            : "Unable to save wish";

        res.status(500).json({
            error: message
        });
    }
});

// ===============================
// TOGGLE / INCREMENT SALUTE
// ===============================
app.patch("/api/wishes/:id/salute", requireAuth, async (req, res) => {
    try {
        const { id } = req.params;

        const delta =
            req.body && req.body.delta === -1 ? -1 : 1;

        const wishRef = db.collection("wishes").doc(id);
        const wishSnap = await wishRef.get();

        if (!wishSnap.exists) {
            return res.status(404).json({
                error: "Wish not found"
            });
        }

        const currentSalutes =
            typeof wishSnap.data().salutes === "number"
                ? wishSnap.data().salutes
                : 0;

        const appliedDelta =
            delta === -1 && currentSalutes <= 0 ? 0 : delta;

        if (appliedDelta !== 0) {
            await wishRef.update({
                salutes: FieldValue.increment(appliedDelta)
            });
        }

        const updatedSnap = await wishRef.get();

        res.json({
            success: true,
            id: updatedSnap.id,
            salutes: updatedSnap.data().salutes
        });

    } catch (error) {
        console.error("Error updating salute:", error);

        res.status(500).json({
            error: "Unable to update salute"
        });
    }
});

// ===============================
// DELETE WISH (FULL WEBSITE ACCESS ONLY)
// ===============================
app.delete("/api/wishes/:id", requireAuth, async (req, res) => {
    try {
        if (!req.userSession || req.userSession.role !== "full") {
            return res.status(403).json({
                error: "Full website access required to delete wishes"
            });
        }

        const { id } = req.params;

        const wishRef = db.collection("wishes").doc(id);
        const wishSnap = await wishRef.get();

        if (!wishSnap.exists) {
            return res.status(404).json({
                error: "Wish not found"
            });
        }

        await wishRef.delete();

        res.json({
            success: true,
            id
        });

    } catch (error) {
        console.error("Error deleting wish:", error);

        const message = error && error.code === 5
            ? "Firestore (default) database has not been created yet in Firebase Console."
            : "Unable to delete wish";

        res.status(500).json({
            error: message
        });
    }
});

// ===============================
// EXPORT APP FOR VERCEL
// ===============================
module.exports = app;
