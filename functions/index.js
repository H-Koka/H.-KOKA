const {onCall, HttpsError} = require("firebase-functions/v2/https");
const {onSchedule} = require("firebase-functions/v2/scheduler");
const {initializeApp} = require("firebase-admin/app");
const {getFirestore, FieldValue, Timestamp} = require("firebase-admin/firestore");
const {createHash} = require("node:crypto");

initializeApp();
const db = getFirestore();

const REGION = "europe-west1";
const WINDOW_MS = 10 * 60 * 1000;
const MAX_ATTEMPTS_PER_WINDOW = 15;
const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

function maskEmail(value) {
  const email = String(value || "").trim().slice(0, 254);
  const at = email.lastIndexOf("@");
  if (at < 1 || at === email.length - 1) return "Unknown account";
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  return (local.length <= 2 ? local[0] + "•" : local.slice(0, 2) + "•••") + "@" + domain;
}

function safeErrorCode(value) {
  const code = String(value || "auth/unknown").slice(0, 60);
  return /^auth\/[a-z0-9-]+$/i.test(code) ? code : "auth/unknown";
}

exports.reportFailedAdminLogin = onCall(
  {region: REGION, enforceAppCheck: false, maxInstances: 3},
  async (request) => {
    const email = String(request.data?.email || "").trim().slice(0, 254);
    const errorCode = safeErrorCode(request.data?.errorCode);

    // Do not accept or store passwords, tokens, or arbitrary client metadata.
    const rawIp = String(request.rawRequest?.ip || "unknown");
    const ipHash = createHash("sha256")
      .update("koka-f60a5:" + rawIp)
      .digest("hex");
    const rateRef = db.collection("adminLoginRateLimits").doc(ipHash);
    const now = Date.now();

    await db.runTransaction(async (tx) => {
      const snap = await tx.get(rateRef);
      const previous = snap.exists ? snap.data() : {};
      const started = Number(previous.windowStartedAt || 0);
      const activeWindow = started > 0 && now - started < WINDOW_MS;
      const count = activeWindow ? Number(previous.count || 0) + 1 : 1;

      if (count > MAX_ATTEMPTS_PER_WINDOW) {
        throw new HttpsError(
          "resource-exhausted",
          "Too many login reports. Try again later."
        );
      }

      tx.set(rateRef, {
        windowStartedAt: activeWindow ? started : now,
        count,
        expiresAt: Timestamp.fromMillis(now + RETENTION_MS),
      });
    });

    const userAgent = String(request.rawRequest?.get("user-agent") || "")
      .replace(/[\r\n]/g, " ")
      .slice(0, 180);

    await db.collection("adminLoginAttempts").add({
      emailHint: maskEmail(email),
      errorCode,
      userAgent,
      ipHash,
      createdAt: FieldValue.serverTimestamp(),
      expiresAt: Timestamp.fromMillis(now + RETENTION_MS),
      source: "admin-dashboard",
    });

    return {accepted: true};
  }
);


// Remove expired attempt and rate-limit records once per day.
exports.cleanupExpiredLoginSecurityRecords = onSchedule(
  {schedule: "every day 03:00", timeZone: "Africa/Cairo", region: REGION, maxInstances: 1},
  async () => {
    const cutoff = Timestamp.now();
    for (const collectionName of ["adminLoginAttempts", "adminLoginRateLimits"]) {
      const ref = db.collection(collectionName);
      while (true) {
        const expired = await ref
          .where("expiresAt", "<=", cutoff)
          .orderBy("expiresAt")
          .limit(400)
          .get();
        if (expired.empty) break;
        const batch = db.batch();
        expired.docs.forEach((doc) => batch.delete(doc.ref));
        await batch.commit();
        if (expired.size < 400) break;
      }
    }
  }
);
