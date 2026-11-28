require("dotenv").config();

const express = require("express");
const cors = require("cors");
const ImageKit = require("@imagekit/nodejs");
const { cert, getApps, initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { FieldValue, getFirestore } = require("firebase-admin/firestore");
const { getMessaging } = require("firebase-admin/messaging");

let firebaseApp = null;

const SAFE_FIREBASE_INIT_MESSAGES = new Set([
  "Service account must be an object.",
  "Service account object must contain a string \"project_id\" property.",
  "Service account object must contain a string \"private_key\" property.",
  "Service account object must contain a string \"client_email\" property.",
  "Failed to parse private key."
]);

const CLAIM_NOTIFICATION_TEMPLATES = {
  NEW_CLAIM: {
    expectedStatus: "PENDING",
    actorRole: "claimant",
    recipientRole: "owner",
    title: "New Claim Request",
    body: "Someone has submitted a claim for your found item."
  },
  CLAIM_APPROVED: {
    expectedStatus: "APPROVED",
    actorRole: "owner",
    recipientRole: "claimant",
    title: "Claim Approved",
    body: "Your claim has been approved. You can now arrange the item handover."
  },
  CLAIM_REJECTED: {
    expectedStatus: "REJECTED",
    actorRole: "owner",
    recipientRole: "claimant",
    title: "Claim Update",
    body: "Your claim request has been reviewed."
  }
};

function getConfiguredCredentialSource() {
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    return "FIREBASE_SERVICE_ACCOUNT_JSON";
  }
  if (process.env.FIREBASE_SERVICE_ACCOUNT_BASE64) {
    return "FIREBASE_SERVICE_ACCOUNT_BASE64";
  }
  if (
    process.env.FIREBASE_PROJECT_ID &&
    process.env.FIREBASE_CLIENT_EMAIL &&
    process.env.FIREBASE_PRIVATE_KEY
  ) {
    return "individual Firebase environment variables";
  }
  return null;
}

function loadServiceAccountFromEnv() {
  const credentialSource = getConfiguredCredentialSource();
  if (credentialSource === "FIREBASE_SERVICE_ACCOUNT_JSON") {
    return JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
  }
  if (credentialSource === "FIREBASE_SERVICE_ACCOUNT_BASE64") {
    const decoded = Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT_BASE64, "base64").toString("utf8");
    const serviceAccount = JSON.parse(decoded);
    console.info("Firebase Admin credential parsing succeeded for FIREBASE_SERVICE_ACCOUNT_BASE64.");
    return serviceAccount;
  }
  if (credentialSource === "individual Firebase environment variables") {
    return {
      projectId: process.env.FIREBASE_PROJECT_ID,
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
      privateKey: process.env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, "\n")
    };
  }
  return null;
}

function normalizeAndLogServiceAccount(serviceAccount) {
  const privateKeyField = typeof serviceAccount?.private_key === "string"
    ? "private_key"
    : typeof serviceAccount?.privateKey === "string"
      ? "privateKey"
      : null;
  const privateKey = privateKeyField ? serviceAccount[privateKeyField] : "";

  console.info("Firebase Admin service-account field check:", {
    project_id: typeof serviceAccount?.project_id === "string" && Boolean(serviceAccount.project_id.trim()),
    client_email: typeof serviceAccount?.client_email === "string" && Boolean(serviceAccount.client_email.trim()),
    private_key: typeof serviceAccount?.private_key === "string" && Boolean(serviceAccount.private_key.trim()),
    private_key_contains_escaped_newlines: privateKey.includes("\\n"),
    private_key_contains_newlines: privateKey.includes("\n")
  });

  if (privateKeyField) {
    serviceAccount[privateKeyField] = privateKey.replace(/\\n/g, "\n");
  }
  return serviceAccount;
}

function getSafeFirebaseInitErrorDetails(error) {
  const name = typeof error?.name === "string" && /^[A-Za-z0-9_. -]{1,80}$/.test(error.name)
    ? error.name
    : "Error";
  const code = typeof error?.code === "string" && /^[A-Za-z0-9_./-]{1,120}$/.test(error.code)
    ? error.code
    : "unavailable";
  const message = SAFE_FIREBASE_INIT_MESSAGES.has(error?.message)
    ? error.message
    : "Credential parsing or validation failed.";

  return { name, code, message };
}

function initFirebaseAdmin() {
  if (firebaseApp) {
    return firebaseApp;
  }

  const existingApps = getApps();
  if (existingApps.length > 0) {
    firebaseApp = existingApps[0];
    console.info("Firebase Admin SDK initialization succeeded: reusing an existing app.");
    return firebaseApp;
  }

  const hasBase64ServiceAccount = Boolean(process.env.FIREBASE_SERVICE_ACCOUNT_BASE64);
  console.info(
    `Firebase Admin credential check: FIREBASE_SERVICE_ACCOUNT_BASE64 is ${hasBase64ServiceAccount ? "set" : "not set"}.`
  );
  console.info(`Firebase Admin credential source: ${getConfiguredCredentialSource() || "not configured"}.`);

  try {
    const serviceAccount = normalizeAndLogServiceAccount(loadServiceAccountFromEnv());
    if (!serviceAccount) {
      console.warn("Firebase Admin credentials not found in environment variables. Claim notifications are disabled until configured.");
      return null;
    }
    firebaseApp = initializeApp({
      credential: cert(serviceAccount)
    });
    console.info("Firebase Admin SDK initialization succeeded.");
    return firebaseApp;
  } catch (error) {
    console.error("Firebase Admin SDK initialization failed:", getSafeFirebaseInitErrorDetails(error));
    return null;
  }
}

function createApp(deps = {}) {
  const app = express();
  app.use(cors());
  app.use(express.json());

  const imagekitClient = deps.imagekit || (
    process.env.IMAGEKIT_PRIVATE_KEY
      ? new ImageKit({ privateKey: process.env.IMAGEKIT_PRIVATE_KEY })
      : null
  );

  const getFirebaseAdmin = deps.getFirebaseAdmin || (() => initFirebaseAdmin());
  const firebaseAuth = deps.getAuth || getAuth;
  const firebaseFirestore = deps.getFirestore || getFirestore;
  const firebaseMessaging = deps.getMessaging || getMessaging;
  const firebaseFieldValue = deps.FieldValue || FieldValue;

  app.get("/", (req, res) => {
    res.send("FindIt Campus Backend is running!");
  });

  app.get("/api/imagekit/auth", (req, res) => {
    if (!imagekitClient) {
      return res.status(500).json({ error: "ImageKit is not configured" });
    }
    const auth = imagekitClient.helper.getAuthenticationParameters();
    return res.json({
      ...auth,
      publicKey: process.env.IMAGEKIT_PUBLIC_KEY
    });
  });

  async function verifyFirebaseAuth(req, res, next) {
    const firebaseAdmin = getFirebaseAdmin();
    if (!firebaseAdmin) {
      return res.status(503).json({ error: "Firebase Admin SDK is not configured on the server" });
    }

    const authHeader = req.headers.authorization || "";
    if (!authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ error: "Missing or invalid Authorization Bearer token" });
    }

    const idToken = authHeader.slice("Bearer ".length).trim();
    if (!idToken) {
      return res.status(401).json({ error: "Empty Firebase ID token" });
    }

    try {
      const decodedToken = await firebaseAuth(firebaseAdmin).verifyIdToken(idToken);
      req.user = decodedToken;
      req.firebaseAdmin = firebaseAdmin;
      return next();
    } catch (err) {
      return res.status(401).json({ error: "Unauthorized: invalid or expired Firebase ID token" });
    }
  }

  app.post("/api/notifications/claim", verifyFirebaseAuth, async (req, res) => {
    const firebaseAdmin = req.firebaseAdmin;
    const db = firebaseFirestore(firebaseAdmin);
    const callerUid = req.user.uid;
    const { claimId, notificationType } = req.body || {};

    if (typeof claimId !== "string" || !claimId.trim()) {
      return res.status(400).json({ error: "Valid claimId is required" });
    }

    const template = CLAIM_NOTIFICATION_TEMPLATES[notificationType];
    if (!template) {
      return res.status(400).json({ error: "Invalid notificationType" });
    }

    const trimmedClaimId = claimId.trim();

    try {
      const claimRef = db.collection("claims").doc(trimmedClaimId);
      const claimSnap = await claimRef.get();
      if (!claimSnap.exists) {
        return res.status(404).json({ error: "Claim not found" });
      }
      const claimData = claimSnap.data() || {};

      if (!claimData.itemId) {
        return res.status(400).json({ error: "Claim is missing itemId" });
      }

      const itemSnap = await db.collection("items").doc(String(claimData.itemId)).get();
      if (!itemSnap.exists) {
        return res.status(404).json({ error: "Associated item not found" });
      }
      const itemData = itemSnap.data() || {};

      const actualOwnerUid = itemData.ownerUid || claimData.ownerId;
      const claimantUid = claimData.claimantId;

      if (template.actorRole === "claimant") {
        if (!claimantUid || callerUid !== claimantUid) {
          return res.status(403).json({ error: "Forbidden: only the claimant can trigger this notification" });
        }
      } else if (template.actorRole === "owner") {
        if (!actualOwnerUid || callerUid !== actualOwnerUid || callerUid === claimantUid) {
          return res.status(403).json({ error: "Forbidden: only the item owner can trigger this notification" });
        }
      }

      if (claimData.status !== template.expectedStatus) {
        return res.status(409).json({
          error: `Claim status mismatch: expected ${template.expectedStatus}, found ${claimData.status}`
        });
      }

      const recipientUid = template.recipientRole === "owner" ? actualOwnerUid : claimantUid;
      if (!recipientUid || recipientUid === "campus_admin" || recipientUid === callerUid) {
        return res.status(200).json({
          sent: false,
          reason: "No valid recipient user account for notification"
        });
      }

      const userSnap = await db.collection("users").doc(String(recipientUid)).get();
      const userData = userSnap.exists ? (userSnap.data() || {}) : {};
      const fcmToken = typeof userData.fcmToken === "string" ? userData.fcmToken.trim() : "";

      if (!fcmToken) {
        return res.status(200).json({
          sent: false,
          reason: "Recipient does not have an active FCM token"
        });
      }

      const eventId = `${trimmedClaimId}_${notificationType}`;
      const eventRef = db.collection("notification_events").doc(eventId);
      const serverTimestamp = firebaseFieldValue.serverTimestamp();

      try {
        await eventRef.create({
          claimId: trimmedClaimId,
          itemId: String(claimData.itemId),
          notificationType,
          recipientUid: String(recipientUid),
          status: "PROCESSING",
          createdAt: serverTimestamp
        });
      } catch (createErr) {
        const isAlreadyExists =
          createErr?.code === 6 ||
          String(createErr?.message || "").includes("ALREADY_EXISTS");
        if (isAlreadyExists) {
          return res.status(200).json({
            sent: false,
            duplicate: true,
            eventId,
            message: "Notification already processed for this claim event"
          });
        }
        throw createErr;
      }

      const message = {
        token: fcmToken,
        notification: {
          title: template.title,
          body: template.body
        },
        data: {
          claimId: trimmedClaimId,
          itemId: String(claimData.itemId),
          notificationType: String(notificationType),
          title: template.title,
          body: template.body
        },
        android: {
          priority: "high",
          notification: {
            channelId: "findit_notifications"
          }
        }
      };

      try {
        const messageId = await firebaseMessaging(firebaseAdmin).send(message);
        await eventRef.set(
          {
            status: "SENT",
            messageId,
            sentAt: firebaseFieldValue.serverTimestamp()
          },
          { merge: true }
        );

        return res.status(200).json({
          sent: true,
          eventId,
          messageId
        });
      } catch (fcmErr) {
        const errCode = fcmErr?.code || "";
        const isInvalidToken =
          errCode === "messaging/registration-token-not-registered" ||
          errCode === "messaging/invalid-registration-token";

        if (isInvalidToken) {
          await eventRef.set(
            {
              status: "FAILED_INVALID_TOKEN",
              errorCode: errCode,
              updatedAt: firebaseFieldValue.serverTimestamp()
            },
            { merge: true }
          );
          return res.status(200).json({
            sent: false,
            reason: "Recipient FCM token is invalid or unregistered"
          });
        }

        // Delete PROCESSING lock so transient delivery failures can be retried safely
        await eventRef.delete().catch(() => {});
        console.error("FCM delivery failed:", fcmErr);
        return res.status(502).json({
          sent: false,
          error: "Failed to deliver FCM notification"
        });
      }
    } catch (err) {
      console.error("Error processing claim notification:", err);
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  return app;
}

if (require.main === module) {
  initFirebaseAdmin();
  const app = createApp();
  const PORT = process.env.PORT || 5000;
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on port ${PORT}`);
  });
}

module.exports = {
  createApp,
  CLAIM_NOTIFICATION_TEMPLATES
};
