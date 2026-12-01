require("dotenv").config();

const { getAuth } = require("firebase-admin/auth");
const { FieldValue, getFirestore } = require("firebase-admin/firestore");
const { initFirebaseAdmin } = require("./server");

function parseCliArgs(argv) {
  let email = null;
  let uid = null;
  let revoke = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--email" && argv[i + 1]) {
      email = argv[i + 1].trim();
      i += 1;
    } else if (arg === "--uid" && argv[i + 1]) {
      uid = argv[i + 1].trim();
      i += 1;
    } else if (arg === "--revoke") {
      revoke = true;
    } else if (!arg.startsWith("--") && !email && !uid) {
      if (arg.includes("@")) {
        email = arg.trim();
      } else {
        uid = arg.trim();
      }
    }
  }

  return { email, uid, revoke };
}

async function updateAdminPrivilege({ email, uid, revoke = false, deps = {} }) {
  const app = deps.firebaseApp || initFirebaseAdmin();
  if (!app) {
    throw new Error(
      "Firebase Admin SDK could not be initialized. Set FIREBASE_SERVICE_ACCOUNT_BASE64, FIREBASE_SERVICE_ACCOUNT_JSON, or individual FIREBASE_PROJECT_ID / FIREBASE_CLIENT_EMAIL / FIREBASE_PRIVATE_KEY environment variables."
    );
  }

  const authClient = (deps.getAuth || getAuth)(app);
  const db = (deps.getFirestore || getFirestore)(app);
  const serverTimestamp = (deps.FieldValue || FieldValue).serverTimestamp();

  const user = uid
    ? await authClient.getUser(uid)
    : await authClient.getUserByEmail(email);

  const existingClaims = { ...(user.customClaims || {}) };
  let nextClaims;
  if (revoke) {
    delete existingClaims.admin;
    nextClaims = Object.keys(existingClaims).length > 0 ? existingClaims : null;
  } else {
    nextClaims = { ...existingClaims, admin: true };
  }

  await authClient.setCustomUserClaims(user.uid, nextClaims);
  if (revoke) {
    await authClient.revokeRefreshTokens(user.uid);
  }

  await db.collection("users").doc(user.uid).set(
    {
      uid: user.uid,
      email: user.email || "",
      role: revoke ? "student" : "admin",
      updatedAt: serverTimestamp
    },
    { merge: true }
  );

  return {
    uid: user.uid,
    email: user.email || "",
    admin: !revoke
  };
}

function printUsage() {
  console.log("Usage:");
  console.log("  node set-admin.js --email <user@example.com>           Grant admin access");
  console.log("  node set-admin.js --uid <firebase_uid>                 Grant admin access by UID");
  console.log("  node set-admin.js --email <user@example.com> --revoke  Revoke admin access");
  console.log("  node set-admin.js --uid <firebase_uid> --revoke        Revoke admin access by UID");
}

if (require.main === module) {
  const { email, uid, revoke } = parseCliArgs(process.argv.slice(2));
  if (!email && !uid) {
    printUsage();
    process.exit(1);
  }

  updateAdminPrivilege({ email, uid, revoke })
    .then((result) => {
      const action = result.admin ? "Granted admin privileges to" : "Revoked admin privileges from";
      console.log(`${action} ${result.email || result.uid} (uid=${result.uid}).`);
      console.log("Note: The user should sign out and sign back in (or refresh their ID token) for updated claims to take effect.");
      process.exit(0);
    })
    .catch((err) => {
      console.error("Failed to update admin privilege:", err.message || err);
      process.exit(1);
    });
}

module.exports = {
  parseCliArgs,
  updateAdminPrivilege
};
