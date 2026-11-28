const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { createApp } = require("./server");

function createMockFirebase(seedData = {}) {
  const store = {
    claims: { ...(seedData.claims || {}) },
    items: { ...(seedData.items || {}) },
    users: { ...(seedData.users || {}) },
    notification_events: { ...(seedData.notification_events || {}) }
  };
  const sentMessages = [];

  const firestore = () => ({
    collection(name) {
      if (!store[name]) store[name] = {};
      return {
        doc(id) {
          return {
            async get() {
              const data = store[name][id];
              return {
                exists: Boolean(data),
                data: () => data
              };
            },
            async create(data) {
              if (store[name][id]) {
                const err = new Error("6 ALREADY_EXISTS: Document already exists");
                err.code = 6;
                throw err;
              }
              store[name][id] = { ...data };
            },
            async set(data, opts = {}) {
              store[name][id] = opts.merge
                ? { ...(store[name][id] || {}), ...data }
                : { ...data };
            },
            async delete() {
              delete store[name][id];
            }
          };
        }
      };
    }
  });
  firestore.FieldValue = {
    serverTimestamp: () => "MOCK_SERVER_TIMESTAMP"
  };

  return {
    sentMessages,
    firebaseApp: {},
    getAuth: () => ({
        async verifyIdToken(token) {
          if (token === "token-claimant") return { uid: "claimant-uid" };
          if (token === "token-owner") return { uid: "owner-uid" };
          if (token === "token-stranger") return { uid: "stranger-uid" };
          throw new Error("Invalid token");
        }
    }),
    getFirestore: () => firestore(),
    getMessaging: () => ({
        async send(message) {
          sentMessages.push(message);
          return `msg-${sentMessages.length}`;
        }
    }),
    FieldValue: firestore.FieldValue
  };
}

async function withServer(app, fn) {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test("rejects unauthorized requests without or with invalid Bearer token", async () => {
  const firebase = createMockFirebase();
  const app = createApp({ ...firebase, getFirebaseAdmin: () => firebase.firebaseApp });

  await withServer(app, async (baseUrl) => {
    const missingAuth = await fetch(`${baseUrl}/api/notifications/claim`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ claimId: "c1", notificationType: "NEW_CLAIM" })
    });
    assert.equal(missingAuth.status, 401);

    const invalidAuth = await fetch(`${baseUrl}/api/notifications/claim`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer bad-token"
      },
      body: JSON.stringify({ claimId: "c1", notificationType: "NEW_CLAIM" })
    });
    assert.equal(invalidAuth.status, 401);
  });
});

test("sends NEW_CLAIM notification to item owner and suppresses duplicates", async () => {
  const firebase = createMockFirebase({
    claims: {
      c1: { itemId: "item1", claimantId: "claimant-uid", ownerId: "owner-uid", status: "PENDING" }
    },
    items: {
      item1: { ownerUid: "owner-uid" }
    },
    users: {
      "owner-uid": { fcmToken: "owner-fcm-token" }
    }
  });
  const { sentMessages } = firebase;
  const app = createApp({ ...firebase, getFirebaseAdmin: () => firebase.firebaseApp });

  await withServer(app, async (baseUrl) => {
    const res1 = await fetch(`${baseUrl}/api/notifications/claim`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer token-claimant"
      },
      body: JSON.stringify({ claimId: "c1", notificationType: "NEW_CLAIM" })
    });
    const body1 = await res1.json();
    assert.equal(res1.status, 200);
    assert.equal(body1.sent, true);
    assert.equal(sentMessages.length, 1);
    assert.equal(sentMessages[0].token, "owner-fcm-token");
    assert.equal(sentMessages[0].notification.title, "New Claim Request");
    assert.equal(sentMessages[0].data.notificationType, "NEW_CLAIM");

    const res2 = await fetch(`${baseUrl}/api/notifications/claim`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer token-claimant"
      },
      body: JSON.stringify({ claimId: "c1", notificationType: "NEW_CLAIM" })
    });
    const body2 = await res2.json();
    assert.equal(res2.status, 200);
    assert.equal(body2.sent, false);
    assert.equal(body2.duplicate, true);
    assert.equal(sentMessages.length, 1);
  });
});

test("sends CLAIM_APPROVED and CLAIM_REJECTED to claimant and blocks non-owner", async () => {
  const firebase = createMockFirebase({
    claims: {
      cApproved: { itemId: "item1", claimantId: "claimant-uid", ownerId: "owner-uid", status: "APPROVED" },
      cRejected: { itemId: "item1", claimantId: "claimant-uid", ownerId: "owner-uid", status: "REJECTED" }
    },
    items: {
      item1: { ownerUid: "owner-uid" }
    },
    users: {
      "claimant-uid": { fcmToken: "claimant-fcm-token" }
    }
  });
  const { sentMessages } = firebase;
  const app = createApp({ ...firebase, getFirebaseAdmin: () => firebase.firebaseApp });

  await withServer(app, async (baseUrl) => {
    const strangerRes = await fetch(`${baseUrl}/api/notifications/claim`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer token-stranger"
      },
      body: JSON.stringify({ claimId: "cApproved", notificationType: "CLAIM_APPROVED" })
    });
    assert.equal(strangerRes.status, 403);

    const approvedRes = await fetch(`${baseUrl}/api/notifications/claim`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer token-owner"
      },
      body: JSON.stringify({ claimId: "cApproved", notificationType: "CLAIM_APPROVED" })
    });
    const approvedBody = await approvedRes.json();
    assert.equal(approvedRes.status, 200);
    assert.equal(approvedBody.sent, true);
    assert.equal(sentMessages[0].notification.title, "Claim Approved");

    const rejectedRes = await fetch(`${baseUrl}/api/notifications/claim`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer token-owner"
      },
      body: JSON.stringify({ claimId: "cRejected", notificationType: "CLAIM_REJECTED" })
    });
    const rejectedBody = await rejectedRes.json();
    assert.equal(rejectedRes.status, 200);
    assert.equal(rejectedBody.sent, true);
    assert.equal(sentMessages[1].notification.title, "Claim Update");
  });
});

test("handles missing recipient FCM token safely without crashing", async () => {
  const firebase = createMockFirebase({
    claims: {
      c1: { itemId: "item1", claimantId: "claimant-uid", ownerId: "owner-uid", status: "PENDING" }
    },
    items: {
      item1: { ownerUid: "owner-uid" }
    },
    users: {}
  });
  const { sentMessages } = firebase;
  const app = createApp({ ...firebase, getFirebaseAdmin: () => firebase.firebaseApp });

  await withServer(app, async (baseUrl) => {
    const res = await fetch(`${baseUrl}/api/notifications/claim`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer token-claimant"
      },
      body: JSON.stringify({ claimId: "c1", notificationType: "NEW_CLAIM" })
    });
    const body = await res.json();
    assert.equal(res.status, 200);
    assert.equal(body.sent, false);
    assert.equal(sentMessages.length, 0);
  });
});
