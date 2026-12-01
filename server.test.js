const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { createApp } = require("./server");
const { parseCliArgs, updateAdminPrivilege } = require("./set-admin");

function createMockFirebase(seedData = {}) {
  const store = {
    claims: { ...(seedData.claims || {}) },
    items: { ...(seedData.items || {}) },
    users: { ...(seedData.users || {}) },
    notification_events: { ...(seedData.notification_events || {}) }
  };
  const authUsers = {
    "admin-uid": {
      uid: "admin-uid",
      email: "admin@campus.edu",
      disabled: false,
      customClaims: { admin: true },
      metadata: { creationTime: "2026-01-01", lastSignInTime: "2026-12-01" }
    },
    "other-admin-uid": {
      uid: "other-admin-uid",
      email: "admin2@campus.edu",
      disabled: false,
      customClaims: { admin: true },
      metadata: { creationTime: "2026-01-02", lastSignInTime: "2026-12-01" }
    },
    "student-uid": {
      uid: "student-uid",
      email: "student@campus.edu",
      disabled: false,
      customClaims: {},
      metadata: { creationTime: "2026-01-03", lastSignInTime: "2026-12-01" }
    },
    ...(seedData.authUsers || {})
  };
  const revokedTokens = [];
  const sentMessages = [];

  const toSnapshot = (entries) => {
    const docs = entries.map(([id, data]) => ({
      id,
      exists: true,
      data: () => data
    }));
    return {
      docs,
      forEach(cb) {
        docs.forEach(cb);
      }
    };
  };

  const firestore = () => ({
    collection(name) {
      if (!store[name]) store[name] = {};
      return {
        async get() {
          return toSnapshot(Object.entries(store[name]));
        },
        where(field, op, value) {
          return {
            async get() {
              const matched = Object.entries(store[name]).filter(([, data]) => {
                if (op === "==") return data?.[field] === value;
                return false;
              });
              return toSnapshot(matched);
            }
          };
        },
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
    store,
    authUsers,
    revokedTokens,
    sentMessages,
    firebaseApp: {},
    getAuth: () => ({
      async verifyIdToken(token, checkRevoked) {
        if (token === "token-claimant") return { uid: "claimant-uid" };
        if (token === "token-owner") return { uid: "owner-uid" };
        if (token === "token-stranger") return { uid: "stranger-uid" };
        if (token === "token-student") {
          if (checkRevoked && revokedTokens.includes("student-uid")) {
            throw new Error("Token revoked");
          }
          return { uid: "student-uid", email: "student@campus.edu" };
        }
        if (token === "token-admin") {
          return { uid: "admin-uid", email: "admin@campus.edu", admin: true };
        }
        throw new Error("Invalid token");
      },
      async listUsers() {
        return { users: Object.values(authUsers), pageToken: undefined };
      },
      async getUser(uid) {
        const user = authUsers[uid];
        if (!user) {
          const err = new Error("User not found");
          err.code = "auth/user-not-found";
          throw err;
        }
        return user;
      },
      async getUserByEmail(email) {
        const user = Object.values(authUsers).find((u) => u.email === email);
        if (!user) {
          const err = new Error("User not found");
          err.code = "auth/user-not-found";
          throw err;
        }
        return user;
      },
      async setCustomUserClaims(uid, claims) {
        authUsers[uid].customClaims = claims ? { ...claims } : {};
      },
      async updateUser(uid, updates) {
        authUsers[uid] = { ...authUsers[uid], ...updates };
        return authUsers[uid];
      },
      async revokeRefreshTokens(uid) {
        revokedTokens.push(uid);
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

test("blocks ordinary student accounts from all admin endpoints with 403", async () => {
  const firebase = createMockFirebase();
  const app = createApp({ ...firebase, getFirebaseAdmin: () => firebase.firebaseApp });

  await withServer(app, async (baseUrl) => {
    const endpoints = [
      { method: "GET", path: "/api/admin/overview" },
      { method: "GET", path: "/api/admin/items" },
      { method: "DELETE", path: "/api/admin/items/item1" },
      { method: "GET", path: "/api/admin/claims" },
      { method: "POST", path: "/api/admin/claims/c1/reject" },
      { method: "DELETE", path: "/api/admin/claims/c1" },
      { method: "GET", path: "/api/admin/users" },
      { method: "POST", path: "/api/admin/users/student-uid/status", body: { disabled: true } }
    ];

    for (const ep of endpoints) {
      const res = await fetch(`${baseUrl}${ep.path}`, {
        method: ep.method,
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer token-student"
        },
        body: ep.body ? JSON.stringify(ep.body) : undefined
      });
      assert.equal(res.status, 403, `Expected 403 for student on ${ep.method} ${ep.path}`);
    }
  });
});

test("admin overview, item deletion, claim moderation, and user disable/enable work securely", async () => {
  const firebase = createMockFirebase({
    items: {
      i1: { id: "i1", title: "Phone", type: "LOST", status: "ACTIVE", date: "2026-12-01", updatedAt: 100 },
      i2: { id: "i2", title: "Keys", type: "FOUND", status: "ACTIVE", date: "2026-12-01", updatedAt: 200 },
      i3: { id: "i3", title: "Bag", type: "FOUND", status: "RECOVERED", date: "2026-11-30", updatedAt: 50 }
    },
    claims: {
      c1: { id: "c1", itemId: "i2", itemTitle: "Keys", claimantId: "student-uid", status: "PENDING", submittedAt: 200 },
      c2: { id: "c2", itemId: "i3", itemTitle: "Bag", claimantId: "student-uid", status: "APPROVED", submittedAt: 100 }
    }
  });
  const app = createApp({ ...firebase, getFirebaseAdmin: () => firebase.firebaseApp });

  await withServer(app, async (baseUrl) => {
    const authHeaders = {
      "Content-Type": "application/json",
      Authorization: "Bearer token-admin"
    };

    const overviewRes = await fetch(`${baseUrl}/api/admin/overview`, { headers: authHeaders });
    const overview = await overviewRes.json();
    assert.equal(overviewRes.status, 200);
    assert.equal(overview.totalUsers, 3);
    assert.equal(overview.totalLostItems, 1);
    assert.equal(overview.totalFoundItems, 2);
    assert.equal(overview.recoveredItems, 1);
    assert.equal(overview.pendingClaims, 1);

    const rejectRes = await fetch(`${baseUrl}/api/admin/claims/c1/reject`, {
      method: "POST",
      headers: authHeaders
    });
    assert.equal(rejectRes.status, 200);
    assert.equal(firebase.store.claims.c1.status, "REJECTED");

    const delItemRes = await fetch(`${baseUrl}/api/admin/items/i2`, {
      method: "DELETE",
      headers: authHeaders
    });
    const delItemBody = await delItemRes.json();
    assert.equal(delItemRes.status, 200);
    assert.equal(delItemBody.deleted, true);
    assert.equal(delItemBody.deletedClaimsCount, 1);
    assert.equal(firebase.store.items.i2, undefined);
    assert.equal(firebase.store.claims.c1, undefined);

    const selfDisable = await fetch(`${baseUrl}/api/admin/users/admin-uid/status`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ disabled: true })
    });
    assert.equal(selfDisable.status, 400);

    const otherAdminDisable = await fetch(`${baseUrl}/api/admin/users/other-admin-uid/status`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ disabled: true })
    });
    assert.equal(otherAdminDisable.status, 403);

    const disableStudent = await fetch(`${baseUrl}/api/admin/users/student-uid/status`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ disabled: true })
    });
    assert.equal(disableStudent.status, 200);
    assert.equal(firebase.authUsers["student-uid"].disabled, true);
    assert.equal(firebase.store.users["student-uid"].isDisabled, true);
    assert.ok(firebase.revokedTokens.includes("student-uid"));

    const revokedCallerRes = await fetch(`${baseUrl}/api/notifications/claim`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer token-student"
      },
      body: JSON.stringify({ claimId: "c2", notificationType: "NEW_CLAIM" })
    });
    assert.equal(revokedCallerRes.status, 401);

    const enableStudent = await fetch(`${baseUrl}/api/admin/users/student-uid/status`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ disabled: false })
    });
    assert.equal(enableStudent.status, 200);
    assert.equal(firebase.authUsers["student-uid"].disabled, false);
    assert.equal(firebase.store.users["student-uid"].isDisabled, false);
  });
});

test("set-admin helper grants and revokes admin custom claims safely", async () => {
  const firebase = createMockFirebase();
  const parsedGrant = parseCliArgs(["--email", "student@campus.edu"]);
  assert.deepEqual(parsedGrant, { email: "student@campus.edu", uid: null, revoke: false });

  const granted = await updateAdminPrivilege({
    email: "student@campus.edu",
    revoke: false,
    deps: firebase
  });
  assert.equal(granted.admin, true);
  assert.equal(firebase.authUsers["student-uid"].customClaims.admin, true);
  assert.equal(firebase.store.users["student-uid"].role, "admin");

  const revoked = await updateAdminPrivilege({
    uid: "student-uid",
    revoke: true,
    deps: firebase
  });
  assert.equal(revoked.admin, false);
  assert.equal(firebase.authUsers["student-uid"].customClaims.admin, undefined);
  assert.equal(firebase.store.users["student-uid"].role, "student");
  assert.ok(firebase.revokedTokens.includes("student-uid"));
});
