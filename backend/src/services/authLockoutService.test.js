"use strict";

const mockWarn = jest.fn();

jest.mock("../utils/logger", () => ({
  createServiceLogger: jest.fn(() => ({
    warn: mockWarn,
  })),
}));

const {
  MAX_FAILURES,
  LOCKOUT_DURATION_SECONDS,
  FAILURE_WINDOW_SECONDS,
  isAccountLocked,
  recordFailedAttempt,
  clearLockout,
  clearAuthFailures,
  sendLockoutAlert,
  __setRedisClientForTests,
  __resetRedisClientForTests,
} = require("./authLockoutService");

function createRedisMock() {
  const store = new Map();

  return {
    store,
    async ttl(key) {
      const entry = store.get(key);
      if (!entry) return -2;
      const remainingMs = entry.expiresAt - Date.now();
      if (remainingMs <= 0) {
        store.delete(key);
        return -2;
      }
      return Math.ceil(remainingMs / 1000);
    },
    async get(key) {
      const entry = store.get(key);
      if (!entry) return null;
      if (entry.expiresAt && entry.expiresAt <= Date.now()) {
        store.delete(key);
        return null;
      }
      return entry.value;
    },
    async setex(key, ttlSeconds, value) {
      store.set(key, {
        value,
        expiresAt: Date.now() + ttlSeconds * 1000,
      });
    },
    async incr(key) {
      const entry = store.get(key);
      const next = (entry ? Number(entry.value) : 0) + 1;
      store.set(key, {
        value: String(next),
        expiresAt: entry?.expiresAt,
      });
      return next;
    },
    async expire(key, ttlSeconds) {
      const entry = store.get(key);
      if (!entry) return 0;
      entry.expiresAt = Date.now() + ttlSeconds * 1000;
      return 1;
    },
    async del(...keys) {
      let removed = 0;
      keys.forEach((key) => {
        if (store.delete(key)) removed += 1;
      });
      return removed;
    },
  };
}

describe("authLockoutService", () => {
  const publicKey = "GABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZABC";
  let redis;

  beforeEach(() => {
    redis = createRedisMock();
    __setRedisClientForTests(redis);
    mockWarn.mockClear();
  });

  afterEach(() => {
    __resetRedisClientForTests();
    delete process.env.ADMIN_ALERT_EMAIL;
  });

  it("locks an account after 10 failed attempts within 15 minutes", async () => {
    for (let attempt = 1; attempt <= MAX_FAILURES - 1; attempt += 1) {
      const result = await recordFailedAttempt(publicKey);
      expect(result.locked).toBe(false);
      expect(result.attempts).toBe(attempt);
    }

    const lockResult = await recordFailedAttempt(publicKey);
    expect(lockResult.locked).toBe(true);
    expect(lockResult.retryAfter).toBe(LOCKOUT_DURATION_SECONDS);

    const status = await isAccountLocked(publicKey);
    expect(status.locked).toBe(true);
    expect(status.retryAfter).toBeGreaterThan(0);
  });

  it("stores lockout in Redis with lockout:{publicKey} key and TTL", async () => {
    for (let i = 0; i < MAX_FAILURES; i += 1) {
      await recordFailedAttempt(publicKey);
    }

    expect(redis.store.has(`lockout:${publicKey}`)).toBe(true);
    expect(redis.store.has(`auth-failures:${publicKey}`)).toBe(false);

    const ttl = await redis.ttl(`lockout:${publicKey}`);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(LOCKOUT_DURATION_SECONDS);
  });

  it("resets failure counter TTL window on first failure", async () => {
    await recordFailedAttempt(publicKey);
    const entry = redis.store.get(`auth-failures:${publicKey}`);
    expect(entry).toBeTruthy();
    expect(entry.expiresAt).toBeGreaterThan(Date.now());
    expect(entry.expiresAt).toBeLessThanOrEqual(Date.now() + FAILURE_WINDOW_SECONDS * 1000 + 50);
  });

  it("clears lockout and failure counter via clearLockout", async () => {
    for (let i = 0; i < MAX_FAILURES; i += 1) {
      await recordFailedAttempt(publicKey);
    }

    await clearLockout(publicKey);

    const status = await isAccountLocked(publicKey);
    expect(status.locked).toBe(false);
    expect(redis.store.has(`lockout:${publicKey}`)).toBe(false);
    expect(redis.store.has(`auth-failures:${publicKey}`)).toBe(false);
  });

  it("clears only the failure counter on successful auth cleanup", async () => {
    await recordFailedAttempt(publicKey);
    await clearAuthFailures(publicKey);
    expect(redis.store.has(`auth-failures:${publicKey}`)).toBe(false);
  });

  it("logs and optionally emails admins when lockout occurs", async () => {
    const sendEmail = jest.fn().mockResolvedValue(undefined);

    for (let i = 0; i < MAX_FAILURES; i += 1) {
      await recordFailedAttempt(publicKey, { sendEmail });
    }

    expect(mockWarn).toHaveBeenCalledWith(
      expect.objectContaining({
        msg: "Account locked after repeated failed authentication attempts",
        publicKey,
      }),
    );
    expect(sendEmail).not.toHaveBeenCalled();

    process.env.ADMIN_ALERT_EMAIL = "admin@example.com";
    await sendLockoutAlert(publicKey, { sendEmail });
    expect(sendEmail).toHaveBeenCalledWith(
      expect.objectContaining({
        to: "admin@example.com",
        subject: expect.stringContaining("lockout"),
      }),
    );
  });
});
