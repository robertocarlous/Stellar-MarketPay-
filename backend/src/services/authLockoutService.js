"use strict";

const Redis = require("ioredis");
const { Transaction } = require("@stellar/stellar-sdk");
const { createServiceLogger } = require("../utils/logger");

const logger = createServiceLogger("auth-lockout");

const LOCKOUT_KEY_PREFIX = "lockout:";
const FAILURES_KEY_PREFIX = "auth-failures:";
const MAX_FAILURES = 10;
const FAILURE_WINDOW_SECONDS = 15 * 60;
const LOCKOUT_DURATION_SECONDS = 30 * 60;

const REDIS_URL = process.env.REDIS_URL || "redis://localhost:6379";

let client = null;
let testClient = null;

function lockoutKey(publicKey) {
  return `${LOCKOUT_KEY_PREFIX}${publicKey}`;
}

function failuresKey(publicKey) {
  return `${FAILURES_KEY_PREFIX}${publicKey}`;
}

function getClient() {
  if (testClient) return testClient;
  if (client) return client;
  try {
    client = new Redis(REDIS_URL, {
      lazyConnect: true,
      enableOfflineQueue: false,
      maxRetriesPerRequest: 1,
      connectTimeout: 2000,
    });
    client.on("error", (err) => {
      logger.warn({ msg: "Redis error in auth lockout service", error: err.message });
    });
  } catch (err) {
    logger.warn({ msg: "Failed to create Redis client for auth lockout", error: err.message });
    client = null;
  }
  return client;
}

function isValidPublicKey(value) {
  return typeof value === "string" && /^G[A-Z0-9]{55}$/.test(value);
}

function extractAccountFromTransaction(transactionXdr, networkPassphrase) {
  if (!transactionXdr || typeof transactionXdr !== "string") return null;
  try {
    const tx = new Transaction(transactionXdr, networkPassphrase);
    return isValidPublicKey(tx.source) ? tx.source : null;
  } catch {
    return null;
  }
}

async function isAccountLocked(publicKey) {
  if (!isValidPublicKey(publicKey)) {
    return { locked: false, retryAfter: 0 };
  }

  const redis = getClient();
  if (!redis) return { locked: false, retryAfter: 0 };

  try {
    const ttl = await redis.ttl(lockoutKey(publicKey));
    if (ttl > 0) {
      return { locked: true, retryAfter: ttl };
    }
    return { locked: false, retryAfter: 0 };
  } catch (err) {
    logger.warn({ msg: "Failed to read auth lockout state", publicKey, error: err.message });
    return { locked: false, retryAfter: 0 };
  }
}

async function clearLockout(publicKey) {
  if (!isValidPublicKey(publicKey)) return false;

  const redis = getClient();
  if (!redis) return false;

  try {
    await redis.del(lockoutKey(publicKey), failuresKey(publicKey));
    return true;
  } catch (err) {
    logger.warn({ msg: "Failed to clear auth lockout", publicKey, error: err.message });
    return false;
  }
}

async function clearAuthFailures(publicKey) {
  if (!isValidPublicKey(publicKey)) return;

  const redis = getClient();
  if (!redis) return;

  try {
    await redis.del(failuresKey(publicKey));
  } catch (err) {
    logger.warn({ msg: "Failed to clear auth failure counter", publicKey, error: err.message });
  }
}

async function sendLockoutAlert(publicKey, { sendEmail } = {}) {
  logger.warn({
    msg: "Account locked after repeated failed authentication attempts",
    publicKey,
    maxFailures: MAX_FAILURES,
    lockoutMinutes: LOCKOUT_DURATION_SECONDS / 60,
  });

  const adminEmail = process.env.ADMIN_ALERT_EMAIL;
  if (!adminEmail || typeof sendEmail !== "function") return;

  try {
    await sendEmail({
      to: adminEmail,
      subject: "[Stellar MarketPay] Account authentication lockout",
      text:
        `Account ${publicKey} was locked for ${LOCKOUT_DURATION_SECONDS / 60} minutes ` +
        `after ${MAX_FAILURES} failed authentication attempts within ${FAILURE_WINDOW_SECONDS / 60} minutes.`,
    });
  } catch (err) {
    logger.warn({ msg: "Failed to send auth lockout alert email", publicKey, error: err.message });
  }
}

async function recordFailedAttempt(publicKey, options = {}) {
  if (!isValidPublicKey(publicKey)) {
    return { locked: false, attempts: 0, retryAfter: 0 };
  }

  const redis = getClient();
  if (!redis) return { locked: false, attempts: 0, retryAfter: 0 };

  try {
    const failKey = failuresKey(publicKey);
    const attempts = await redis.incr(failKey);
    if (attempts === 1) {
      await redis.expire(failKey, FAILURE_WINDOW_SECONDS);
    }

    if (attempts >= MAX_FAILURES) {
      await redis.setex(lockoutKey(publicKey), LOCKOUT_DURATION_SECONDS, "1");
      await redis.del(failKey);
      await sendLockoutAlert(publicKey, options);
      return {
        locked: true,
        attempts,
        retryAfter: LOCKOUT_DURATION_SECONDS,
      };
    }

    return { locked: false, attempts, retryAfter: 0 };
  } catch (err) {
    logger.warn({ msg: "Failed to record auth failure", publicKey, error: err.message });
    return { locked: false, attempts: 0, retryAfter: 0 };
  }
}

function __setRedisClientForTests(redisClient) {
  testClient = redisClient;
}

function __resetRedisClientForTests() {
  testClient = null;
}

module.exports = {
  MAX_FAILURES,
  FAILURE_WINDOW_SECONDS,
  LOCKOUT_DURATION_SECONDS,
  extractAccountFromTransaction,
  isAccountLocked,
  recordFailedAttempt,
  clearLockout,
  clearAuthFailures,
  sendLockoutAlert,
  __setRedisClientForTests,
  __resetRedisClientForTests,
};
