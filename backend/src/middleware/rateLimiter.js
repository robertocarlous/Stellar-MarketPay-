"use strict";

const rateLimit = require("express-rate-limit");
const { getClientIp } = require("../utils/clientIp");

/**
 * Factory function to create reusable rate limiters
 */
const createRateLimiter = (maxRequests, windowMinutes) => {
  return rateLimit({
    windowMs: windowMinutes * 60 * 1000,
    max: maxRequests,
    standardHeaders: true,
    legacyHeaders: true,
    keyGenerator: (req) => getClientIp(req),
    handler: (req, res) => {
      setRetryAfter(res, windowMinutes * 60);
      return res.status(429).json({
        message: "Too many requests — please wait before trying again",
      });
    },
  });
};

function setRetryAfter(res, seconds) {
  res.set("Retry-After", String(Math.max(1, Math.ceil(seconds))));
}

module.exports = { createRateLimiter, setRetryAfter };
