"use strict";

const clientIp = require("../utils/clientIp");
const { parseAllowlist, isIpInAllowlist } = require("../utils/ipAllowlist");
const { createServiceLogger } = require("../utils/logger");

const logger = createServiceLogger("admin-ip-allowlist");

let cachedAllowlist = null;
let cachedEnvValue;

function getAllowlist() {
  const envValue = process.env.ADMIN_IP_ALLOWLIST || "";
  if (cachedEnvValue === envValue) return cachedAllowlist;
  cachedEnvValue = envValue;
  cachedAllowlist = parseAllowlist(envValue);
  return cachedAllowlist;
}

function resetAllowlistCache() {
  cachedAllowlist = null;
  cachedEnvValue = undefined;
}

function adminIpAllowlist(req, res, next) {
  const allowlist = getAllowlist();
  if (!allowlist.length) return next();

  const clientIpValue = clientIp.getClientIp(req);
  if (isIpInAllowlist(clientIpValue, allowlist)) return next();

  logger.warn({
    msg: "Blocked admin API access attempt — IP not in allowlist",
    clientIp: clientIpValue,
    path: req.originalUrl || req.path,
    method: req.method,
    userAgent: req.get("User-Agent"),
  });

  return res.status(403).json({
    error: "Forbidden: Admin access not allowed from this IP address",
  });
}

module.exports = { adminIpAllowlist, getAllowlist, resetAllowlistCache };
