"use strict";

const { normalizeIp } = require("./clientIp");

function parseIpv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;

  let value = 0;
  for (const part of parts) {
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = (value << 8) + octet;
  }

  return value >>> 0;
}

function expandIpv6(ip) {
  if (!ip || ip.includes(".")) return null;

  const lower = ip.toLowerCase();
  const parts = lower.split("::");
  if (parts.length > 2) return null;

  const head = parts[0] ? parts[0].split(":").filter(Boolean) : [];
  const tail = parts[1] ? parts[1].split(":").filter(Boolean) : [];
  const missing = 8 - head.length - tail.length;

  if (missing < 0) return null;

  const hextets = [...head, ...Array(missing).fill("0"), ...tail];
  if (hextets.length !== 8) return null;

  for (const hextet of hextets) {
    if (!/^[0-9a-f]{1,4}$/.test(hextet)) return null;
  }

  return hextets.map((hextet) => hextet.padStart(4, "0")).join(":");
}

function parseIpv6ToBigInt(ip) {
  const expanded = expandIpv6(ip);
  if (!expanded) return null;

  let value = 0n;
  for (const hextet of expanded.split(":")) {
    value = (value << 16n) + BigInt(parseInt(hextet, 16));
  }

  return value;
}

function parseAllowlistEntry(entry) {
  const trimmed = entry.trim();
  if (!trimmed) return null;

  const slashIndex = trimmed.indexOf("/");
  const base = slashIndex === -1 ? trimmed : trimmed.slice(0, slashIndex);
  const prefixRaw = slashIndex === -1 ? null : trimmed.slice(slashIndex + 1);
  const normalizedBase = normalizeIp(base);

  if (parseIpv4(normalizedBase) !== null) {
    const prefix = prefixRaw === null ? 32 : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
    return { family: "ipv4", network: normalizedBase, prefix };
  }

  const ipv6Value = parseIpv6ToBigInt(normalizedBase);
  if (ipv6Value !== null) {
    const prefix = prefixRaw === null ? 128 : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
    return { family: "ipv6", network: expandIpv6(normalizedBase), prefix };
  }

  return null;
}

function parseAllowlist(rawValue) {
  return String(rawValue || "")
    .split(",")
    .map(parseAllowlistEntry)
    .filter(Boolean);
}

function isIpv4InEntry(ip, entry) {
  const ipInt = parseIpv4(ip);
  const networkInt = parseIpv4(entry.network);
  if (ipInt === null || networkInt === null) return false;

  if (entry.prefix === 0) return true;
  const mask = entry.prefix === 32 ? 0xffffffff : (~0 << (32 - entry.prefix)) >>> 0;
  return (ipInt & mask) === (networkInt & mask);
}

function isIpv6InEntry(ip, entry) {
  const ipValue = parseIpv6ToBigInt(ip);
  const networkValue = parseIpv6ToBigInt(entry.network);
  if (ipValue === null || networkValue === null) return false;

  if (entry.prefix === 0) return true;
  const mask =
    entry.prefix === 128
      ? (1n << 128n) - 1n
      : ((1n << BigInt(entry.prefix)) - 1n) << BigInt(128 - entry.prefix);
  return (ipValue & mask) === (networkValue & mask);
}

function isIpInAllowlist(ip, allowlist) {
  const normalizedIp = normalizeIp(ip);
  if (!normalizedIp || normalizedIp === "unknown") return false;

  return allowlist.some((entry) =>
    entry.family === "ipv4"
      ? isIpv4InEntry(normalizedIp, entry)
      : isIpv6InEntry(normalizedIp, entry),
  );
}

module.exports = {
  parseAllowlist,
  parseAllowlistEntry,
  isIpInAllowlist,
  parseIpv4,
  expandIpv6,
};
