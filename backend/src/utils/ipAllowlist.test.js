"use strict";

const { parseAllowlist, isIpInAllowlist } = require("./ipAllowlist");

describe("ipAllowlist", () => {
  it("parses comma-separated IPv4 CIDR entries", () => {
    const allowlist = parseAllowlist("10.0.0.0/8, 192.168.1.0/24, 203.0.113.5");
    expect(allowlist).toHaveLength(3);
    expect(allowlist[0]).toEqual({ family: "ipv4", network: "10.0.0.0", prefix: 8 });
    expect(allowlist[2]).toEqual({ family: "ipv4", network: "203.0.113.5", prefix: 32 });
  });

  it("matches exact IPv4 addresses and CIDR ranges", () => {
    const allowlist = parseAllowlist("192.168.1.0/24,203.0.113.10");

    expect(isIpInAllowlist("192.168.1.42", allowlist)).toBe(true);
    expect(isIpInAllowlist("192.168.2.1", allowlist)).toBe(false);
    expect(isIpInAllowlist("203.0.113.10", allowlist)).toBe(true);
    expect(isIpInAllowlist("203.0.113.11", allowlist)).toBe(false);
  });

  it("matches IPv6 addresses", () => {
    const allowlist = parseAllowlist("2001:db8::/32");

    expect(isIpInAllowlist("2001:db8:abcd::1", allowlist)).toBe(true);
    expect(isIpInAllowlist("2001:db9::1", allowlist)).toBe(false);
  });

  it("returns false for unknown or empty IPs", () => {
    const allowlist = parseAllowlist("10.0.0.0/8");
    expect(isIpInAllowlist("unknown", allowlist)).toBe(false);
    expect(isIpInAllowlist("", allowlist)).toBe(false);
  });
});
