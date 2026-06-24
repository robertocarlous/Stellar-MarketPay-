"use strict";

const express = require("express");
const request = require("supertest");

const mockWarn = jest.fn();
jest.mock("../utils/logger", () => ({
  createServiceLogger: jest.fn(() => ({
    warn: mockWarn,
  })),
}));

const clientIp = require("../utils/clientIp");
const realGetClientIp = jest.requireActual("../utils/clientIp").getClientIp;
const {
  adminIpAllowlist,
  resetAllowlistCache,
} = require("./adminIpAllowlist");

function buildAdminApp() {
  const app = express();
  app.set("trust proxy", 1);
  app.use("/api/admin", adminIpAllowlist);
  app.get("/api/admin/metrics", (req, res) => {
    res.json({ success: true });
  });
  return app;
}

describe("adminIpAllowlist middleware", () => {
  const originalAllowlist = process.env.ADMIN_IP_ALLOWLIST;
  const originalTrustedProxies = process.env.TRUSTED_PROXY_IPS;
  let getClientIpSpy;

  beforeEach(() => {
    resetAllowlistCache();
    mockWarn.mockClear();
    getClientIpSpy = jest.spyOn(clientIp, "getClientIp");
  });

  afterEach(() => {
    resetAllowlistCache();
    getClientIpSpy.mockRestore();
    if (originalAllowlist === undefined) {
      delete process.env.ADMIN_IP_ALLOWLIST;
    } else {
      process.env.ADMIN_IP_ALLOWLIST = originalAllowlist;
    }
    if (originalTrustedProxies === undefined) {
      delete process.env.TRUSTED_PROXY_IPS;
    } else {
      process.env.TRUSTED_PROXY_IPS = originalTrustedProxies;
    }
  });

  it("allows all admin requests when ADMIN_IP_ALLOWLIST is empty", async () => {
    delete process.env.ADMIN_IP_ALLOWLIST;
    getClientIpSpy.mockReturnValue("203.0.113.10");
    const app = buildAdminApp();

    const res = await request(app).get("/api/admin/metrics");

    expect(res.status).toBe(200);
    expect(mockWarn).not.toHaveBeenCalled();
  });

  it("allows requests from an allowlisted IP", async () => {
    process.env.ADMIN_IP_ALLOWLIST = "203.0.113.10/32";
    getClientIpSpy.mockReturnValue("203.0.113.10");
    const app = buildAdminApp();

    const res = await request(app).get("/api/admin/metrics");

    expect(res.status).toBe(200);
    expect(mockWarn).not.toHaveBeenCalled();
  });

  it("rejects requests outside the allowlist with 403", async () => {
    process.env.ADMIN_IP_ALLOWLIST = "203.0.113.0/24";
    getClientIpSpy.mockReturnValue("198.51.100.20");
    const app = buildAdminApp();

    const res = await request(app).get("/api/admin/metrics");

    expect(res.status).toBe(403);
    expect(res.body.error).toMatch(/not allowed from this IP/i);
    expect(mockWarn).toHaveBeenCalledWith(
      expect.objectContaining({
        msg: "Blocked admin API access attempt — IP not in allowlist",
        clientIp: "198.51.100.20",
        path: "/api/admin/metrics",
        method: "GET",
      }),
    );
  });

  it("uses getClientIp so spoofed X-Forwarded-For is ignored without a trusted proxy", async () => {
    delete process.env.TRUSTED_PROXY_IPS;
    process.env.ADMIN_IP_ALLOWLIST = "203.0.113.10/32";
    getClientIpSpy.mockImplementation(realGetClientIp);

    const app = buildAdminApp();
    const res = await request(app)
      .get("/api/admin/metrics")
      .set("X-Forwarded-For", "203.0.113.10");

    expect(res.status).toBe(403);
    expect(getClientIpSpy).toHaveBeenCalled();
    expect(mockWarn).toHaveBeenCalledWith(
      expect.objectContaining({
        clientIp: expect.not.stringMatching(/^203\.0\.113\.10$/),
      }),
    );
  });

  it("trusts X-Forwarded-For from configured proxy IPs via getClientIp", async () => {
    process.env.TRUSTED_PROXY_IPS = "10.0.0.5";
    process.env.ADMIN_IP_ALLOWLIST = "203.0.113.10/32";
    getClientIpSpy.mockImplementation(realGetClientIp);

    const app = express();
    app.set("trust proxy", 1);
    app.use((req, res, next) => {
      Object.defineProperty(req.socket, "remoteAddress", {
        configurable: true,
        value: "10.0.0.5",
      });
      next();
    });
    app.use("/api/admin", adminIpAllowlist);
    app.get("/api/admin/metrics", (req, res) => {
      res.json({ success: true });
    });

    const res = await request(app)
      .get("/api/admin/metrics")
      .set("X-Forwarded-For", "203.0.113.10");

    expect(res.status).toBe(200);
    expect(mockWarn).not.toHaveBeenCalled();
  });
});
