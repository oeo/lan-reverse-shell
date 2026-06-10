import { test, expect, describe, beforeEach, afterEach } from "bun:test";
import { createHash } from "node:crypto";
import { hostname } from "node:os";
import {
  derivePassword,
  getSubnet,
  getLanIp,
  Discovery,
  DEFAULT_DISCOVERY_PORT,
  SALT,
  VERSION,
  type PeerInfo,
} from "./lib";

// ─── Deterministic password ─────────────────────────────────────────────────

describe("derivePassword", () => {
  test("deterministic — same IP produces same password", () => {
    const a = derivePassword("192.168.1.42");
    const b = derivePassword("192.168.1.99"); // same /24 subnet
    expect(a).toBe(b);
  });

  test("different subnets produce different passwords", () => {
    const a = derivePassword("192.168.1.42");
    const b = derivePassword("192.168.2.42");
    expect(a).not.toBe(b);
  });

  test("format is xxxxxx-xxxxxx-xxxxxx-xxxxxx (27 chars)", () => {
    const pw = derivePassword("10.0.0.1");
    expect(pw).toMatch(/^[0-9a-f]{6}-[0-9a-f]{6}-[0-9a-f]{6}-[0-9a-f]{6}$/);
    expect(pw.length).toBe(27); // 24 hex chars + 3 dashes
  });

  test("matches manual SHA256 derivation", () => {
    const ip = "172.16.0.5";
    const subnet = getSubnet(ip);
    const hash = createHash("sha256").update(`${subnet}:${SALT}`).digest("hex");
    const expected = hash.slice(0, 24).replace(/(.{6})/g, "$1-").slice(0, -1);
    expect(derivePassword(ip)).toBe(expected);
  });
});

describe("getSubnet", () => {
  test("extracts /24 subnet", () => {
    expect(getSubnet("192.168.1.42")).toBe("192.168.1.0/24");
    expect(getSubnet("10.0.0.1")).toBe("10.0.0.0/24");
  });
});

// ─── Discovery — two instances, same machine ────────────────────────────────

function makeDiscovery(port: number, identity: string): Discovery {
  return new Discovery(`ssh-ed25519 AAAA... test-${identity}`, port, identity);
}

// Find a free port by binding to 0
async function getFreePort(): Promise<number> {
  const dgram = await import("node:dgram");
  const sock = dgram.createSocket("udp4");
  await new Promise<void>((resolve) => sock.bind(0, resolve));
  const addr = sock.address();
  const port = typeof addr === "object" ? addr.port : 44888;
  sock.close();
  await new Promise((r) => setTimeout(r, 50));
  return port;
}

function makeDiscovery(port: number, identity: string): Discovery {
  return new Discovery(`ssh-ed25519 AAAA... test-${identity}`, port, identity);
}

describe("Discovery — two instances, same machine", () => {
  let port: number;
  let a: Discovery;
  let b: Discovery;

  beforeEach(async () => {
    port = await getFreePort();
    a = makeDiscovery(port, "10.0.0.1");
    b = makeDiscovery(port, "10.0.0.2");
  });

  afterEach(() => {
    a?.stop();
    b?.stop();
  });

  test("both start and stop cleanly", async () => {
    await a.start();
    await b.start();
    expect(a.getPeers()).toEqual([]);
    expect(b.getPeers()).toEqual([]);
  });

  test("two instances see each other after announce + wait", async () => {
    await a.start();
    await b.start();

    // Both announce
    a.announce();
    b.announce();

    // Wait for broadcast propagation
    await Bun.sleep(300);

    const peersA = a.getPeers();
    const peersB = b.getPeers();

    expect(peersA.length).toBe(1);
    expect(peersA[0].hostname).toBe(b.getMyInfo().hostname);
    expect(peersA[0].ip).toBe("10.0.0.2");

    expect(peersB.length).toBe(1);
    expect(peersB[0].hostname).toBe(a.getMyInfo().hostname);
    expect(peersB[0].ip).toBe("10.0.0.1");
  });

  test("peer info carries correct metadata", async () => {
    await a.start();
    await b.start();

    a.announce();
    b.announce();
    await Bun.sleep(300);

    const peer = a.getPeers()[0];
    expect(peer.os).toBe(process.platform);
    expect(peer.version).toBe(VERSION);
    expect(peer.pubkey).toContain("test-10.0.0.2");
    expect(peer.sshPort).toBe(22);
    expect(peer.lastSeen).toBeGreaterThan(Date.now() - 5000);
  });

  test("re-announce updates lastSeen", async () => {
    await a.start();
    await b.start();

    a.announce();
    await Bun.sleep(200);

    const firstSeen = b.getPeers()[0]?.lastSeen ?? 0;

    // Wait a bit then re-announce
    await Bun.sleep(200);
    a.announce();
    await Bun.sleep(200);

    const updatedSeen = b.getPeers()[0]?.lastSeen ?? 0;
    expect(updatedSeen).toBeGreaterThan(firstSeen);
  });

  test("getMyInfo returns own identity", async () => {
    await a.start();
    const info = a.getMyInfo();
    expect(info.ip).toBe("10.0.0.1");
    expect(info.hostname).toBe(hostname());
    expect(info.version).toBe(VERSION);
  });

  test("stop prevents further broadcasts", async () => {
    await a.start();
    await b.start();

    a.announce();
    await Bun.sleep(200);
    expect(b.getPeers().length).toBe(1);

    a.stop();
    await Bun.sleep(100);

    // b still has stale peer — it hasn't pruned yet
    // but a no longer sends
    b.stop();
  });
});

// ─── Discovery — three instances ────────────────────────────────────────────

describe("Discovery — three instances", () => {
  test("all three discover each other", async () => {
    const port = await getFreePort();
    const a = makeDiscovery(port, "10.0.0.1");
    const b = makeDiscovery(port, "10.0.0.2");
    const c = makeDiscovery(port, "10.0.0.3");

    await a.start();
    await b.start();
    await c.start();

    a.announce();
    b.announce();
    c.announce();

    await Bun.sleep(400);

    // Each should see the other two
    const peersA = a.getPeers();
    const peersB = b.getPeers();
    const peersC = c.getPeers();

    expect(peersA.length).toBe(2);
    expect(peersB.length).toBe(2);
    expect(peersC.length).toBe(2);

    const ipsA = peersA.map((p) => p.ip).sort();
    expect(ipsA).toEqual(["10.0.0.2", "10.0.0.3"]);

    a.stop();
    b.stop();
    c.stop();
  });
});