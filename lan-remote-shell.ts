#!/usr/bin/env bun
// lan-remote-shell.ts — Bidirectional LAN SSH tunnel with auto-discovery
//
// Usage:
//   bun lan-remote-shell.ts              # Host + scan + connect (interactive)
//   bun lan-remote-shell.ts --server     # Host only (advertise on LAN)
//   bun lan-remote-shell.ts --connect    # Connect only (scan + pick peer)
//   bun lan-remote-shell.ts --list       # List discovered peers and exit

import { existsSync, mkdirSync, writeFileSync, readFileSync, chmodSync } from "node:fs";
import { hostname, platform } from "node:os";
import { join } from "node:path";
import {
  SHELL_DIR,
  VERSION,
  type PeerInfo,
  Discovery,
  derivePassword,
  ensureKeyPair,
  enableSshServer,
  autoSetPassword,
  currentUser,
  isWindows,
} from "./lib";

// ─── SSH Connection ─────────────────────────────────────────────────────────

function connectToPeer(peer: PeerInfo, password: string, wsl = false): void {
  const keyPath = join(SHELL_DIR, "id_ed25519");
  const user = currentUser();

  const sshArgs: string[] = [
    "-i", keyPath,
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ServerAliveInterval=30",
    "-o", "ServerAliveCountMax=3",
    "-p", String(peer.sshPort),
  ];

  const remote = `${user}@${peer.ip}`;

  if (wsl && peer.os === "win32") {
    sshArgs.push("-t", remote, "wsl");
  } else if (wsl) {
    sshArgs.push("-t", remote, "bash");
  } else {
    sshArgs.push(remote);
  }

  console.log(`\n[connect] -> ${peer.hostname} (${peer.ip}) ${wsl ? "[WSL]" : ""}`);
  console.log(`[connect] ssh ${sshArgs.join(" ")}\n`);

  const askpassDir = join(SHELL_DIR, "askpass");
  if (!existsSync(askpassDir)) mkdirSync(askpassDir, { recursive: true });

  const askpassPath = isWindows()
    ? join(askpassDir, "askpass.cmd")
    : join(askpassDir, "askpass.sh");

  if (isWindows()) {
    writeFileSync(askpassPath, `@echo off\r\necho ${password}\r\n`);
  } else {
    writeFileSync(askpassPath, `#!/bin/sh\necho '${password}'\n`);
    chmodSync(askpassPath, 0o700);
  }

  const sshProc = Bun.spawnSync(["ssh", ...sshArgs], {
    stdin: "inherit",
    stdout: "inherit",
    stderr: "inherit",
    env: {
      ...process.env,
      SSH_ASKPASS: askpassPath,
      SSH_ASKPASS_REQUIRE: isWindows() ? "force" : "prefer",
    },
  });

  process.exit(sshProc.exitCode);
}

// ─── Interactive Menu ───────────────────────────────────────────────────────

async function waitForPeers(discovery: Discovery, maxWaitMs = 10000): Promise<PeerInfo[]> {
  const start = Date.now();
  while (Date.now() - start < maxWaitMs) {
    discovery.announce();
    await Bun.sleep(1500);
    const peers = discovery.getPeers();
    if (peers.length > 0) return peers;
  }
  return [];
}

async function showPeerMenu(discovery: Discovery, password: string): Promise<void> {
  let peers = discovery.getPeers();

  if (peers.length === 0) {
    console.log("\n[menu] Scanning for peers on LAN...");
    peers = await waitForPeers(discovery, 10000);
  }

  if (peers.length === 0) {
    console.log("[menu] No peers found. Make sure other instances are running.");
    console.log("[menu] Waiting... (new peers appear automatically)\n");
    while (discovery.getPeers().length === 0) {
      discovery.announce();
      await Bun.sleep(2000);
    }
    peers = discovery.getPeers();
  }

  console.log("\n  +------------------------------------------------------------+");
  console.log("  |                   LAN Remote Shell -- Peers                |");
  console.log("  +----+----------------------+-----------------+--------------+");
  peers.forEach((p, i) => {
    const icon = p.os === "darwin" ? "mac" : p.os === "win32" ? "win" : "lnx";
    const age = Math.round((Date.now() - p.lastSeen) / 1000);
    const host = p.hostname.slice(0, 20).padEnd(20);
    const ip = p.ip.padEnd(15);
    const os = p.os.padEnd(8);
    console.log(`  | ${String(i).padStart(2)} | [${icon}] ${host} | ${ip} | ${os} ${String(age).padStart(3)}s |`);
  });
  console.log("  +----+----------------------+-----------------+--------------+");
  console.log("  |  r = refresh   w# = connect with WSL   q = quit           |");
  console.log("  +------------------------------------------------------------+");

  const input = prompt("\n  Select peer: ");
  if (!input || input.toLowerCase() === "q") process.exit(0);
  if (input.toLowerCase() === "r") return showPeerMenu(discovery, password);

  const wsl = input.toLowerCase().startsWith("w");
  const idx = parseInt(wsl ? input.slice(1) : input, 10);

  if (isNaN(idx) || idx < 0 || idx >= peers.length) {
    console.log("  Invalid selection.");
    return showPeerMenu(discovery, password);
  }

  connectToPeer(peers[idx], password, wsl);
}

// ─── Server Mode ────────────────────────────────────────────────────────────

async function serverMode(): Promise<void> {
  const { getLanIp } = await import("./lib");
  const ip = getLanIp();
  const user = currentUser();
  console.log("\n  +------------------------------------------------------------+");
  console.log("  |               LAN Remote Shell -- Server Mode              |");
  console.log("  +------------------+-----------------------------------------+");
  console.log(`  | Hostname         | ${hostname().slice(0, 41).padEnd(41)} |`);
  console.log(`  | IP               | ${ip.padEnd(41)} |`);
  console.log(`  | OS               | ${platform().padEnd(41)} |`);
  console.log(`  | SSH Port         | ${"22".padEnd(41)} |`);
  console.log(`  | Status           | ${"Advertising on LAN...".padEnd(41)} |`);
  console.log("  +------------------+-----------------------------------------+");
  console.log("  | Connect from another machine:                              |");
  const cmd = `  ssh -p 22 ${user}@${ip}`;
  console.log(`  |   ${cmd.padEnd(57)}|`);
  console.log("  +------------------------------------------------------------+");
  console.log("\n  Press Ctrl+C to stop.\n");

  await new Promise<void>(() => {});
}

// ─── Entry ──────────────────────────────────────────────────────────────────

async function main() {
  const args = process.argv.slice(2);
  const serverOnly = args.includes("--server");
  const connectOnly = args.includes("--connect");
  const listOnly = args.includes("--list");

  console.log("\n  +------------------------------------------------------------+");
  console.log(`  |              LAN Remote Shell v${VERSION.padEnd(27)}|`);
  console.log("  +------------------------------------------------------------+\n");

  const keyPath = ensureKeyPair();

  if (!connectOnly) {
    enableSshServer();
  }

  const password = autoSetPassword();

  const pubkey = readFileSync(keyPath + ".pub", "utf-8").trim();
  const discovery = new Discovery(pubkey);
  await discovery.start();

  if (listOnly) {
    console.log("\n[list] Scanning for peers...");
    const peers = await waitForPeers(discovery, 8000);
    if (peers.length === 0) {
      console.log("[list] No peers found.");
    } else {
      console.log(`\nFound ${peers.length} peer(s):\n`);
      for (const p of peers) {
        const age = Math.round((Date.now() - p.lastSeen) / 1000);
        const icon = p.os === "darwin" ? "mac" : p.os === "win32" ? "win" : "lnx";
        console.log(`  [${icon}] ${p.hostname}  ${p.ip}  ${p.os}  (${age}s ago)`);
      }
    }
    discovery.stop();
    process.exit(0);
  }

  if (serverOnly) {
    await serverMode();
    return;
  }

  const { getLanIp } = await import("./lib");
  const ip = getLanIp();
  console.log(`[server] Advertising as ${hostname()} (${ip}) on LAN...`);
  await showPeerMenu(discovery, password);
}

main().catch((e) => {
  console.error("Fatal:", e);
  process.exit(1);
});