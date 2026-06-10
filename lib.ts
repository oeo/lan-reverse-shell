import { createHash } from "node:crypto";
import dgram from "node:dgram";
import { existsSync, mkdirSync, writeFileSync, readFileSync, chmodSync } from "node:fs";
import { homedir, hostname, platform, networkInterfaces } from "node:os";
import { join } from "node:path";

// ─── Constants ──────────────────────────────────────────────────────────────

export const DEFAULT_DISCOVERY_PORT = 44888;
export const SALT = "monk-lan-shell-v1";
export const SHELL_DIR = join(homedir(), ".lan-shell");
export const BROADCAST_INTERVAL_MS = 5000;
export const PEER_TIMEOUT_MS = 15000;
export const VERSION = "1.0.0";

// ─── Types ──────────────────────────────────────────────────────────────────

export interface PeerInfo {
  hostname: string;
  ip: string;
  os: string;
  sshPort: number;
  pubkey: string;
  version: string;
  lastSeen: number;
}

export type PeerMsg = PeerInfo & { type: string };

// ─── Utilities ──────────────────────────────────────────────────────────────

export function getLanIp(): string {
  const nets = networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] ?? []) {
      if (net.family === "IPv4" && !net.internal) return net.address;
    }
  }
  return "127.0.0.1";
}

export function getSubnet(ip: string): string {
  const parts = ip.split(".");
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}

export function derivePassword(ip?: string): string {
  const lanIp = ip ?? getLanIp();
  const subnet = getSubnet(lanIp);
  const hash = createHash("sha256").update(`${subnet}:${SALT}`).digest("hex");
  return hash.slice(0, 24).replace(/(.{6})/g, "$1-").slice(0, -1);
}

export function isWindows(): boolean {
  return platform() === "win32";
}

export function isMac(): boolean {
  return platform() === "darwin";
}

export function currentUser(): string {
  if (isWindows()) return process.env.USERNAME ?? "Administrator";
  return process.env.USER ?? "root";
}

export function ensureShellDir(dir: string = SHELL_DIR): string {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  return dir;
}

export function run(
  cmd: string,
  args: string[],
  opts?: { input?: string; silent?: boolean },
): { code: number; stdout: string; stderr: string } {
  try {
    const result = Bun.spawnSync([cmd, ...args], {
      stdin: opts?.input ? new TextEncoder().encode(opts.input) : "inherit",
      stdout: opts?.silent ? "pipe" : "inherit",
      stderr: opts?.silent ? "pipe" : "inherit",
      env: { ...process.env },
    });
    return {
      code: result.exitCode,
      stdout: result.stdout?.toString() ?? "",
      stderr: result.stderr?.toString() ?? "",
    };
  } catch (e) {
    return { code: 1, stdout: "", stderr: String(e) };
  }
}

// ─── SSH Key Management ─────────────────────────────────────────────────────

export function ensureKeyPair(dir: string = SHELL_DIR): string {
  ensureShellDir(dir);
  const keyPath = join(dir, "id_ed25519");
  if (existsSync(keyPath)) return keyPath;

  console.log("[key] Generating Ed25519 keypair...");
  run("ssh-keygen", [
    "-t", "ed25519",
    "-f", keyPath,
    "-N", "",
    "-C", `lan-shell@${hostname()}`,
  ]);

  return keyPath;
}

// ─── SSH Server Setup ─────────────────────────────────────────────────────

export function getAuthorizedKeysPath(): string {
  if (isWindows()) return "C:\\ProgramData\\ssh\\administrators_authorized_keys";
  return join(homedir(), ".ssh", "authorized_keys");
}

export function installPublicKey(pubkeyPath: string): void {
  const pubKey = readFileSync(pubkeyPath, "utf-8").trim();
  const authPath = getAuthorizedKeysPath();
  const existing = existsSync(authPath) ? readFileSync(authPath, "utf-8") : "";

  if (existing.includes(pubKey)) return;

  if (isWindows()) {
    writeFileSync(authPath, existing.trimEnd() + "\n" + pubKey + "\n");
    run("icacls", [authPath, "/inheritance:r", "/grant", "Administrators:F", "/grant", "SYSTEM:F"], {
      silent: true,
    });
  } else {
    const sshDir = join(homedir(), ".ssh");
    if (!existsSync(sshDir)) mkdirSync(sshDir, { mode: 0o700 });
    writeFileSync(authPath, existing.trimEnd() + "\n" + pubKey + "\n");
    chmodSync(authPath, 0o600);
  }
  console.log("[ssh] Public key installed in authorized_keys");
}

export function enableSshServer(dir: string = SHELL_DIR): void {
  if (isMac()) {
    console.log("[ssh] Enabling Remote Login (SSH server)...");
    run("sudo", ["systemsetup", "-setremotelogin", "on"], { silent: true });
    installPublicKey(join(dir, "id_ed25519.pub"));
    return;
  }

  if (isWindows()) {
    console.log("[ssh] Enabling OpenSSH Server...");
    run("powershell", ["-Command", "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0"], {
      silent: true,
    });
    run("powershell", ["-Command", "Start-Service sshd; Set-Service -Name sshd -StartupType Automatic"], {
      silent: true,
    });
    installPublicKey(join(dir, "id_ed25519.pub"));

    const sshdConfig = "C:\\ProgramData\\ssh\\sshd_config";
    if (existsSync(sshdConfig)) {
      let cfg = readFileSync(sshdConfig, "utf-8");
      cfg = cfg.replace(/^#?\s*PubkeyAuthentication\s.*$/gm, "PubkeyAuthentication yes");
      cfg = cfg.replace(/^#?\s*PasswordAuthentication\s.*$/gm, "PasswordAuthentication yes");
      writeFileSync(sshdConfig, cfg);
      run("powershell", ["-Command", "Restart-Service sshd"], { silent: true });
    }
  }
}

// ─── Password Auto-Config ───────────────────────────────────────────────────

export function autoSetPassword(): string {
  const pw = derivePassword();
  const user = currentUser();

  if (isMac()) {
    console.log(`[auth] Auto-configuring password for ${user}...`);
    const r = run("sudo", ["dscl", ".", "-passwd", `/Users/${user}`, pw]);
    if (r.code !== 0) {
      console.warn("[auth] Could not auto-set password (sudo may have failed).");
    } else {
      console.log("[auth] Password configured.");
    }
  } else if (isWindows()) {
    console.log(`[auth] Auto-configuring password for ${user}...`);
    const r = run("net", ["user", user, pw]);
    if (r.code !== 0) {
      console.warn("[auth] Could not auto-set password (run as Administrator).");
    } else {
      console.log("[auth] Password configured.");
    }
  }

  return pw;
}

// ─── UDP Discovery ──────────────────────────────────────────────────────────

export class Discovery {
  private socket: dgram.Socket | null = null;
  private peers: Map<string, PeerInfo> = new Map();
  private myInfo: PeerInfo;
  private port: number;
  private broadcastTimer: ReturnType<typeof setInterval> | null = null;
  private pruneTimer: ReturnType<typeof setInterval> | null = null;

  constructor(pubkey: string, port: number = DEFAULT_DISCOVERY_PORT, identity?: string) {
    this.port = port;
    this.myInfo = {
      hostname: hostname(),
      ip: identity ?? getLanIp(),
      os: platform(),
      sshPort: 22,
      pubkey,
      version: VERSION,
      lastSeen: Date.now(),
    };
  }

  start(): Promise<void> {
    return new Promise((resolve, reject) => {
      this.socket = dgram.createSocket({ type: "udp4", reuseAddr: true });

      this.socket.on("message", (msg) => {
        try {
          const data: PeerMsg = JSON.parse(msg.toString());
          if (data.type === "discover" && data.ip !== this.myInfo.ip) {
            this.peers.set(data.ip, { ...data, lastSeen: Date.now() });
          }
        } catch {
          // ignore malformed packets
        }
      });

      this.socket.on("error", (err) => {
        console.error("[discovery] Socket error:", err.message);
        reject(err);
      });

      this.socket.bind(this.port, () => {
        this.socket!.setBroadcast(true);
        this.startBroadcast();
        this.startPrune();
        resolve();
      });
    });
  }

  private startBroadcast(): void {
    const msg = Buffer.from(JSON.stringify({ ...this.myInfo, type: "discover" }));
    this.broadcastTimer = setInterval(() => {
      if (!this.socket) return;
      const nets = networkInterfaces();
      for (const name of Object.keys(nets)) {
        for (const net of nets[name] ?? []) {
          if (net.family === "IPv4" && !net.internal) {
            const parts = net.address.split(".");
            const bcast = `${parts[0]}.${parts[1]}.${parts[2]}.255`;
            this.socket.send(msg, this.port, bcast, () => {});
          }
        }
      }
    }, BROADCAST_INTERVAL_MS);
  }

  private startPrune(): void {
    this.pruneTimer = setInterval(() => {
      const now = Date.now();
      for (const [key, peer] of this.peers) {
        if (now - peer.lastSeen > PEER_TIMEOUT_MS) this.peers.delete(key);
      }
    }, 5000);
  }

  announce(): void {
    if (!this.socket) return;
    const msg = Buffer.from(JSON.stringify({ ...this.myInfo, type: "discover" }));
    const nets = networkInterfaces();
    for (const name of Object.keys(nets)) {
      for (const net of nets[name] ?? []) {
        if (net.family === "IPv4" && !net.internal) {
          const parts = net.address.split(".");
          const bcast = `${parts[0]}.${parts[1]}.${parts[2]}.255`;
          this.socket.send(msg, this.port, bcast, () => {});
        }
      }
    }
  }

  getPeers(): PeerInfo[] {
    return Array.from(this.peers.values());
  }

  getMyInfo(): PeerInfo {
    return { ...this.myInfo };
  }

  stop(): void {
    if (this.broadcastTimer) clearInterval(this.broadcastTimer);
    if (this.pruneTimer) clearInterval(this.pruneTimer);
    this.broadcastTimer = null;
    this.pruneTimer = null;
    this.socket?.close();
    this.socket = null;
  }
}