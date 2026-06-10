# lan-remote-shell

Single-file bidirectional LAN SSH shell with auto-discovery. Run on any Mac, Windows, or Linux machine to get instant remote terminal access to any other machine on the same network — including WSL.

## Quick Start

```bash
# 1. Run on both machines (Mac needs sudo for SSH server + password setup)
sudo bun lan-remote-shell.ts        # macOS
bun lan-remote-shell.ts             # Windows (run as Administrator)
bun lan-remote-shell.ts             # Linux

# 2. Pick a peer from the menu, get a full terminal
```

No configuration. No keys to manage. No passwords to type.

## How It Works

1. Enables the OS-native SSH server (OpenSSH on Windows/macOS/Linux)
2. Auto-generates an Ed25519 keypair in `~/.lan-shell/`
3. Derives a shared password from your LAN subnet — both machines on the same /24 automatically agree on the same credentials
4. Broadcasts presence via UDP on port 44888 every 5 seconds
5. Connects via SSH with key auth (password fallback via `SSH_ASKPASS`)

## Usage

```bash
# Interactive mode — host + scan + connect (default)
bun lan-remote-shell.ts

# Host only — advertise on LAN, wait for incoming connections
bun lan-remote-shell.ts --server

# Connect only — scan for peers and connect, don't host
bun lan-remote-shell.ts --connect

# List — show discovered peers and exit
bun lan-remote-shell.ts --list
```

### Interactive Menu

```
  +------------------------------------------------------------+
  |                   LAN Remote Shell -- Peers                |
  +----+----------------------+-----------------+--------------+
  |  0 | [mac] taky-macbook   | 192.168.1.42    | darwin     2s |
  |  1 | [win] DESKTOP-ABC    | 192.168.1.55    | win32      3s |
  +----+----------------------+-----------------+--------------+
  |  r = refresh   w# = connect with WSL   q = quit           |
  +------------------------------------------------------------+

  Select peer: 0      # full terminal
  Select peer: w1     # jump straight into WSL
```

### Direct SSH

Once the script is running in `--server` mode, you can also connect directly:

```bash
ssh -p 22 youruser@192.168.1.55
```

### WSL Access from macOS

Select a Windows peer with `w` prefix (e.g. `w1`) to drop straight into WSL instead of PowerShell.

From an active PowerShell session, just type `wsl`.

## Requirements

- **Bun** (https://bun.sh)
- **OpenSSH** — built-in on macOS, Windows 10+, and most Linux distros
- Both machines on the same LAN subnet

## Files Created

```
~/.lan-shell/
  id_ed25519          # Ed25519 private key (auto-generated)
  id_ed25519.pub      # Public key
  askpass/
    askpass.sh        # SSH_ASKPASS wrapper (password fallback)
```

## Security Model

- Ed25519 keypair is the primary auth method
- Shared password derived from `SHA256(LAN subnet + salt)` — all machines on the same /24 subnet running this script share the same credentials
- LAN-only by design — no WAN exposure
- UDP discovery on port 44888 (broadcast)

## Project Structure

```
lan-remote-shell.ts         # CLI entry point
lib.ts                      # Core logic (Discovery, password, SSH setup)
lan-remote-shell.test.ts    # Tests (bun test)
```

## Running Tests

```bash
bun test
```

Tests spin up multiple Discovery instances on the same machine using `reuseAddr` to verify peer discovery, metadata exchange, and lifecycle management.