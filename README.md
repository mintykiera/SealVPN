# SealVPN 🦭

A lightweight, experimental Virtual Private Network (VPN) tunnel written completely in Rust.

SealVPN utilizes the `wintun` network driver for local packet interception and creates a fast, secure UDP tunnel using the WireGuard-standard ChaCha20-Poly1305 encryption suite.

## Project Structure

This project is built as a Cargo Workspace containing two primary binaries:

- **Client:** Creates a local TUN interface, intercepts designated IPv4 traffic, encrypts it, and forwards it over UDP.
- **Server:** Listens for encrypted UDP payloads, authenticates and decrypts the packets, and acts as the exit node.

## Prerequisites

- **Rust:** Latest stable version.
- **Windows (Client):** The client requires the `wintun.dll` driver to be present in the root directory to create the virtual network adapter. You can download it from [Wintun.net](https://www.wintun.net/).
- **Administrator Privileges:** The client must be run as an Administrator to create virtual network interfaces.

## Quick Start

**1. Set up your environment variables**
Create a `.env` file in the root directory and add a strict 32-byte secret key:

```env
SEALVPN_SECRET_KEY=Your_32_Byte_Secret_Key_Here!!!
```

**2. Run the Server**

```bash
cargo run -p server
```

**3. Run the Client (Requires Admin)**

```bash
cargo run -p client
```

## Disclaimer

This project is currently in active development as an educational exercise in Rust networking and cryptography. It is not yet intended to replace commercial VPN solutions.

<br><br><br>

<center>Made with 💜 by kiera<center>
