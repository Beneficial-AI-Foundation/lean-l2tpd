# lean-l2tpd: an L2TP/IPsec VPN server written in Lean 4

Works with the **built-in VPN clients of iPhone, Mac and Windows**. No app needed.

- **IPsec encryption:** strongSwan, the standard, audited implementation.
- **L2TP, PPP, MS-CHAPv2 sign-in and IP assignment:** `lean-l2tpd`, written
  in Lean 4. It replaces the usual `xl2tpd` and `pppd` daemons.

## Install (Debian or Ubuntu server)

Download the prebuilt release (x86_64 or ARM) and run the installer:

```bash
curl -fsSL https://github.com/Beneficial-AI-Foundation/lean-l2tpd/releases/latest/download/lean-l2tpd-linux-$(uname -m).tar.gz | tar xz
cd lean-l2tpd && sudo ./install.sh
```

Or build from source (the installer installs Lean automatically; the build
takes a few minutes):

```bash
git clone https://github.com/Beneficial-AI-Foundation/lean-l2tpd
cd lean-l2tpd && sudo ./install.sh
```

The installer prints your **server address, pre-shared key, username and
password**. In your cloud provider's firewall, also allow inbound **UDP 500
and UDP 4500**.

- Add users: `sudo lean-l2tpd-adduser bob`
- Watch logs: `journalctl -u lean-l2tpd -f`

## Connect

**iPhone:** Settings → General → VPN & Device Management → VPN → Add VPN
Configuration → Type **L2TP**. Fill in Server, Account (username), Password
and Secret (pre-shared key). Turn on "Send All Traffic".

**Mac:** System Settings → VPN → Add VPN Configuration → **L2TP over IPSec**.
Fill in Server address and Account name. For user authentication choose
Password; for machine authentication choose Shared Secret (the pre-shared
key). Turn on "Send all traffic over VPN connection".

**Windows 10/11:** Settings → Network & Internet → VPN → Add VPN. Choose
Windows (built-in), enter the Server, set the type to **L2TP/IPsec with
pre-shared key**, enter the key, and use "User name and password".

> **Windows on a cloud server:** most cloud servers (AWS, Google Cloud, Azure,
> Oracle, etc.) sit behind NAT. Windows refuses that by default. Run this once
> in an administrator Command Prompt, then reboot:
>
>     reg add HKLM\SYSTEM\CurrentControlSet\Services\PolicyAgent /v AssumeUDPEncapsulationContextOnSendRule /t REG_DWORD /d 2 /f

## What is proved, what is tested

Proved in Lean, with no `sorry`. The statements are in
`SRC/LEAN/SPEC/SPECS_FOR_HUMANS`, the proofs in `SRC/LEAN/PROOF/L2TPDProofs`
(`Core.lean`), and `specs.csv` lists them in plain language. The server uses
these exact functions:

- `delivered_consecutive`: whatever arrives, L2TP control messages are
  processed strictly in order, with no gaps or duplicates (mod 2¹⁶).
- `poolAlloc_fresh`, `poolAlloc_nodup`: two clients never get the same IP.
- `network_needs_auth`: the network phase, where IP packets are forwarded, is
  reachable only through a successful MS-CHAPv2 check.

Proved in `SRC/LEAN/PROOF/L2TPDProofs/Forwarding.lean`, about the server function `handle` itself
rather than a model of it:

- `handle_tun_justified`: for any server state and any input (a UDP datagram,
  a packet from the TUN device, or a timer tick), every IP packet the server
  writes to the TUN device comes from a session that is up, is in the network
  phase with IP configuration complete, and carries exactly the source address
  that session was assigned. No other code path writes to the TUN device: not
  L2TP control, not PPP link setup (LCP), sign-in (CHAP) or IP configuration
  (IPCP), and not the timers.

What this does not cover yet: that a session's phase follows the phase machine
of `network_needs_auth` is checked by reading the code, not proved. The parsing
of PPP options and the crypto are tested, not proved.

Tested in `test/` and `SRC/LEAN/CODE/L2TPDConformance/`:

- The crypto matches the RFC 2759 test vectors.
- `client.py` is an independent Python client (pycryptodome for MS-CHAPv2).
  It completes tunnel setup, sign-in, IP and DNS assignment, and a real ping
  through the kernel's TUN device. It also checks that a wrong password is
  rejected and a spoofed source address is dropped.
- The server survived 20,000 malformed packets.

A real iPhone (iOS built-in L2TP client) has connected, signed in, received an
IP and browsed through it. It has **not** yet been tested against real Mac or
Windows clients. Please report what happens on the first connection
(`journalctl -u lean-l2tpd`).

## Security notes

- Plain L2TP is unencrypted. The firewall accepts UDP 1701 **only** when it
  arrived inside IPsec, so nothing travels unprotected.
- Every user shares the same pre-shared key. Anyone who knows it could pose as
  your server, so keep it as secret as a password. This is a limitation of
  L2TP/IPsec itself.
- Passwords are stored in `/etc/lean-l2tpd.conf`, readable only by root. They
  have to be stored this way because MS-CHAPv2 needs them.
- Android 12 and newer have no built-in L2TP client.

## Building from source

`lake build` (needs gcc and Lean 4.15 via elan). Run the tests with
`lake env lean SRC/LEAN/CODE/L2TPDConformance/Vectors.lean` and
`lake env lean SRC/LEAN/PROOF/Axioms.lean`.
`test/client.py` is the end-to-end client and needs `pip install pycryptodome`.

## Making a release

Push a version tag. GitHub Actions builds the x86_64 and aarch64 binaries,
checks the proofs and test vectors, and publishes the tarballs as a release:

```bash
git tag v0.1.0 && git push origin v0.1.0
```
