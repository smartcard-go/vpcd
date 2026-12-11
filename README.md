# vpcd

Pure-Go (`CGO_ENABLED=0`) implementation of Frank Morgner's [`vsmartcard`](https://frankmorgner.github.io/vsmartcard/virtualsmartcard/api.html) (`ifd-vpcd`) protocol, TLS 1.3 mutual-TLS bridge, SP 800-73-5 PIV APDU firewall, and local PC/SC relay.

Use a physical PIV smart card inserted into a local workstation/Raspberry Pi transparently over normal PC/SC (`pcscd`, OpenSC, `pkcs11-tool`, `piv`, `piv-ssh-agent`, `piv-pkcs11`) on a remote cloud host over WireGuard/Tailscale/SSH or any IP network.

---

## Architecture

```text
  Cloud Server (Linux + pcscd + apps)                 Card Host (workstation / RPi + physical PIV card)
  ─────────────────────────────────────               ─────────────────────────────────────────────────
  [ssh-agent / pkcs11-tool / piv CLI]
                  │ PC/SC
                  ▼
              [pcscd]
                  │ IFD Handler (/etc/reader.conf.d/vpcd)
                  ▼
             [ifd-vpcd]  (reversed mode: dials 127.0.0.1:35963)
                  │ Plaintext VPCD (loopback only)
                  ▼
           [vpcd bridge] ◄══════ TLS 1.3 mTLS (VPN) ══════► [vpcd relay]
                                 pinned cert / subject            │
                                                                  ▼
                                                           [policy.Card]  (PIV APDU firewall,
                                                                  │        slot allowlist,
                                                                  │        PIN lockout guard)
                                                                  ▼
                                                          [pcscrelay.Card] (pcsc.Exclusive + Watch)
                                                                  │
                                                                  ▼
                                                       [Physical PIV Card]
```

Root package `github.com/smartcard-go/vpcd` has **zero external dependencies** (Go standard library only) and implements the entire `vsmartcard` length-prefixed wire protocol:

| Direction | Length (`uint16 BE`) | Payload | Response |
| --- | --- | --- | --- |
| `vpcd -> vpicc` | `0x0001` | `0x00` (`PowerOff`) | *(none)* |
| `vpcd -> vpicc` | `0x0001` | `0x01` (`PowerOn`) | *(none)* |
| `vpcd -> vpicc` | `0x0001` | `0x02` (`Reset`) | *(none)* |
| `vpcd -> vpicc` | `0x0001` | `0x04` (`GetATR`) | `[2B len][ATR]` (`0x0000` = no card) |
| `vpcd -> vpicc` | `0xXXXX` | `[C-APDU]` | `[2B len][R-APDU]` |

---

## Installing `ifd-vpcd` on the Cloud Server

`vpcd` connects to standard `pcscd` on the remote host via the official `ifd-vpcd` driver:

```bash
# Debian / Ubuntu
sudo apt-get install pcscd vsmartcard-vpcd opensc
```

Configure `/etc/reader.conf.d/vpcd` in **reversed mode** (recommended — `ifd-vpcd` dials `vpcd bridge` on `127.0.0.1:35963` instead of binding `0.0.0.0`):

```text
FRIENDLYNAME "Virtual PCD (vpcd)"
DEVICENAME   127.0.0.1:35963
LIBPATH      /usr/lib/pcsc/drivers/serial/libifd-vpcd.so
CHANNELID    35963
```

Then restart `pcscd`:

```bash
sudo systemctl restart pcscd
```

> [!NOTE]
> If using default `ifd-vpcd` server mode (`DEVICENAME /dev/null:35963`), pass `--vpcd-dial 127.0.0.1:35963` instead of `--vpcd-listen 127.0.0.1:35963` to `vpcd bridge`.

Notice how `vpcd bridge --vpcd-listen 127.0.0.1:35963` opens the loopback socket **only while an authenticated remote relay is connected**, so `pcscd` naturally sees the virtual reader as empty whenever the card host disconnects or removes the smart card.

---

## Quick Start

### Install the `vpcd` CLI

```bash
CGO_ENABLED=0 go install github.com/smartcard-go/vpcd/cmd/vpcd@latest
```

### 1. Generate TLS 1.3 mTLS Certificates

Provision an internal CA and separate client/server leaf certificates for `cloud-bridge` (server) and `work-laptop` (card relay), e.g. with `openssl` or `step-ca`.

### 2. Run `vpcd bridge` on the Cloud Server

Terminates TLS 1.3 mTLS from the card host and forwards frames to local `ifd-vpcd` on `127.0.0.1:35963`:

```bash
vpcd bridge \
  --listen 10.8.0.1:35963 \
  --vpcd-listen 127.0.0.1:35963 \
  --tls-ca /etc/vpcd/ca.pem \
  --tls-cert /etc/vpcd/bridge.pem \
  --tls-key /etc/vpcd/bridge.key \
  --allow-subject work-laptop
```

### 3. Run `vpcd relay` on the Card Host

Inspect local readers and share your PIV card over the mTLS tunnel:

```bash
vpcd readers

vpcd relay \
  --reader 0 \
  --connect 10.8.0.1:35963 \
  --policy piv \
  --slots 9a,9d \
  --tls-ca ~/.config/vpcd/ca.pem \
  --tls-cert ~/.config/vpcd/relay.pem \
  --tls-key ~/.config/vpcd/relay.key \
  --tls-server-name cloud-bridge
```

Now standard PC/SC tools on the cloud server see the remote card transparently:

```bash
# On the cloud server
pcsc_scan
piv readers
piv certificates list
```

You can also probe any endpoint (local loopback or mTLS remote) directly:

```bash
vpcd status 127.0.0.1:35963
```

---

## Security Model

Sharing a hardware smart card across machines increases blast radius if the remote host is compromised. `vpcd` enforces defense-in-depth at every layer:

1. **TLS 1.3 Mutual Authentication + Leaf Pinning**
   - `vpcd bridge` and `vpcd relay` refuse to bind or dial plaintext non-loopback addresses unless `--insecure-no-tls` is explicitly passed on the command line (never configurable via config files or env vars).
   - `ServerTLSConfig` enforces `TLS 1.3` minimum and `RequireAndVerifyClientCert`.
   - `--allow-subject` and `--allow-fingerprint` pin peer leaf certificates beyond CA trust.
2. **Loopback-Only `ifd-vpcd` Sockets**
   - `--vpcd-listen` and `--vpcd-dial` strictly reject non-loopback addresses (`0.0.0.0`, `:35963`, off-host IPs).
3. **SP 800-73-5 PIV APDU Firewall (`policy` package)**
   - `--policy piv` (default): permits only `SELECT` of the NIST PIV AID (`A0 00 00 03 08 00 00 10 00 ...`), `GET DATA`, `GET RESPONSE`, `VERIFY` (application/global PIN), and `GENERAL AUTHENTICATE` on certificate-holding slots.
   - Blocks non-PIV applets (OpenPGP, FIDO2, OATH, YubiKey OTP/Mgmt) with ISO 7816 `6A82` without forwarding to the card.
   - Blocks management/admin instructions (`0x9B` auth, `PUT DATA`, `GENERATE ASYMMETRIC KEY PAIR`, `CHANGE REFERENCE DATA`, `RESET RETRY COUNTER`), non-standard `CLA` bytes (`0x0C` SM / logical channels), and mid-chain slot switching.
   - `--slots 9a,9d` restricts `GENERAL AUTHENTICATE` to specific PIV key slots.
   - `--policy piv-admin` unlocks PIV administrative provisioning while keeping PIV AID isolation, canonical `CLA` checks, and PIN lockout protection.
4. **PIN Lockout Guard (`--min-pin-retries=1`)**
   - Tracks `63 CX` PIN failure responses and probes read-only `VERIFY` status before the first PIN attempt; refuses further `VERIFY` commands once retries reach the threshold (default `1` retry remaining), protecting the card against remote brute-force permanent lockout.
5. **PIN State Wiping & Redacted Audit Logs**
   - Disconnecting a session automatically powers off / unpowers the physical card (`pcsc.Unpower`), clearing verified PIN state.
   - Structured `slog` audit logs and `--trace` output never record PIN, PUK, or key payload bytes.

---

## Configuration

`vpcd` supports optional YAML, TOML, or JSON config files (`~/.config/vpcd/config.yaml` or `--config`) and `VPCD_*` environment variables (`flags > env > config > defaults`). Secret keys (`pin`, `puk`, `admin_key`, etc.) and `--insecure-no-tls` are rejected if placed in configuration files.

Inspect resolved settings:

```bash
vpcd config show
```

---

## Hardened `systemd` Services

### Cloud Server (`/etc/systemd/system/vpcd-bridge.service`)

```ini
[Unit]
Description=VPCD mTLS Bridge
After=network-online.target pcscd.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/vpcd bridge \
  --listen 10.8.0.1:35963 \
  --vpcd-listen 127.0.0.1:35963 \
  --tls-ca /etc/vpcd/ca.pem \
  --tls-cert /etc/vpcd/bridge.pem \
  --tls-key /etc/vpcd/bridge.key \
  --allow-subject work-laptop
Restart=always
RestartSec=2
DynamicUser=yes
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

### Card Host (`~/.config/systemd/user/vpcd-relay.service`)

```ini
[Unit]
Description=VPCD PIV Card Relay
After=network-online.target

[Service]
ExecStart=%h/go/bin/vpcd relay \
  --connect 10.8.0.1:35963 \
  --policy piv \
  --slots 9a,9d \
  --tls-ca %h/.config/vpcd/ca.pem \
  --tls-cert %h/.config/vpcd/relay.pem \
  --tls-key %h/.config/vpcd/relay.key \
  --tls-server-name cloud-bridge
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
```

---

## Go SDK Examples

### Expose a Virtual `pivtest.Card` to `pcscd` / `ifd-vpcd`

Root `package vpcd` uses only the Go standard library and makes it easy to connect any `iso7816.Transmitter` directly to a local or remote `ifd-vpcd`:

```go
card := pivtest.NewCard()
vcard := vpcd.TransmitterCard(
    []byte{0x3B, 0xF8, 0x13, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x15},
    card.Transmit,
    card.Reset,
)
err := vpcd.DialAndServe(ctx, "127.0.0.1:35963", vcard)
```

### Relay a Physical PC/SC Reader Through the PIV Policy Firewall

```go
relay := pcscrelay.New(pcsc.Reader("Yubico YubiKey CCID 00 00"))
defer relay.StartWatch(ctx)()

guarded := policy.New(relay, policy.Config{
    Mode:          policy.ModePIV,
    AllowedSlots:  []piv.Slot{piv.SlotAuthentication, piv.SlotKeyManagement},
    MinPINRetries: 1,
})

tlsCfg, err := vpcd.ClientTLSConfig(vpcd.TLSOptions{
    CAFile:     "ca.pem",
    CertFile:   "relay.pem",
    KeyFile:    "relay.key",
    ServerName: "cloud-bridge",
})
if err != nil {
    return err
}

return vpcd.DialAndServe(ctx, "10.8.0.1:35963", guarded, vpcd.WithTLSConfig(tlsCfg))
```

## License

MIT License — see [LICENSE](LICENSE).
