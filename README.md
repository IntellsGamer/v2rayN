# v2rayN

### A GUI client for Windows, Linux and macOS. Support [Xray](https://github.com/XTLS/Xray-core) and [sing-box](https://github.com/SagerNet/sing-box) and others

[![Release](https://img.shields.io/github/v/release/IntellsGamer/v2rayN?logo=github&label=Release)](https://github.com/IntellsGamer/v2rayN/releases)
[![Downloads](https://img.shields.io/github/downloads/IntellsGamer/v2rayN/latest/total?logo=github&label=Downloads)](https://github.com/IntellsGamer/v2rayN/releases)

[![Windows](https://img.shields.io/badge/Windows-supported-0078D6?logo=windows)](https://github.com/IntellsGamer/v2rayN/releases)
[![Linux](https://img.shields.io/badge/Linux-supported-FCC624?logo=linux&logoColor=000)](https://github.com/IntellsGamer/v2rayN/releases)
[![macOS](https://img.shields.io/badge/macOS-supported-000000?logo=apple)](https://github.com/IntellsGamer/v2rayN/releases)

---

## About this fork

This fork keeps everything v2rayN is known for, the profile manager, routing
rules, DNS control, subscriptions, speed tests and per-protocol core selection,
and wires in the [Hiddify sing-box core](https://github.com/hiddify/hiddify-sing-box)
so the protocols Hiddify supports but stock v2rayN does not work as first-class
profiles here too.

**Naming is unchanged on purpose.** Same `v2rayN.exe`, same folder layout, same
config and profile storage. Extract a release over an existing v2rayN install
(keep your existing config folder) and all profiles and settings carry over.

### Added protocols

| Protocol | Share link | Notes |
| --- | --- | --- |
| Snell | `snell://` | Version 4 (obfs http/tls) and version 6 (mode, userkey, reuse) |
| Mieru | `mierus://` / `mieru://` | TCP/UDP, port ranges, multiplexing, handshake mode |
| Sudoku | `sudoku://` | AEAD method, table type, padding range |
| TrustTunnel | `trusttunnel://` | QUIC mode and congestion control |
| SSH | `ssh://` | Password or private-key auth, host key pinning |
| ShadowQUIC | `sq://` / `shadowquic://` | SNI server name, congestion control |
| Juicity | `juicity://` | Congestion control, pinned certificate chain hash |
| GooseRelay | `gooserelay://` | Google Apps Script relay, script keys, SNI list, optional Google front address |
| ShadowTLS | `shadowtls://` | Version 1-3, handshake SNI/fingerprint, inner Shadowsocks method and password |
| ShadowsocksR | `ssr://` | Method, protocol and obfs with their params, standard base64url link |
| DNSTT | `dnstt://` / `dnst://` | DNS tunnel, server public key, resolver list, record type, uTLS fingerprint |
| MasterDNS | `masterdns://` / `dnst://` | DNS tunnel, encryption method and key, resolver balancing, socks5/tcp mode |
| Soar | `soar://` | DNS tunnel, server public key, resolver discovery, DNS-over-TCP mode |
| Psiphon | `psiphon://` | Serverless, egress region, protocol mode (auto/direct/cdn/inproxy) |
| Tor | `tor://` | Serverless, embedded Tor, bridges and transport plugin, exit nodes |
| WARP | `warp://` | Serverless Cloudflare WARP, auto/wg/awg/masque modes, license key, noise and endpoint scanner |
| AmneziaWG | `awg://` / `amneziawg://` | WireGuard with junk packets (Jc/Jmin/Jmax), padding (S1-S4), header ranges (H1-H4) and I1 |
| OpenVPN | `ovpn://` | Username/password and/or CA/client certificate/key, tls-auth/tls-crypt, multiple remotes |
| OpenConnect | `openconnect://` | AnyConnect/GlobalProtect/Fortinet/F5/Pulse/NC flavors, auth group, cookie, client certificate, TOTP |
| IKEv2 | `ikev2://` | Username/password (EAP), pre-shared key, or client certificate; UDP, NAT-T encapsulation or TCP |
| SSTP | `sstp://` | Username/password or client certificate, auth methods, MPPE |
| Tailscale | `tailscale://` | Serverless, auth key or existing login state, control URL (Headscale), exit node |
| Bond | `bond://` | Splits each connection over several leg profiles by download/upload ratios; legs are share links or existing profile names |
| Call | `call://` | Call tunnel over VK Calls, Yandex Telemost, Dion, WB Stream, Bitrix24 or Blink; platform and join link |

ShadowTLS carries another protocol inside its TLS handshake, so a ShadowTLS
profile holds both layers: the ShadowTLS password, version and handshake
SNI, plus the inner Shadowsocks method and password. The generated config
is an inner `shadowsocks` outbound detouring through a `shadowtls`
outbound. There is no standard ShadowTLS share link, so this client reads
and writes `shadowtls://<shadowtls-password>@host:port?version=3&sni=example.com&inner-method=2022-blake3-aes-128-gcm&inner-password=<inner-password>#name`
(on import, `method`/`ss-password` aliases and an `inner=<ss:// link>`
parameter are also accepted). ShadowsocksR links use the standard
`ssr://base64url(host:port:protocol:method:obfs:base64url(password)/?obfsparam=…&protoparam=…&remarks=…)`
form.

DNSTT, MasterDNS and Soar are DNS tunnels: the profile address is the
tunnel domain, and a comma-separated resolver list (or `auto` for resolver
discovery) says which DNS servers carry the tunnel queries. The links this
client writes are `dnstt://t.example.com?pubkey=<hex>&resolver=8.8.8.8,1.1.1.1#name`,
`masterdns://v.example.com?key=<key>&resolvers=8.8.8.8,1.1.1.1&encryption=xor#name`
and `soar://t.example.com?pk=<public-key>&resolvers=8.8.8.8,1.1.1.1#name`.
On import, the key may also sit in the userinfo
(`masterdns://<key>@v.example.com?…`), MasterDNS and Soar accept their
base64-JSON profile forms, and `dnst://t.example.com/dnstt/socks?pubkey=…`
/ `dnst://v.example.com/masterdns/socks?mkey=…&encryption=5` links are
recognized. A DNSTT server forwards every connection to one fixed service
(usually SOCKS), and a MasterDNS server in `tcp` mode does the same, so for
those profiles the generated config is a `socks` outbound detouring through
the tunnel outbound; MasterDNS in `socks5` mode and Soar connect to the
destination themselves and need no extra layer.

Psiphon, Tor and WARP are serverless: there is no server address or port
to fill in, the core joins the network itself (WARP registers a free
account automatically; a WARP+ license key is optional). The links this
client reads and writes are `psiphon://DE?protocol_mode=cdn#name` (the
host is the two-letter egress region, or `auto`; `sponsor_id`,
`propagation_channel_id` and a base64 `config` may follow as query
parameters), `tor://#name` (bridges, a transport plugin, exit nodes and
an external Tor executable path may follow as `bridges`, `transport_plugin`,
`exit_nodes` and `executable_path` query parameters), and
`warp://<license>@auto?ifp=40-80&ifps=40-100&ifpd=4-8&ifpm=m4#name`,
where the host is `auto`/`auto4`/`auto6` or a custom Cloudflare endpoint
IP and port, `ifp`/`ifps`/`ifpd` are the noise count/size/delay ranges,
`ifpm` is the noise mode (`m4`, `random`, `quic`, `quic-mimic`, `dns`,
`dns-cloudflare`, `sip`, `stun`; the preset modes also switch on the
endpoint scanner's noise search), and `mode` (`auto`, `wg`, `awg`,
`masque`), `mtu`, `scanner=1` and `vhttp` (`h3`/`h2`) may follow. A
WARP-in-WARP `&&detour=` chain on an imported link is not kept; only the
outer profile is imported. Psiphon and Tor state lives in per-profile
folders under the app config directory, created at config-generation
time. Psiphon and Tor carry TCP only.

AmneziaWG, OpenVPN, OpenConnect, IKEv2, SSTP and Tailscale run as
sing-box endpoints. AmneziaWG links mirror the WireGuard link with junk
parameters added:
`awg://<private-key>@host:port?publickey=…&presharedkey=…&address=10.8.0.2/32&allowedips=0.0.0.0/0,::/0&mtu=1280&keepalive=25&jc=4&jmin=40&jmax=70&s1=15&s2=18&h1=…&h2=…&h3=…&h4=…#name`.
On import, `amneziawg://` (or `awg://`) links carrying a base64 `.conf`
file, and pasted `.conf` text with AmneziaWG values, are also recognized.
OpenVPN links carry a whole `.ovpn` profile:
`ovpn://<base64url of the .ovpn file>#name`; pasted `.ovpn` text imports
the same way. The parser reads `remote` (all of them), `proto`, inline
`<ca>`/`<cert>`/`<key>`/`<tls-auth>`/`<tls-crypt>` blocks, inline
`<auth-user-pass>` credentials, `cipher`, `data-ciphers`, `auth`,
`key-direction`, `remote-cert-tls` and `tun-mtu`; directives without a
core counterpart (scripts, routes, DNS options, compression, proxy
settings, certificate file paths) are not kept. Export writes a
self-contained `.ovpn` with inline blocks and encodes it the same way.

OpenConnect and SSTP links follow the ray2sing forms:
`openconnect://user:pass@host:port/path?flavor=anyconnect&group=name&sni=name&insecure=1&pin=pin-sha256:…&no_udp=1&secret=…&bmtu=1300#name`
and `sstp://user:pass@host:port?sni=name&insecure=1&auth=mschapv2,mschap&mppe=1&host=name#name`;
both also accept `ca`/`cert`/`key` query parameters holding
base64url-encoded PEM, and OpenConnect accepts a stored session `cookie`
and a `totp` secret. There is no standard IKEv2 or Tailscale share link,
so this client reads and writes
`ikev2://user:pass@host:500?psk=…&local_id=…&remote_id=…&transport=udp&ca=…&cert=…&key=…#name`
and `tailscale://<auth-key>@?control_url=https://…&hostname=name&exit_node=name&accept_routes=1&ephemeral=1#name`
(certificate parameters are base64url-encoded PEM; Tailscale also accepts
`exit_node_allow_lan`, `advertise_routes`, `advertise_tags` and
`advertise_exit_node`). Tailscale is serverless like Psiphon/Tor/WARP:
its state directory is generated per profile under the app config
directory at config-generation time and never stored in the profile.
Interactive sign-in flows cannot run inside a profile: OpenConnect
SSO/browser authentication, IKEv2 certificate enrollment and Tailscale
browser login must happen elsewhere first; the profile then carries the
resulting cookie, certificate/key, or auth key (or reuses existing
Tailscale login state).

Bond splits every connection over several leg outbounds at once and a
bond inbound on the server joins them again, so throttled connections
add up. A Bond profile has no address of its own: its legs are one per
line in the editor, each either a share link of another profile or the
name (remarks) of an existing profile, resolved when the config is
generated. Download and upload ratios are comma-separated percentages
parallel to the legs and must each add up to 100 counting each leg's
count; left empty, the legs split evenly. A leg is a single plain
outbound, so endpoint profiles (WireGuard, WARP, AmneziaWG, OpenVPN,
OpenConnect, IKEv2, SSTP, Tailscale), group profiles, a nested Bond,
and profiles that expand to a companion outbound (ShadowTLS, DNSTT,
MasterDNS in `tcp` mode) cannot be legs. There is no standard Bond
share link, so this client reads and writes
`bond://?legs=<leg>;<leg>&download=30,70&upload=60,40&count=1,1#name`,
where each leg is percent-encoded and legs are separated by `;`.

Call carries proxy traffic inside a video call on a conferencing
service: the client joins the call as a guest and the other side runs
a call inbound in the same call. A Call profile is addressed by its
platform (`vk`, `telemost`, `dion`, `wbstream`, `bitrix` or `blink`)
and the join link of the call; `mode` is the carrier for WB Stream
and Bitrix24 (`dc` data channel or `video`, the same on both sides)
and Blink's own mode value, and cookies, `read_buffer`,
`max_buffered_amount`, `memory_limit` and a credentials file name may
be stored with the profile. The join link is the tunnel key: anyone
who has it can use the tunnel, so treat a Call profile as a secret.
There is no standard Call share link, so this client reads and writes
`call://<platform>?join_link=<call link>&mode=dc#name`. The call
tunnel is experimental in the core and much slower than a normal
proxy; choose a normal profile whenever one works.

Every added protocol works everywhere the built-in ones do:

- **Configuration menu**: Add Snell / Mieru / Sudoku / TrustTunnel / SSH /
  ShadowQUIC / Juicity / GooseRelay / ShadowTLS / ShadowsocksR / DNSTT /
  MasterDNS / Soar / Psiphon / Tor / WARP / AmneziaWG / OpenVPN /
  OpenConnect / IKEv2 / SSTP / Tailscale / Bond / Call entries with
  full editor fields
- **Import**: Ctrl+V clipboard import, QR scan, and subscription updates all
  recognize the new share links instead of dropping them
- **Export**: share-link generation for every added protocol
- **Routing and DNS**: profiles run through the same routing rules, DNS
  settings, mux/fragment options and speed tests as any other profile

### Bundled core

Releases bundle the Hiddify sing-box core (built from source in CI) in the
usual sing-box slot, `bin/sing_box/sing-box.exe`, alongside the stock Xray and
mihomo cores. Existing TUIC, AnyTLS and Naive profiles keep working on it.

Two safeguards keep the fork intact after install:

- Sing-box core updates are locked at the bundled version, so a stock sing-box
  build cannot replace the Hiddify core and break the added protocols.
- App updates point at this repository, so an update cannot replace this build
  with the stock upstream build.

The standalone Windows core is also published with each release
(`sing-box-<version>-windows-amd64.zip`) for manual use in other clients.
For a normal install only your platform's `v2rayN-<platform>.zip` package
is needed; it already contains everything.

### Maintenance

The fork tracks upstream v2rayN and the Hiddify core. When either changes, the
fork is adapted and rebuilt, and a new release is published here. The build
workflow (`build-windows-hiddify.yml`) compiles the core from source for
every package target, verifies generated configs for every added protocol
against that exact core, runs the test suite, and packages Windows, Linux
and macOS zips in the upstream layout.

---

## Download / 下载

Download the latest release here:

在这里下载最新版本：

[https://github.com/IntellsGamer/v2rayN/releases](https://github.com/IntellsGamer/v2rayN/releases)

Download the package for your platform (`v2rayN-windows-64.zip`,
`v2rayN-linux-64.zip`, `v2rayN-linux-arm64.zip`, `v2rayN-macos-64.zip` or
`v2rayN-macos-arm64.zip`), extract it over your existing v2rayN folder, and
keep your existing config folder so profiles and settings are preserved.

> [!TIP]
> v2rayN is the desktop version. For the mobile version, please visit v2rayNG \
> v2rayN 是电脑版，手机版请访问 v2rayNG
>
> https://github.com/2dust/v2rayNG

---

## Documentation / 使用文档

General usage is unchanged from upstream v2rayN; see the
[upstream wiki](https://github.com/2dust/v2rayN/wiki) for usage guides and
configuration details. Fork-specific changes are described above, and issues
with this fork belong in
[this repository's issue tracker](https://github.com/IntellsGamer/v2rayN/issues).

---

## Supported Platforms / 支持平台

| Platform / 平台 | x64 | arm64 |
| --- | --- | --- |
| Windows | ✅ `v2rayN-windows-64.zip` | - |
| Linux | ✅ `v2rayN-linux-64.zip` | ✅ `v2rayN-linux-arm64.zip` |
| macOS | ✅ `v2rayN-macos-64.zip` | ✅ `v2rayN-macos-arm64.zip` |

Every package bundles the Hiddify sing-box core for its platform in the
usual sing-box slot, alongside Xray and mihomo, in the upstream layout.
macOS packages are unsigned, so Gatekeeper may require right-click → Open
on first launch.

---

## Credits

Fork of [v2rayN](https://github.com/2dust/v2rayN) by 2dust, with the
[Hiddify sing-box core](https://github.com/hiddify/hiddify-sing-box) bundled.
Licensed under GPL-3.0, same as upstream.
