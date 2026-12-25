# Changelog

## Unreleased

### Compatibility changes

- Recipes are gone. Concord rejects a config file with a `compose` key, and `concord run --compose` is an unknown
  argument. Write an ordinary profile instead.
- `config.compose`, `profile.preview` and the `compose` source of `config.apply` are gone, and `config.apply` no longer
  returns `compose`. Hosts now make the profile themselves, with the `concord-compose` crate or their own code, and
  apply the file with `source.whole`. Use `config.validate` to check a file. Concord still replays an apply that 0.1.1
  saved from a recipe.
- `ConcordIosOptions` no longer has `in_app`.
- EasyTier is part of every build, which makes the core larger. The separate EasyTier library and
  `cargo xtask dist --easytier` are gone, and a library left beside the core is not read.
- On iOS and HarmonyOS, Concord ignores routing marks and does not open redirect or TProxy ports and listeners.
  HarmonyOS also ignores `interface-name`. Each is reported with a warning, and the rest of the profile applies.
- With no exit node set, a name that Tailscale resolves to addresses outside the tailnet now follows the mode and the
  rules, and is dialed at the address Tailscale answered. Such connections were refused before.
- `external-controller: :9090`, with no address before the port, now listens on IPv6 as well as IPv4. Set a `secret` if
  other machines can reach the port.
- XHTTP nodes and listeners with an unknown placement value are left out, with a warning that names the key. They loaded
  before, and what the key places was missing from every request. Set `session-placement` and `seq-placement` to `path`,
  `query`, `header` or `cookie`, `uplink-data-placement` to `body`, `auto`, `header` or `cookie`, and
  `x-padding-placement` to `queryInHeader`, `header`, `cookie` or `query`, or remove the key to use its default.

### Features

- `trusttunnel` nodes and listeners carry TCP and UDP over HTTP/2 and HTTP/3. Listeners serve mihomo's client and the
  official one. They do not serve sing-mux, so leave `smux` off for the node.
- `naive` listeners serve CONNECT over HTTP/2, HTTP/1.1 and, with `network: [udp]`, HTTP/3. Without a certificate,
  HTTP/2 and HTTP/1.1 are served in cleartext for a reverse proxy to encrypt.
- EasyTier nodes work without a separate library, in the release archives too.
- iOS packet tunnels can decrypt traffic and run rewrites and scripts, within lower limits than other platforms.
  `docs/usage.md` lists them. Concord lowers a higher value under `mitm.limits` and warns.
- When a limit, memory pressure or a timeout leaves a script or body rewrite undone, the log names it and gives the
  reason, and the capture lists it as `skipped`.
- Gost relay nodes can use WebSocket with `ws` and `ws-opts`.
- XHTTP nodes accept `max-receive-buffer-per-stream`, which `download-settings` can override.
- DNS supports `fake-ip-disable-mapping`.
- Tailscale Services are reachable without `accept-routes`.
- Hosts can give `source.whole` a `sha256` in `config.apply`. A file without that digest is refused, and the config in
  force stays. A core that checks it answers `features.checksProfileSha256` in `core.hello`.
- Hosts can set `refuseEmpty` in `ruleSet.inspect` and `ruleSet.compile`. A stored file without rules is then refused
  with `rule_set_empty`, as a download is.
- Android hosts can pass `systemProxy` to `engine.start`, the loopback address they gave the system as the VPN's HTTP
  proxy. Concord listens there until it stops and serves only apps inside the VPN.
- When Windows cannot create the TUN adapter with the GUID of its name, Concord tries once more with one the system
  picks. The log now includes Wintun's own messages and the step that failed.

### Fixes

- Provider downloads send the user name and password of a URL as basic authorization, as mihomo does. They replace
  an `Authorization` set in `header`, and a redirect to another origin drops them.
- `ruleSet.inspect` and `ruleSet.compile` can download a rule set before the first `config.apply`.
- Domain rules and rule sets match names without regard to case.
- Rules after `MATCH` that UDP can still reach are no longer reported as unreachable.
- Whole numbers written as `30.0` or `1e3` are read as integers. `hysteria2` links keep escaped passwords and the port
  list of an IPv6 server.
- A group that lists another group is tested again as soon as that group's provider first loads. It could stay on the
  result of the empty group until the next interval.
- When a proxy client ends the stream that carried its UDP, the outbound UDP session ends with it. TUIC and ShadowQUIC
  still send what they had taken before the close.
- Subnet routes of expired Tailscale peers are no longer claimed.
- After a network change, a DNS query no longer waits on one still pending on the old network.
- Smux sessions survive a suspended device. Gost relay sessions with smux are kept alive, and one whose server went
  silent ends. XHTTP connections past their reuse time take no new requests.
- VLESS Vision connections no longer fail when a direct cut falls on a byte that looks like a TLS alert.
- Mieru nodes deliver UDP data that arrives just before a close and resend lost packets sooner.
- WebSocket listeners answer a request that asks for no upgrade with 400.
- Listeners accept a self-signed client certificate flagged as a CA when `client-auth-cert` names it.
- On macOS, `ping` through TUN no longer prints replies twice, an IPv6 UDP socket no longer takes replies meant for an
  IPv4 one, and process rules match a program replaced while it was running.
- On Windows, looking up the process of a connection stays fast with thousands of connections open.
- Connections that `tun.auto-redirect` accepts are probed when idle.
- An apply no longer fails halfway when the files it replaced cannot be removed.
- `mitm.certificate` reads the CA again when another process has written a new one.
- A log or DNS stream with a long batch window no longer drops entries while the client keeps up.

## 0.1.1

### Compatibility changes

- Hosts must replace the top-level `profile` and `overlay` in `config.apply` with a `source`. Use `source.whole.path`
  for a file or `source.compose.compose` for a recipe. Move `selection`, `options` and `host` inside that source.
  `config.read`, `profile.build` and `profile.outbounds` are gone. Use `profile.preview` to inspect a recipe's
  outbounds, selected sections or full document. See `schema/api.json` for the request and response formats.
- When a rejected profile triggers the built-in fallback, Concord closes existing client connections and refuses
  new ones. It still answers hijacked DNS queries and can run its own downloads and probes. A standalone core
  that already has a working profile keeps it on a rejected reload.
- DNS overrides and modules replace the entire nameserver list. To keep system DNS, include `system://` in
  `dns.nameserver`. Concord no longer reads `dns.append-system`.
- Tailscale's `dialer-proxy` carries only control and DERP traffic. UDP traffic, including direct peer connections,
  and port mapping requests leave from the device.
- Concord rejects more mistyped profile fields. WebSocket nodes with TLS ignore `reality-opts`. SOCKS5 nodes
  with a username offer only password authentication.

### Features

- Build a profile from a recipe (see `docs/usage.md`) with `concord run --compose`
  or a file whose only top-level key is `compose`. Scripts see the original profile. Concord then applies
  source permissions and conditional JSON Pointer patches. The `fill` operation supplies defaults for missing
  keys and preserves explicit nulls. Outbound references can name fallbacks.
- Set `host-effects: false` to disable TUN, the controller, custom listeners, tailnet inbound ports, DNS listening
  and system clock updates. Ordinary proxy ports remain available.
- Hosts can replay the last saved configuration with `source.replay` and update a recipe with `config.compose`.
  Saved profiles can contain credentials. With `document: true`, `profile.preview` returns the composed YAML.
  The optional `digest` in preview and apply results is the SHA-256 hash of the profile text alone.
- `concord run` serves a local `external-ui` directory under `/ui/`. Use a dedicated directory under Concord's
  home. Anyone who can reach the controller can read the files without the controller secret.
- On desktop Linux, enable `tun.auto-redirect` with `auto-route` to redirect TCP through nftables or iptables.
  Both support source MAC filters. Route address sets and automatic firewall rules for OpenWrt fw4 and Docker
  require nftables. Concord retries without the table owner flag on Linux 5.10.
- `mesh.tailscale.inbound` forwards selected TCP and UDP ports to loopback. No ports open by default.
  Embedded cores take the port list from the host's `tailscaleInbound` field instead.
- `smart` groups now weigh repeated slow URL tests, dials and TLS first responses when ranking members.
- Provider updates use ETags by default and recheck the cached file before accepting a 304 response.
  The `etag-cache/` directory under Concord's home is reserved for this purpose.
- Hosts can pass a previous `probe.outboundIp` result's `route` as `reuse` for up to 30 minutes. If Concord can
  confirm the route still matches, it returns `reused: true` with an empty body and skips querying the address source.
- Linux x86_64 and arm64 releases now include dynamically linked musl builds with jemalloc. On Alpine, install
  the runtime libraries with `apk add libstdc++ libgcc`.
- Source builds offer iOS and HarmonyOS libraries with Unix socket support for a separate host process.
  The EasyTier outbound requires a separate library built with `cargo xtask dist --easytier`. Default release
  archives omit EasyTier and the mobile libraries.

### Fixes

- Applying a profile over the control connection to `concord run` moves the external controller as SIGHUP does.
  A reload through the controller itself keeps its address.
- After a network change, stale delay checks no longer overwrite newer results. Network resets discard pooled
  gRPC and XHTTP connections. Manually releasing memory keeps active outbound sessions open.
- SOCKS5 listeners report dial failures before acknowledging CONNECT unless sniffing or interception needs
  the client's first bytes. UDP replies go to the latest accepted sender.
- OpenVPN accepts X.509 v1 and v2 client certificates. QUIC clients can retry with new ECH settings after
  verifying the server's certificate for the public name. The Firefox and Safari TLS fingerprints are updated.
- Intercepted connections use the sniffed hostname. QUIC blocking for interception happens after sniffing.
- System hosts entries and aliases match with or without a trailing dot. On macOS, Concord excludes its own
  TUN DNS servers from system upstreams. A DNS-over-HTTPS query on a pooled connection is retried only if unanswered.
- Linux `auto-route` works on kernels without IPv6. The Linux x86_64 binary and its Tailscale library run
  on CPUs without AVX again.
- Profile filters correctly parse literal characters in regular expression character classes.
- A download that fails while writing a temporary file closes it before reporting the error.

## 0.1.0

### Features

- First release. The [README](README.md) describes what Concord does, the platforms it runs on and how to download
  and verify it.
