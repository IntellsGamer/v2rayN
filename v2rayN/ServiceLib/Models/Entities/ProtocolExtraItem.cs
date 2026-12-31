namespace ServiceLib.Models.Entities;

public record ProtocolExtraItem
{
    public bool? Uot { get; init; }
    public string? CongestionControl { get; init; }

    // http outbound
    public string? HttpHeaders { get; init; }

    // vmess
    public string? AlterId { get; init; }
    public string? VmessSecurity { get; init; }

    // vless
    public string? Flow { get; init; }
    public string? VlessEncryption { get; init; }
    //public string? VisionSeed { get; init; }

    // shadowsocks
    //public string? PluginArgs { get; init; }
    public string? SsMethod { get; init; }

    // wireguard
    public string? WgPublicKey { get; init; }
    public string? WgPresharedKey { get; init; }
    public string? WgInterfaceAddress { get; init; }
    public string? WgReserved { get; init; }
    public int? WgMtu { get; init; }
    public string? WgDns { get; init; }

    // hysteria2
    public string? SalamanderPass { get; init; }
    public int? UpMbps { get; init; }
    public int? DownMbps { get; init; }
    public string? Ports { get; init; }
    public string? HopInterval { get; init; }
    // realm://<token>@<rendezvous-host>[:port]/<realm-name>?stun=<stun-host>[:port]&stun=<stun-host>[:port]...
    // example:
    // realm://public@realm.hy2.io/57f9be7c-2810-4f5b-8cb9-260bc84d6c90?stun=example.stun:3478&stun=example2.stun:3478
    public string? Hy2RealmUrl { get; init; }
    public string? GeckoMinPacketSize { get; init; }
    public string? GeckoMaxPacketSize { get; init; }

    // naiveproxy
    public int? InsecureConcurrency { get; init; }
    public bool? NaiveQuic { get; init; }

    // MASQUE
    public string? MasquePath { get; init; }
    public string? MasqueHeaders { get; init; }
    public string? WarpPublicKey { get; init; }
    public string? WarpPrivateKey { get; init; }
    public string? WarpAddress { get; init; }

    // snell
    public int? SnellVersion { get; init; }
    public string? SnellObfsMode { get; init; }
    public string? SnellObfsHost { get; init; }
    public string? SnellUserKey { get; init; }
    public bool? SnellReuse { get; init; }
    public string? SnellMode { get; init; }

    // mieru
    public string? MieruProtocol { get; init; }
    public string? MieruPortRange { get; init; }
    public string? MieruMultiplexing { get; init; }
    public string? MieruHandshakeMode { get; init; }

    // sudoku
    public string? SudokuAeadMethod { get; init; }
    public string? SudokuTableType { get; init; }
    public int? SudokuPaddingMin { get; init; }
    public int? SudokuPaddingMax { get; init; }

    // trusttunnel
    public bool? TrustTunnelQuic { get; init; }

    // ssh
    public string? SshPrivateKey { get; init; }
    public string? SshHostKey { get; init; }

    // juicity
    public string? JuicityPinnedCertSha { get; init; }

    // gooserelay; both are comma-joined lists
    public string? GooseScriptKeys { get; init; }
    public string? GooseSni { get; init; }

    // shadowtls; the profile password is the ShadowTLS password, the inner
    // Shadowsocks outbound carries its own method and password
    public int? ShadowTlsVersion { get; init; }
    public string? ShadowTlsInnerMethod { get; init; }
    public string? ShadowTlsInnerPassword { get; init; }

    // shadowsocksr
    public string? SsrMethod { get; init; }
    public string? SsrProtocol { get; init; }
    public string? SsrProtocolParam { get; init; }
    public string? SsrObfs { get; init; }
    public string? SsrObfsParam { get; init; }

    // dns tunnels (dnstt/masterdns/soar); the profile address is the tunnel
    // domain (masterdns: comma-joined domains) and the password field holds
    // the server key (dnstt pubkey, masterdns key, soar public key).
    // Resolvers are a comma-joined list; "auto" turns on resolver discovery.
    // DnsSmartPool null keeps the core default (pool on); false emits
    // smart_pool=false. DnsSocksPassword is the backend SOCKS password for
    // the dnstt outbound and for masterdns in tcp mode; the username is the
    // profile username.
    public string? DnsResolvers { get; init; }
    public bool? DnsSmartPool { get; init; }
    public string? DnsSocksPassword { get; init; }

    // dnstt
    public string? DnsttRecordType { get; init; }
    public string? DnsttUtls { get; init; }
    public int? DnsttMtu { get; init; }
    public double? DnsttRps { get; init; }
    public bool? DnsttCompat { get; init; }

    // masterdns
    public string? MasterDnsEncryption { get; init; }
    public string? MasterDnsMode { get; init; }
    public string? MasterDnsBalancing { get; init; }
    public int? MasterDnsPacketDuplication { get; init; }

    // soar
    public string? SoarTcp { get; init; }

    // psiphon; serverless, the address and port stay empty. The data
    // directory is generated under the app config folder, never stored.
    public string? PsiphonEgressRegion { get; init; }
    public string? PsiphonProtocolMode { get; init; }
    public string? PsiphonSponsorId { get; init; }
    public string? PsiphonPropagationChannelId { get; init; }
    public string? PsiphonConfig { get; init; }

    // tor; serverless, the address and port stay empty. Bridges are
    // newline-joined bridge lines. The data directory is generated
    // under the app config folder, never stored.
    public string? TorBridges { get; init; }
    public string? TorTransportPlugin { get; init; }
    public string? TorExitNodes { get; init; }
    public string? TorExecutablePath { get; init; }

    // warp endpoint; the profile address is an optional custom
    // Cloudflare endpoint ("auto"/"auto4"/"auto6" or empty lets
    // Cloudflare assign one) and the port its optional port. The core
    // registers a free account by itself; WarpLicense is an optional
    // WARP+ license key. Noise count/size/delay are ranges ("40-80")
    // as in a warp:// link (ifp/ifps/ifpd), WarpNoiseMode is ifpm.
    // WarpPublicKey/WarpPrivateKey/WarpAddress above belong to the
    // MASQUE profile type, not to this one.
    public string? WarpMode { get; init; }
    public string? WarpLicense { get; init; }
    public int? WarpMtu { get; init; }
    public string? WarpNoiseCount { get; init; }
    public string? WarpNoiseSize { get; init; }
    public string? WarpNoiseDelay { get; init; }
    public string? WarpNoiseMode { get; init; }
    public bool? WarpScanner { get; init; }
    public string? WarpVhttp { get; init; }

    // amneziawg endpoint; the WireGuard fields above carry the keys,
    // interface address, reserved bytes, MTU and DNS, the profile
    // address/port the peer endpoint and the password the private
    // key. These are the obfuscation values of the awg block; h1-h4
    // are a number or a "min-max" range, i1-i5 signature packets.
    public int? AwgJc { get; init; }
    public int? AwgJmin { get; init; }
    public int? AwgJmax { get; init; }
    public int? AwgS1 { get; init; }
    public int? AwgS2 { get; init; }
    public int? AwgS3 { get; init; }
    public int? AwgS4 { get; init; }
    public string? AwgH1 { get; init; }
    public string? AwgH2 { get; init; }
    public string? AwgH3 { get; init; }
    public string? AwgH4 { get; init; }
    public string? AwgI1 { get; init; }
    public string? AwgI2 { get; init; }
    public string? AwgI3 { get; init; }
    public string? AwgI4 { get; init; }
    public string? AwgI5 { get; init; }
    public string? AwgAllowedIps { get; init; }
    public int? AwgKeepalive { get; init; }

    // openvpn-client endpoint; the profile address/port are the first
    // remote and username/password the auth-user-pass credentials.
    // OvpnServers holds further remotes, comma-joined as
    // host:port[:proto]. Ca/cert/key and the tls-auth/tls-crypt keys
    // are PEM or static-key text as written in a .ovpn file. Cipher
    // is the .ovpn cipher directive; in TLS mode the core takes it
    // as data_ciphers_fallback, never as the static-key cipher.
    public string? OvpnNetwork { get; init; }
    public string? OvpnServers { get; init; }
    public string? OvpnCa { get; init; }
    public string? OvpnCert { get; init; }
    public string? OvpnKey { get; init; }
    public string? OvpnCipher { get; init; }
    public string? OvpnDataCiphers { get; init; }
    public string? OvpnAuth { get; init; }
    public string? OvpnTlsAuthKey { get; init; }
    public string? OvpnTlsCryptKey { get; init; }
    public string? OvpnTlsCryptV2Key { get; init; }
    public string? OvpnKeyDirection { get; init; }
    public string? OvpnRemoteCertTls { get; init; }
    public int? OvpnMtu { get; init; }

    // openconnect endpoint; the profile address/port/path are the
    // server URL parts and username/password the login. The cookie
    // is a session cookie from an earlier (possibly interactive)
    // login; the core cannot run SSO/browser flows itself.
    public string? OcFlavor { get; init; }
    public string? OcAuthGroup { get; init; }
    public string? OcCookie { get; init; }
    public string? OcCamouflageSecret { get; init; }
    public string? OcPath { get; init; }
    public bool? OcNoUdp { get; init; }
    public string? OcPin { get; init; }
    public string? OcCa { get; init; }
    public string? OcClientCert { get; init; }
    public string? OcClientKey { get; init; }
    public int? OcBaseMtu { get; init; }
    public string? OcTotpSecret { get; init; }

    // ikev2-client endpoint; username/password are the EAP
    // credentials, IkePsk the pre-shared key. Ca/client cert/key are
    // PEM text for certificate authentication.
    public string? IkePsk { get; init; }
    public string? IkeLocalId { get; init; }
    public string? IkeRemoteId { get; init; }
    public string? IkeCa { get; init; }
    public string? IkeClientCert { get; init; }
    public string? IkeClientKey { get; init; }
    public string? IkeTransport { get; init; }

    // sstp-client endpoint; username/password are the PPP
    // credentials. Auth methods are comma-joined.
    public string? SstpAuthMethods { get; init; }
    public bool? SstpMppe { get; init; }
    public string? SstpHost { get; init; }
    public string? SstpPath { get; init; }
    public string? SstpIdentity { get; init; }
    public string? SstpCa { get; init; }
    public string? SstpClientCert { get; init; }
    public string? SstpClientKey { get; init; }

    // tailscale endpoint; serverless, the address and port stay
    // empty. The state directory is generated under the app config
    // folder at config time, never stored. Without an auth key the
    // core can only reuse an existing login state; the interactive
    // browser login is not part of a profile.
    public string? TsAuthKey { get; init; }
    public string? TsControlUrl { get; init; }
    public string? TsHostname { get; init; }
    public string? TsExitNode { get; init; }
    public bool? TsExitNodeAllowLan { get; init; }
    public bool? TsAcceptRoutes { get; init; }
    public bool? TsEphemeral { get; init; }
    public string? TsAdvertiseRoutes { get; init; }
    public string? TsAdvertiseTags { get; init; }
    public bool? TsAdvertiseExitNode { get; init; }

    // bond outbound; the profile has no address or port of its own.
    // BondLegs is one leg per line: either a share link of another
    // profile (self-contained, travels in a bond:// link) or the
    // remarks of an existing profile, resolved at config time. The
    // ratio and count lists are comma-joined numbers parallel to the
    // legs; an empty ratio list splits evenly. Download and upload
    // ratios must each add up to 100 counting each leg's count.
    public string? BondLegs { get; init; }
    public string? BondDownloadRatios { get; init; }
    public string? BondUploadRatios { get; init; }
    public string? BondCounts { get; init; }

    // call outbound; the profile has no address or port of its own,
    // the platform and join link address the call. Cookies are the
    // browser-exported JSON list ([{"name":…,"value":…}]) or a
    // "name=value; name=value" header; the outbound joins as a guest
    // and the core does not use them there, they are kept so a
    // profile can carry them. CredentialsPath is a plain file name
    // the core keeps a login in, never a path.
    public string? CallPlatform { get; init; }
    public string? CallJoinLink { get; init; }
    public string? CallMode { get; init; }
    public string? CallCookies { get; init; }
    public int? CallReadBuffer { get; init; }
    public int? CallMaxBufferedAmount { get; init; }
    public long? CallMemoryLimit { get; init; }
    public string? CallCredentialsPath { get; init; }

    // group profile
    public string? GroupType { get; init; }
    public string? ChildItems { get; init; }
    public string? SubChildItems { get; init; }
    public string? Filter { get; init; }
    public EMultipleLoad? MultipleLoad { get; init; }

    // custom outbound
    public bool? IsSingboxEndpoint { get; init; }
}
