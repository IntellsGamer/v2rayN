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

    // group profile
    public string? GroupType { get; init; }
    public string? ChildItems { get; init; }
    public string? SubChildItems { get; init; }
    public string? Filter { get; init; }
    public EMultipleLoad? MultipleLoad { get; init; }

    // custom outbound
    public bool? IsSingboxEndpoint { get; init; }
}
