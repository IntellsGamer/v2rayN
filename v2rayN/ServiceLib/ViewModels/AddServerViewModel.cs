namespace ServiceLib.ViewModels;

public partial class AddServerViewModel : MyReactiveObject, ICloseable
{
    public event EventHandler? RequestClose;

    [Reactive]
    public partial ProfileItem SelectedSource { get; set; }

    [Reactive]
    public partial string? CoreType { get; set; }

    [Reactive]
    public partial bool AllowInsecure { get; set; }

    private bool _muxAutoEnabledByXdrive;

    [Reactive]
    public partial string Cert { get; set; }

    [Reactive]
    public partial string CertTip { get; set; }

    [Reactive]
    public partial string CertSha { get; set; }

    [Reactive]
    public partial string SalamanderPass { get; set; }

    [Reactive]
    public partial int AlterId { get; set; }

    [Reactive]
    public partial string Ports { get; set; }

    [Reactive]
    public partial int? UpMbps { get; set; }

    [Reactive]
    public partial int? DownMbps { get; set; }

    [Reactive]
    public partial string HopInterval { get; set; }

    [Reactive]
    public partial string Flow { get; set; }

    [Reactive]
    public partial string VmessSecurity { get; set; }

    [Reactive]
    public partial string VlessEncryption { get; set; }

    [Reactive]
    public partial string SsMethod { get; set; }

    [Reactive]
    public partial string WgPublicKey { get; set; }

    [Reactive]
    public partial string WgPresharedKey { get; set; }

    [Reactive]
    public partial string WgInterfaceAddress { get; set; }

    [Reactive]
    public partial string WgReserved { get; set; }

    [Reactive]
    public partial int WgMtu { get; set; }

    [Reactive]
    public partial string WgDns { get; set; }

    [Reactive]
    public partial bool Uot { get; set; }

    [Reactive]
    public partial string CongestionControl { get; set; }

    [Reactive]
    public partial int? InsecureConcurrency { get; set; }

    [Reactive]
    public partial bool NaiveQuic { get; set; }

    [Reactive]
    public partial string SnellVersion { get; set; }

    [Reactive]
    public partial string SnellObfsMode { get; set; }

    [Reactive]
    public partial string SnellObfsHost { get; set; }

    [Reactive]
    public partial string SnellUserKey { get; set; }

    [Reactive]
    public partial bool SnellReuse { get; set; }

    [Reactive]
    public partial string SnellMode { get; set; }

    [Reactive]
    public partial string MieruProtocol { get; set; }

    [Reactive]
    public partial string MieruPortRange { get; set; }

    [Reactive]
    public partial string MieruMultiplexing { get; set; }

    [Reactive]
    public partial string MieruHandshakeMode { get; set; }

    [Reactive]
    public partial string SudokuAeadMethod { get; set; }

    [Reactive]
    public partial string SudokuTableType { get; set; }

    [Reactive]
    public partial int? SudokuPaddingMin { get; set; }

    [Reactive]
    public partial int? SudokuPaddingMax { get; set; }

    [Reactive]
    public partial bool TrustTunnelQuic { get; set; }

    [Reactive]
    public partial string SshPrivateKey { get; set; }

    [Reactive]
    public partial string SshHostKey { get; set; }

    [Reactive]
    public partial string JuicityPinnedCertSha { get; set; }

    [Reactive]
    public partial string GooseScriptKeys { get; set; }

    [Reactive]
    public partial string GooseSni { get; set; }

    [Reactive]
    public partial string ShadowTlsVersion { get; set; }

    [Reactive]
    public partial string ShadowTlsInnerMethod { get; set; }

    [Reactive]
    public partial string ShadowTlsInnerPassword { get; set; }

    [Reactive]
    public partial string SsrMethod { get; set; }

    [Reactive]
    public partial string SsrProtocol { get; set; }

    [Reactive]
    public partial string SsrProtocolParam { get; set; }

    [Reactive]
    public partial string SsrObfs { get; set; }

    [Reactive]
    public partial string SsrObfsParam { get; set; }

    [Reactive]
    public partial string DnsResolvers { get; set; }

    [Reactive]
    public partial bool DnsSmartPool { get; set; }

    [Reactive]
    public partial string DnsSocksPassword { get; set; }

    [Reactive]
    public partial string DnsttRecordType { get; set; }

    [Reactive]
    public partial string DnsttUtls { get; set; }

    [Reactive]
    public partial string DnsttMtu { get; set; }

    [Reactive]
    public partial string DnsttRps { get; set; }

    [Reactive]
    public partial bool DnsttCompat { get; set; }

    [Reactive]
    public partial string MasterDnsEncryption { get; set; }

    [Reactive]
    public partial string MasterDnsMode { get; set; }

    [Reactive]
    public partial string MasterDnsBalancing { get; set; }

    [Reactive]
    public partial string MasterDnsPacketDuplication { get; set; }

    [Reactive]
    public partial string SoarTcp { get; set; }

    [Reactive]
    public partial string PsiphonEgressRegion { get; set; }

    [Reactive]
    public partial string PsiphonProtocolMode { get; set; }

    [Reactive]
    public partial string PsiphonSponsorId { get; set; }

    [Reactive]
    public partial string PsiphonPropagationChannelId { get; set; }

    [Reactive]
    public partial string PsiphonConfig { get; set; }

    [Reactive]
    public partial string TorBridges { get; set; }

    [Reactive]
    public partial string TorTransportPlugin { get; set; }

    [Reactive]
    public partial string TorExitNodes { get; set; }

    [Reactive]
    public partial string TorExecutablePath { get; set; }

    [Reactive]
    public partial string WarpMode { get; set; }

    [Reactive]
    public partial string WarpLicense { get; set; }

    [Reactive]
    public partial string WarpMtu { get; set; }

    [Reactive]
    public partial string WarpNoiseCount { get; set; }

    [Reactive]
    public partial string WarpNoiseSize { get; set; }

    [Reactive]
    public partial string WarpNoiseDelay { get; set; }

    [Reactive]
    public partial string WarpNoiseMode { get; set; }

    [Reactive]
    public partial bool WarpScanner { get; set; }

    [Reactive]
    public partial string WarpVhttp { get; set; }

    [Reactive]
    public partial string AwgJc { get; set; }

    [Reactive]
    public partial string AwgJmin { get; set; }

    [Reactive]
    public partial string AwgJmax { get; set; }

    [Reactive]
    public partial string AwgS1 { get; set; }

    [Reactive]
    public partial string AwgS2 { get; set; }

    [Reactive]
    public partial string AwgS3 { get; set; }

    [Reactive]
    public partial string AwgS4 { get; set; }

    [Reactive]
    public partial string AwgH1 { get; set; }

    [Reactive]
    public partial string AwgH2 { get; set; }

    [Reactive]
    public partial string AwgH3 { get; set; }

    [Reactive]
    public partial string AwgH4 { get; set; }

    [Reactive]
    public partial string AwgI1 { get; set; }

    [Reactive]
    public partial string AwgAllowedIps { get; set; }

    [Reactive]
    public partial string AwgKeepalive { get; set; }

    [Reactive]
    public partial string OvpnNetwork { get; set; }

    [Reactive]
    public partial string OvpnServers { get; set; }

    [Reactive]
    public partial string OvpnCa { get; set; }

    [Reactive]
    public partial string OvpnCert { get; set; }

    [Reactive]
    public partial string OvpnKey { get; set; }

    [Reactive]
    public partial string OvpnCipher { get; set; }

    [Reactive]
    public partial string OvpnDataCiphers { get; set; }

    [Reactive]
    public partial string OvpnAuth { get; set; }

    [Reactive]
    public partial string OvpnTlsAuthKey { get; set; }

    [Reactive]
    public partial string OvpnTlsCryptKey { get; set; }

    [Reactive]
    public partial string OvpnKeyDirection { get; set; }

    [Reactive]
    public partial string OcFlavor { get; set; }

    [Reactive]
    public partial string OcAuthGroup { get; set; }

    [Reactive]
    public partial string OcCookie { get; set; }

    [Reactive]
    public partial string OcCamouflageSecret { get; set; }

    [Reactive]
    public partial string OcPath { get; set; }

    [Reactive]
    public partial bool OcNoUdp { get; set; }

    [Reactive]
    public partial string OcPin { get; set; }

    [Reactive]
    public partial string OcCa { get; set; }

    [Reactive]
    public partial string OcClientCert { get; set; }

    [Reactive]
    public partial string OcClientKey { get; set; }

    [Reactive]
    public partial string OcBaseMtu { get; set; }

    [Reactive]
    public partial string OcTotpSecret { get; set; }

    [Reactive]
    public partial string IkePsk { get; set; }

    [Reactive]
    public partial string IkeLocalId { get; set; }

    [Reactive]
    public partial string IkeRemoteId { get; set; }

    [Reactive]
    public partial string IkeCa { get; set; }

    [Reactive]
    public partial string IkeClientCert { get; set; }

    [Reactive]
    public partial string IkeClientKey { get; set; }

    [Reactive]
    public partial string IkeTransport { get; set; }

    [Reactive]
    public partial string SstpAuthMethods { get; set; }

    [Reactive]
    public partial bool SstpMppe { get; set; }

    [Reactive]
    public partial string SstpHost { get; set; }

    [Reactive]
    public partial string SstpPath { get; set; }

    [Reactive]
    public partial string SstpIdentity { get; set; }

    [Reactive]
    public partial string SstpCa { get; set; }

    [Reactive]
    public partial string SstpClientCert { get; set; }

    [Reactive]
    public partial string SstpClientKey { get; set; }

    [Reactive]
    public partial string TsAuthKey { get; set; }

    [Reactive]
    public partial string TsControlUrl { get; set; }

    [Reactive]
    public partial string TsHostname { get; set; }

    [Reactive]
    public partial string TsExitNode { get; set; }

    [Reactive]
    public partial bool TsExitNodeAllowLan { get; set; }

    [Reactive]
    public partial bool TsAcceptRoutes { get; set; }

    [Reactive]
    public partial bool TsEphemeral { get; set; }

    [Reactive]
    public partial string TsAdvertiseRoutes { get; set; }

    [Reactive]
    public partial string TsAdvertiseTags { get; set; }

    [Reactive]
    public partial bool TsAdvertiseExitNode { get; set; }

    [Reactive]
    public partial string BondLegs { get; set; }

    [Reactive]
    public partial string BondDownloadRatios { get; set; }

    [Reactive]
    public partial string BondUploadRatios { get; set; }

    [Reactive]
    public partial string BondCounts { get; set; }

    [Reactive]
    public partial string CallPlatform { get; set; }

    [Reactive]
    public partial string CallJoinLink { get; set; }

    [Reactive]
    public partial string CallMode { get; set; }

    [Reactive]
    public partial string CallCookies { get; set; }

    [Reactive]
    public partial string CallReadBuffer { get; set; }

    [Reactive]
    public partial string CallMaxBufferedAmount { get; set; }

    [Reactive]
    public partial string CallMemoryLimit { get; set; }

    [Reactive]
    public partial string CallCredentialsPath { get; set; }

    [Reactive]
    public partial string HttpHeadersJson { get; set; }

    [Reactive]
    public partial string Hy2RealmUrl { get; set; }

    [Reactive]
    public partial int GeckoMinPacketSize { get; set; }

    [Reactive]
    public partial int GeckoMaxPacketSize { get; set; }

    [Reactive]
    public partial string MasquePath { get; set; }

    [Reactive]
    public partial string MasqueHeaders { get; set; }

    [Reactive]
    public partial string WarpPublicKey { get; set; }

    [Reactive]
    public partial string WarpPrivateKey { get; set; }

    [Reactive]
    public partial string WarpAddress { get; set; }

    [Reactive]
    public partial string Network { get; set; }

    [Reactive]
    public partial string RawHeaderType { get; set; }

    [Reactive]
    public partial string Host { get; set; }

    [Reactive]
    public partial string Path { get; set; }

    [Reactive]
    public partial string XhttpMode { get; set; }

    [Reactive]
    public partial string XhttpExtra { get; set; }

    [Reactive]
    public partial string GrpcAuthority { get; set; }

    [Reactive]
    public partial string GrpcServiceName { get; set; }

    [Reactive]
    public partial string GrpcMode { get; set; }

    [Reactive]
    public partial string KcpHeaderType { get; set; }

    [Reactive]
    public partial string KcpSeed { get; set; }

    [Reactive]
    public partial int? KcpMtu { get; set; }

    [Reactive]
    public partial string XdriveProvider { get; set; }

    [Reactive]
    public partial string XdriveService { get; set; }

    [Reactive]
    public partial string XdriveRemoteFolder { get; set; }

    [Reactive]
    public partial string XdriveSecrets { get; set; }

    [Reactive]
    public partial string XdriveS3Endpoint { get; set; }

    [Reactive]
    public partial string XdriveS3Region { get; set; }

    [Reactive]
    public partial string XdriveS3Bucket { get; set; }

    [Reactive]
    public partial bool? XdriveS3PathStyle { get; set; }

    [Reactive]
    public partial string XdriveExtra { get; set; }

    [Reactive]
    public partial bool MuxEnabled4Ray { get; set; }

    [Reactive]
    public partial int? MuxMaxInnerConns4Ray { get; set; }

    [Reactive]
    public partial int? MuxXudpMaxInnerConns4Ray { get; set; }

    [Reactive]
    public partial string? MuxXudpProxyUDP4434Ray { get; set; }

    [Reactive]
    public partial int? MuxMaxReuseTimes4Ray { get; set; }

    [Reactive]
    public partial int? MuxXudpMaxReuseTimes4Ray { get; set; }

    [Reactive]
    public partial bool MuxEnabled4Box { get; set; }

    [Reactive]
    public partial string? MuxProtocol4Box { get; set; }

    [Reactive]
    public partial int? MuxMaxConnections4Box { get; set; }

    [Reactive]
    public partial int? MuxMinStreams4Box { get; set; }

    [Reactive]
    public partial int? MuxMaxStreams4Box { get; set; }

    [Reactive]
    public partial bool MuxPadding4Box { get; set; }

    public string TransportHeaderType
    {
        get => SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.raw) => RawHeaderType,
            nameof(ETransport.kcp) => KcpHeaderType,
            nameof(ETransport.xhttp) => XhttpMode,
            nameof(ETransport.grpc) => GrpcMode,
            nameof(ETransport.xdrive) => XdriveService,
            _ => string.Empty,
        };
        set
        {
            switch (SelectedSource.GetNetwork())
            {
                case nameof(ETransport.raw):
                    RawHeaderType = value;
                    break;

                case nameof(ETransport.kcp):
                    KcpHeaderType = value;
                    break;

                case nameof(ETransport.xhttp):
                    XhttpMode = value;
                    break;

                case nameof(ETransport.grpc):
                    GrpcMode = value;
                    break;

                case nameof(ETransport.xdrive):
                    XdriveService = value;
                    break;
            }
            this.RaisePropertyChanged();
        }
    }

    public string TransportHost
    {
        get => SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.raw) => Host,
            nameof(ETransport.ws) => Host,
            nameof(ETransport.httpupgrade) => Host,
            nameof(ETransport.xhttp) => Host,
            nameof(ETransport.grpc) => GrpcAuthority,
            nameof(ETransport.xdrive) => XdriveS3Endpoint,
            _ => string.Empty,
        };
        set
        {
            switch (SelectedSource.GetNetwork())
            {
                case nameof(ETransport.raw):
                case nameof(ETransport.ws):
                case nameof(ETransport.httpupgrade):
                case nameof(ETransport.xhttp):
                    Host = value;
                    break;

                case nameof(ETransport.grpc):
                    GrpcAuthority = value;
                    break;

                case nameof(ETransport.xdrive):
                    XdriveS3Endpoint = value;
                    break;
            }
            this.RaisePropertyChanged();
        }
    }

    public string TransportPath
    {
        get => SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.kcp) => KcpSeed,
            nameof(ETransport.ws) => Path,
            nameof(ETransport.httpupgrade) => Path,
            nameof(ETransport.xhttp) => Path,
            nameof(ETransport.grpc) => GrpcServiceName,
            nameof(ETransport.xdrive) => XdriveRemoteFolder,
            _ => string.Empty,
        };
        set
        {
            switch (SelectedSource.GetNetwork())
            {
                case nameof(ETransport.kcp):
                    KcpSeed = value;
                    break;

                case nameof(ETransport.ws):
                case nameof(ETransport.httpupgrade):
                case nameof(ETransport.xhttp):
                    Path = value;
                    break;

                case nameof(ETransport.grpc):
                    GrpcServiceName = value;
                    break;

                case nameof(ETransport.xdrive):
                    XdriveRemoteFolder = value;
                    break;
            }
            this.RaisePropertyChanged();
        }
    }

    public string TransportExtraText
    {
        get => SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.xhttp) => XhttpExtra,
            nameof(ETransport.xdrive) => XdriveExtra,
            _ => string.Empty,
        };
        set
        {
            switch (SelectedSource.GetNetwork())
            {
                case nameof(ETransport.xhttp):
                    XhttpExtra = value;
                    break;

                case nameof(ETransport.xdrive):
                    XdriveExtra = value;
                    break;
            }
            this.RaisePropertyChanged();
        }
    }

    public ReactiveCommand<RxVoid, RxVoid> FetchCertCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> FetchCertChainCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> SaveCmd { get; }

    public AddServerViewModel(ProfileItem profileItem)
    {
        _config = ConfigTextHandler.Config;

        FetchCertCmd = ReactiveCommand.CreateFromTask(async () =>
        {
            await FetchCert();
        });
        FetchCertChainCmd = ReactiveCommand.CreateFromTask(async () =>
        {
            await FetchCertChain();
        });
        SaveCmd = ReactiveCommand.CreateFromTask(async () =>
        {
            await SaveServerAsync();
        });
        this.WhenAnyValue(x => x.Cert)
            .Subscribe(_ => UpdateCertTip());

        this.WhenAnyValue(x => x.CertSha)
            .Subscribe(_ => UpdateCertTip());

        this.WhenAnyValue(x => x.Network)
            .Subscribe(network =>
            {
                if (SelectedSource != null && !network.IsNullOrEmpty())
                {
                    SelectedSource.Network = network;
                }
                if (network == nameof(ETransport.xdrive))
                {
                    if (!MuxEnabled4Ray)
                    {
                        MuxEnabled4Ray = true;
                        _muxAutoEnabledByXdrive = true;
                    }
                }
                else if (_muxAutoEnabledByXdrive)
                {
                    MuxEnabled4Ray = false;
                    _muxAutoEnabledByXdrive = false;
                }
                this.RaisePropertyChanged(nameof(TransportHeaderType));
                this.RaisePropertyChanged(nameof(TransportHost));
                this.RaisePropertyChanged(nameof(TransportPath));
                this.RaisePropertyChanged(nameof(TransportExtraText));
            });

        this.WhenAnyValue(x => x.Cert)
            .Subscribe(_ => UpdateCertSha());

        this.WhenAnyValue(x => x.XdriveProvider)
            .Where(p => p.IsNotEmpty())
            .Subscribe(provider =>
            {
                ApplyXdriveProviderPreset(provider);
            });

        if (profileItem.IndexId.IsNullOrEmpty())
        {
            profileItem.Network = Global.DefaultNetwork;
            profileItem.StreamSecurity = "";
            SelectedSource = profileItem;
        }
        else
        {
            SelectedSource = JsonUtils.DeepCopy(profileItem);
        }

        var muxExtra = SelectedSource?.GetMuxExtra() ?? new();
        MuxEnabled4Ray = muxExtra.Xray?.Enabled ?? false;
        MuxMaxInnerConns4Ray = muxExtra.Xray?.MaxInnerConns ?? _config.Mux4RayUIItem?.MaxInnerConns;
        MuxXudpMaxInnerConns4Ray = muxExtra.Xray?.XudpMaxInnerConns ?? _config.Mux4RayUIItem?.XudpMaxInnerConns;
        MuxXudpProxyUDP4434Ray = muxExtra.Xray?.XudpProxyUDP443 ?? _config.Mux4RayUIItem?.XudpProxyUDP443;
        MuxMaxReuseTimes4Ray = muxExtra.Xray?.MaxReuseTimes ?? _config.Mux4RayUIItem?.MaxReuseTimes;
        MuxXudpMaxReuseTimes4Ray = muxExtra.Xray?.XudpMaxReuseTimes ?? _config.Mux4RayUIItem?.XudpMaxReuseTimes;
        MuxEnabled4Box = muxExtra.SingBox?.Enabled ?? false;
        MuxProtocol4Box = muxExtra.SingBox?.Protocol ?? _config.Mux4SboxUIItem?.Protocol;
        MuxMaxConnections4Box = muxExtra.SingBox?.MaxConnections ?? _config.Mux4SboxUIItem?.MaxConnections;
        MuxMinStreams4Box = muxExtra.SingBox?.MinStreams ?? _config.Mux4SboxUIItem?.MinStreams;
        MuxMaxStreams4Box = muxExtra.SingBox?.MaxStreams ?? _config.Mux4SboxUIItem?.MaxStreams;
        MuxPadding4Box = muxExtra.SingBox?.Padding ?? _config.Mux4SboxUIItem?.Padding ?? false;

        CoreType = SelectedSource?.CoreType?.ToString();
        AllowInsecure = SelectedSource?.GetAllowInsecure() == true;
        Network = SelectedSource?.Network ?? Global.DefaultNetwork;
        Cert = SelectedSource?.Cert ?? string.Empty;
        CertSha = SelectedSource?.CertSha ?? string.Empty;

        var protocolExtra = SelectedSource?.GetProtocolExtra() ?? new();
        Ports = protocolExtra.Ports ?? string.Empty;
        AlterId = int.TryParse(protocolExtra.AlterId, out var result) ? result : 0;
        Flow = protocolExtra.Flow ?? string.Empty;
        SalamanderPass = protocolExtra.SalamanderPass ?? string.Empty;
        UpMbps = protocolExtra.UpMbps;
        DownMbps = protocolExtra.DownMbps;
        HopInterval = protocolExtra.HopInterval ?? string.Empty;
        VmessSecurity = protocolExtra.VmessSecurity?.IsNullOrEmpty() == false ? protocolExtra.VmessSecurity : Global.DefaultSecurity;
        VlessEncryption = protocolExtra.VlessEncryption?.IsNullOrEmpty() == false ? protocolExtra.VlessEncryption : Global.None;
        SsMethod = protocolExtra.SsMethod ?? string.Empty;
        WgPublicKey = protocolExtra.WgPublicKey ?? string.Empty;
        WgPresharedKey = protocolExtra.WgPresharedKey ?? string.Empty;
        WgInterfaceAddress = protocolExtra.WgInterfaceAddress ?? string.Empty;
        WgReserved = protocolExtra.WgReserved ?? string.Empty;
        WgMtu = protocolExtra.WgMtu ?? 1280;
        WgDns = protocolExtra.WgDns ?? string.Empty;
        Uot = protocolExtra.Uot ?? false;
        CongestionControl = protocolExtra.CongestionControl ?? string.Empty;
        InsecureConcurrency = protocolExtra.InsecureConcurrency > 0 ? protocolExtra.InsecureConcurrency : null;
        NaiveQuic = protocolExtra.NaiveQuic ?? false;
        SnellVersion = protocolExtra.SnellVersion?.ToString() ?? string.Empty;
        SnellObfsMode = protocolExtra.SnellObfsMode ?? string.Empty;
        SnellObfsHost = protocolExtra.SnellObfsHost ?? string.Empty;
        SnellUserKey = protocolExtra.SnellUserKey ?? string.Empty;
        SnellReuse = protocolExtra.SnellReuse ?? false;
        SnellMode = protocolExtra.SnellMode ?? string.Empty;
        MieruProtocol = protocolExtra.MieruProtocol ?? string.Empty;
        MieruPortRange = protocolExtra.MieruPortRange ?? string.Empty;
        MieruMultiplexing = protocolExtra.MieruMultiplexing ?? string.Empty;
        MieruHandshakeMode = protocolExtra.MieruHandshakeMode ?? string.Empty;
        SudokuAeadMethod = protocolExtra.SudokuAeadMethod ?? string.Empty;
        SudokuTableType = protocolExtra.SudokuTableType ?? string.Empty;
        SudokuPaddingMin = protocolExtra.SudokuPaddingMin > 0 ? protocolExtra.SudokuPaddingMin : null;
        SudokuPaddingMax = protocolExtra.SudokuPaddingMax > 0 ? protocolExtra.SudokuPaddingMax : null;
        TrustTunnelQuic = protocolExtra.TrustTunnelQuic ?? false;
        SshPrivateKey = protocolExtra.SshPrivateKey ?? string.Empty;
        SshHostKey = protocolExtra.SshHostKey ?? string.Empty;
        JuicityPinnedCertSha = protocolExtra.JuicityPinnedCertSha ?? string.Empty;
        GooseScriptKeys = protocolExtra.GooseScriptKeys ?? string.Empty;
        GooseSni = protocolExtra.GooseSni ?? string.Empty;
        ShadowTlsVersion = protocolExtra.ShadowTlsVersion?.ToString() ?? string.Empty;
        ShadowTlsInnerMethod = protocolExtra.ShadowTlsInnerMethod ?? string.Empty;
        ShadowTlsInnerPassword = protocolExtra.ShadowTlsInnerPassword ?? string.Empty;
        SsrMethod = protocolExtra.SsrMethod ?? string.Empty;
        SsrProtocol = protocolExtra.SsrProtocol ?? string.Empty;
        SsrProtocolParam = protocolExtra.SsrProtocolParam ?? string.Empty;
        SsrObfs = protocolExtra.SsrObfs ?? string.Empty;
        SsrObfsParam = protocolExtra.SsrObfsParam ?? string.Empty;
        DnsResolvers = protocolExtra.DnsResolvers ?? string.Empty;
        DnsSmartPool = protocolExtra.DnsSmartPool != false;
        DnsSocksPassword = protocolExtra.DnsSocksPassword ?? string.Empty;
        DnsttRecordType = protocolExtra.DnsttRecordType ?? string.Empty;
        DnsttUtls = protocolExtra.DnsttUtls ?? string.Empty;
        DnsttMtu = protocolExtra.DnsttMtu?.ToString() ?? string.Empty;
        DnsttRps = protocolExtra.DnsttRps?.ToString(
            System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty;
        DnsttCompat = protocolExtra.DnsttCompat ?? false;
        MasterDnsEncryption = protocolExtra.MasterDnsEncryption ?? string.Empty;
        MasterDnsMode = protocolExtra.MasterDnsMode ?? string.Empty;
        MasterDnsBalancing = protocolExtra.MasterDnsBalancing ?? string.Empty;
        MasterDnsPacketDuplication = protocolExtra.MasterDnsPacketDuplication?.ToString() ?? string.Empty;
        SoarTcp = protocolExtra.SoarTcp ?? string.Empty;
        PsiphonEgressRegion = protocolExtra.PsiphonEgressRegion ?? string.Empty;
        PsiphonProtocolMode = protocolExtra.PsiphonProtocolMode ?? string.Empty;
        PsiphonSponsorId = protocolExtra.PsiphonSponsorId ?? string.Empty;
        PsiphonPropagationChannelId = protocolExtra.PsiphonPropagationChannelId ?? string.Empty;
        PsiphonConfig = protocolExtra.PsiphonConfig ?? string.Empty;
        TorBridges = protocolExtra.TorBridges ?? string.Empty;
        TorTransportPlugin = protocolExtra.TorTransportPlugin ?? string.Empty;
        TorExitNodes = protocolExtra.TorExitNodes ?? string.Empty;
        TorExecutablePath = protocolExtra.TorExecutablePath ?? string.Empty;
        WarpMode = protocolExtra.WarpMode ?? string.Empty;
        WarpLicense = protocolExtra.WarpLicense ?? string.Empty;
        WarpMtu = protocolExtra.WarpMtu?.ToString() ?? string.Empty;
        WarpNoiseCount = protocolExtra.WarpNoiseCount ?? string.Empty;
        WarpNoiseSize = protocolExtra.WarpNoiseSize ?? string.Empty;
        WarpNoiseDelay = protocolExtra.WarpNoiseDelay ?? string.Empty;
        WarpNoiseMode = protocolExtra.WarpNoiseMode ?? string.Empty;
        WarpScanner = protocolExtra.WarpScanner ?? false;
        WarpVhttp = protocolExtra.WarpVhttp ?? string.Empty;
        AwgJc = protocolExtra.AwgJc?.ToString() ?? string.Empty;
        AwgJmin = protocolExtra.AwgJmin?.ToString() ?? string.Empty;
        AwgJmax = protocolExtra.AwgJmax?.ToString() ?? string.Empty;
        AwgS1 = protocolExtra.AwgS1?.ToString() ?? string.Empty;
        AwgS2 = protocolExtra.AwgS2?.ToString() ?? string.Empty;
        AwgS3 = protocolExtra.AwgS3?.ToString() ?? string.Empty;
        AwgS4 = protocolExtra.AwgS4?.ToString() ?? string.Empty;
        AwgH1 = protocolExtra.AwgH1 ?? string.Empty;
        AwgH2 = protocolExtra.AwgH2 ?? string.Empty;
        AwgH3 = protocolExtra.AwgH3 ?? string.Empty;
        AwgH4 = protocolExtra.AwgH4 ?? string.Empty;
        AwgI1 = protocolExtra.AwgI1 ?? string.Empty;
        AwgAllowedIps = protocolExtra.AwgAllowedIps ?? string.Empty;
        AwgKeepalive = protocolExtra.AwgKeepalive?.ToString() ?? string.Empty;
        OvpnNetwork = protocolExtra.OvpnNetwork ?? string.Empty;
        OvpnServers = protocolExtra.OvpnServers ?? string.Empty;
        OvpnCa = protocolExtra.OvpnCa ?? string.Empty;
        OvpnCert = protocolExtra.OvpnCert ?? string.Empty;
        OvpnKey = protocolExtra.OvpnKey ?? string.Empty;
        OvpnCipher = protocolExtra.OvpnCipher ?? string.Empty;
        OvpnDataCiphers = protocolExtra.OvpnDataCiphers ?? string.Empty;
        OvpnAuth = protocolExtra.OvpnAuth ?? string.Empty;
        OvpnTlsAuthKey = protocolExtra.OvpnTlsAuthKey ?? string.Empty;
        OvpnTlsCryptKey = protocolExtra.OvpnTlsCryptKey ?? string.Empty;
        OvpnKeyDirection = protocolExtra.OvpnKeyDirection ?? string.Empty;
        OcFlavor = protocolExtra.OcFlavor ?? string.Empty;
        OcAuthGroup = protocolExtra.OcAuthGroup ?? string.Empty;
        OcCookie = protocolExtra.OcCookie ?? string.Empty;
        OcCamouflageSecret = protocolExtra.OcCamouflageSecret ?? string.Empty;
        OcPath = protocolExtra.OcPath ?? string.Empty;
        OcNoUdp = protocolExtra.OcNoUdp ?? false;
        OcPin = protocolExtra.OcPin ?? string.Empty;
        OcCa = protocolExtra.OcCa ?? string.Empty;
        OcClientCert = protocolExtra.OcClientCert ?? string.Empty;
        OcClientKey = protocolExtra.OcClientKey ?? string.Empty;
        OcBaseMtu = protocolExtra.OcBaseMtu?.ToString() ?? string.Empty;
        OcTotpSecret = protocolExtra.OcTotpSecret ?? string.Empty;
        IkePsk = protocolExtra.IkePsk ?? string.Empty;
        IkeLocalId = protocolExtra.IkeLocalId ?? string.Empty;
        IkeRemoteId = protocolExtra.IkeRemoteId ?? string.Empty;
        IkeCa = protocolExtra.IkeCa ?? string.Empty;
        IkeClientCert = protocolExtra.IkeClientCert ?? string.Empty;
        IkeClientKey = protocolExtra.IkeClientKey ?? string.Empty;
        IkeTransport = protocolExtra.IkeTransport ?? string.Empty;
        SstpAuthMethods = protocolExtra.SstpAuthMethods ?? string.Empty;
        SstpMppe = protocolExtra.SstpMppe ?? false;
        SstpHost = protocolExtra.SstpHost ?? string.Empty;
        SstpPath = protocolExtra.SstpPath ?? string.Empty;
        SstpIdentity = protocolExtra.SstpIdentity ?? string.Empty;
        SstpCa = protocolExtra.SstpCa ?? string.Empty;
        SstpClientCert = protocolExtra.SstpClientCert ?? string.Empty;
        SstpClientKey = protocolExtra.SstpClientKey ?? string.Empty;
        TsAuthKey = protocolExtra.TsAuthKey ?? string.Empty;
        TsControlUrl = protocolExtra.TsControlUrl ?? string.Empty;
        TsHostname = protocolExtra.TsHostname ?? string.Empty;
        TsExitNode = protocolExtra.TsExitNode ?? string.Empty;
        TsExitNodeAllowLan = protocolExtra.TsExitNodeAllowLan ?? false;
        TsAcceptRoutes = protocolExtra.TsAcceptRoutes ?? false;
        TsEphemeral = protocolExtra.TsEphemeral ?? false;
        TsAdvertiseRoutes = protocolExtra.TsAdvertiseRoutes ?? string.Empty;
        TsAdvertiseTags = protocolExtra.TsAdvertiseTags ?? string.Empty;
        TsAdvertiseExitNode = protocolExtra.TsAdvertiseExitNode ?? false;
        BondLegs = protocolExtra.BondLegs ?? string.Empty;
        BondDownloadRatios = protocolExtra.BondDownloadRatios ?? string.Empty;
        BondUploadRatios = protocolExtra.BondUploadRatios ?? string.Empty;
        BondCounts = protocolExtra.BondCounts ?? string.Empty;
        CallPlatform = protocolExtra.CallPlatform ?? string.Empty;
        CallJoinLink = protocolExtra.CallJoinLink ?? string.Empty;
        CallMode = protocolExtra.CallMode ?? string.Empty;
        CallCookies = protocolExtra.CallCookies ?? string.Empty;
        CallReadBuffer = protocolExtra.CallReadBuffer?.ToString() ?? string.Empty;
        CallMaxBufferedAmount = protocolExtra.CallMaxBufferedAmount?.ToString() ?? string.Empty;
        CallMemoryLimit = protocolExtra.CallMemoryLimit?.ToString() ?? string.Empty;
        CallCredentialsPath = protocolExtra.CallCredentialsPath ?? string.Empty;
        HttpHeadersJson = protocolExtra.HttpHeaders ?? string.Empty;
        Hy2RealmUrl = protocolExtra.Hy2RealmUrl ?? string.Empty;
        GeckoMinPacketSize = protocolExtra.GeckoMinPacketSize.ToInt();
        GeckoMaxPacketSize = protocolExtra.GeckoMaxPacketSize.ToInt();
        MasquePath = protocolExtra.MasquePath ?? string.Empty;
        MasqueHeaders = protocolExtra.MasqueHeaders ?? string.Empty;
        WarpPublicKey = protocolExtra.WarpPublicKey ?? string.Empty;
        WarpPrivateKey = protocolExtra.WarpPrivateKey ?? string.Empty;
        WarpAddress = protocolExtra.WarpAddress ?? string.Empty;

        var transport = SelectedSource?.GetTransportExtra() ?? new();
        RawHeaderType = transport.RawHeaderType ?? Global.None;
        Host = transport.Host ?? string.Empty;
        Path = transport.Path ?? string.Empty;
        XhttpMode = transport.XhttpMode ?? Global.DefaultXhttpMode;
        XhttpExtra = transport.XhttpExtra ?? string.Empty;
        GrpcAuthority = transport.GrpcAuthority ?? string.Empty;
        GrpcServiceName = transport.GrpcServiceName ?? string.Empty;
        GrpcMode = transport.GrpcMode.IsNullOrEmpty() ? Global.GrpcGunMode : transport.GrpcMode;
        KcpHeaderType = transport.KcpHeaderType.IsNullOrEmpty() ? Global.None : transport.KcpHeaderType;
        KcpSeed = transport.KcpSeed ?? string.Empty;
        KcpMtu = transport.KcpMtu;
        XdriveService = transport.XdriveService.IsNullOrEmpty() ? (Global.XdriveServices.FirstOrDefault() ?? "google-drive") : transport.XdriveService;
        XdriveRemoteFolder = transport.XdriveRemoteFolder ?? string.Empty;
        XdriveSecrets = transport.XdriveSecrets ?? string.Empty;
        XdriveS3Endpoint = transport.XdriveS3Endpoint ?? string.Empty;
        XdriveS3Region = transport.XdriveS3Region ?? string.Empty;
        XdriveS3Bucket = transport.XdriveS3Bucket ?? string.Empty;
        XdriveS3PathStyle = transport.XdriveS3PathStyle;
        XdriveExtra = transport.XdriveExtra ?? string.Empty;

        if (transport.XdriveService == "google-drive")
        {
            XdriveProvider = "Google Drive";
        }
        else if (transport.XdriveS3Endpoint?.Contains("r2.cloudflarestorage.com") == true)
        {
            XdriveProvider = "Cloudflare R2";
        }
        else if (transport.XdriveS3Endpoint?.Contains("amazonaws.com") == true)
        {
            XdriveProvider = "AWS S3 (Global)";
        }
        else if (transport.XdriveS3Endpoint?.Contains("yandexcloud.net") == true)
        {
            XdriveProvider = "Yandex Cloud S3";
        }
        else if (transport.XdriveS3Endpoint?.Contains("arvanstorage.ir") == true)
        {
            XdriveProvider = "ArvanCloud S3";
        }
        else if (SelectedSource.Remarks?.Contains("Cloudflare", StringComparison.OrdinalIgnoreCase) == true
                 || (transport.XdriveS3PathStyle == true && transport.XdriveS3Region == "auto"))
        {
            XdriveProvider = "Cloudflare R2";
        }
        else if (transport.XdriveService == "s3" || transport.XdriveS3Endpoint.IsNotEmpty())
        {
            XdriveProvider = "Custom S3";
        }
        else
        {
            XdriveProvider = "Cloudflare R2";
        }
    }

    private async Task SaveServerAsync()
    {
        if (SelectedSource.Remarks.IsNullOrEmpty())
        {
            NoticeManager.Instance.Enqueue(ResUI.PleaseFillRemarks);
            return;
        }

        // GooseRelay may leave the Google front address empty; the core
        // then uses its default. Psiphon, Tor and WARP are serverless:
        // no address or port is required (WARP may carry a custom
        // Cloudflare endpoint).
        var serverless = Global.ServerlessConfigType.Contains(SelectedSource.ConfigType);
        if (SelectedSource.Address.IsNullOrEmpty() && SelectedSource.ConfigType != EConfigType.GooseRelay
            && !serverless)
        {
            NoticeManager.Instance.Enqueue(ResUI.FillServerAddress);
            return;
        }
        if (SelectedSource.ConfigType == EConfigType.GooseRelay && SelectedSource.Port <= 0)
        {
            SelectedSource.Port = 443;
        }
        // DNS tunnels are addressed by tunnel domain; the port is fixed.
        if (Global.DnsTunnelConfigType.Contains(SelectedSource.ConfigType))
        {
            SelectedSource.Port = Global.DnsTunnelPort;
        }
        var port = SelectedSource.Port.ToString();
        if (!serverless && (port.IsNullOrEmpty() || !Utils.IsNumeric(port)
            || SelectedSource.Port <= 0 || SelectedSource.Port >= Global.MaxPort))
        {
            NoticeManager.Instance.Enqueue(ResUI.FillCorrectServerPort);
            return;
        }
        if (serverless && SelectedSource.Port >= Global.MaxPort)
        {
            NoticeManager.Instance.Enqueue(ResUI.FillCorrectServerPort);
            return;
        }
        if (SelectedSource.ConfigType == EConfigType.Shadowsocks)
        {
            if (SelectedSource.Password.IsNullOrEmpty())
            {
                NoticeManager.Instance.Enqueue(ResUI.FillPassword);
                return;
            }
            if (SsMethod.IsNullOrEmpty())
            {
                NoticeManager.Instance.Enqueue(ResUI.PleaseSelectEncryption);
                return;
            }
        }
        if (SelectedSource.ConfigType is not EConfigType.SOCKS and not EConfigType.HTTP and not EConfigType.MASQUE
            && !serverless)
        {
            var sshKeyOnly = SelectedSource.ConfigType == EConfigType.SSH && SshPrivateKey.IsNotEmpty();
            // MasterDNS with encryption none has no key.
            var masterDnsNoKey = SelectedSource.ConfigType == EConfigType.MasterDNS
                && MasterDnsEncryption.TrimEx().Equals("none", StringComparison.OrdinalIgnoreCase);
            // VPN endpoints may authenticate with a certificate, a
            // session cookie or a pre-shared key instead of a password.
            var vpnNoPassword = SelectedSource.ConfigType switch
            {
                EConfigType.OpenVPN => OvpnCert.IsNotEmpty(),
                EConfigType.OpenConnect => OcCookie.IsNotEmpty() || OcClientCert.IsNotEmpty(),
                EConfigType.IKEv2 => IkePsk.IsNotEmpty() || IkeClientCert.IsNotEmpty(),
                EConfigType.SSTP => SstpClientCert.IsNotEmpty(),
                _ => false,
            };
            if (SelectedSource.Password.IsNullOrEmpty() && !sshKeyOnly && !masterDnsNoKey && !vpnNoPassword)
            {
                NoticeManager.Instance.Enqueue(ResUI.FillUUID);
                return;
            }
        }
        HyRealm? realm = null;
        if (!Hy2RealmUrl.IsNullOrEmpty())
        {
            var realmResult = HyRealm.TryParse(Hy2RealmUrl, out realm);
            if (!realmResult)
            {
                NoticeManager.Instance.Enqueue(ResUI.InvalidHy2RealmUrl);
                return;
            }
        }
        if (HttpHeadersJson.IsNotEmpty() && JsonUtils.ParseJson(HttpHeadersJson) == null)
        {
            NoticeManager.Instance.Enqueue(ResUI.InvalidHttpOutboundHeaders);
            return;
        }
        SelectedSource.CoreType = CoreType.IsNullOrEmpty() ? null : Enum.Parse<ECoreType>(CoreType);
        SelectedSource.AllowInsecure = AllowInsecure ? Global.StringTrue : Global.StringFalse;
        SelectedSource.Cert = Cert.IsNullOrEmpty() ? string.Empty : Cert;
        SelectedSource.CertSha = CertSha.IsNullOrEmpty() ? string.Empty : CertSha;
        if (!Global.Networks.Contains(Network))
        {
            Network = Global.DefaultNetwork;
        }
        SelectedSource.Network = Network;

        SelectedSource.SetProtocolExtra(SelectedSource.GetProtocolExtra() with
        {
            Ports = Ports.NullIfEmpty(),
            AlterId = AlterId > 0 ? AlterId.ToString() : null,
            Flow = Flow.NullIfEmpty(),
            SalamanderPass = SalamanderPass.NullIfEmpty(),
            UpMbps = UpMbps,
            DownMbps = DownMbps,
            HopInterval = HopInterval.NullIfEmpty(),
            VmessSecurity = VmessSecurity.NullIfEmpty(),
            VlessEncryption = VlessEncryption.NullIfEmpty(),
            SsMethod = SsMethod.NullIfEmpty(),
            HttpHeaders = SelectedSource.ConfigType == EConfigType.HTTP ? HttpHeadersJson.NullIfEmpty() : null,
            WgPublicKey = WgPublicKey.NullIfEmpty(),
            WgPresharedKey = WgPresharedKey.NullIfEmpty(),
            WgInterfaceAddress = WgInterfaceAddress.NullIfEmpty(),
            WgReserved = WgReserved.NullIfEmpty(),
            WgMtu = WgMtu >= 576 ? WgMtu : null,
            WgDns = WgDns.NullIfEmpty(),
            Uot = Uot ? true : null,
            CongestionControl = CongestionControl.NullIfEmpty(),
            InsecureConcurrency = InsecureConcurrency > 0 ? InsecureConcurrency : null,
            NaiveQuic = NaiveQuic ? true : null,
            SnellVersion = int.TryParse(SnellVersion, out var snellVersion) && snellVersion > 0 ? snellVersion : null,
            SnellObfsMode = SnellObfsMode.NullIfEmpty(),
            SnellObfsHost = SnellObfsHost.NullIfEmpty(),
            SnellUserKey = SnellUserKey.NullIfEmpty(),
            SnellReuse = SnellReuse ? true : null,
            SnellMode = SnellMode.NullIfEmpty(),
            MieruProtocol = MieruProtocol.NullIfEmpty(),
            MieruPortRange = MieruPortRange.NullIfEmpty(),
            MieruMultiplexing = MieruMultiplexing.NullIfEmpty(),
            MieruHandshakeMode = MieruHandshakeMode.NullIfEmpty(),
            SudokuAeadMethod = SudokuAeadMethod.NullIfEmpty(),
            SudokuTableType = SudokuTableType.NullIfEmpty(),
            SudokuPaddingMin = SudokuPaddingMin > 0 ? SudokuPaddingMin : null,
            SudokuPaddingMax = SudokuPaddingMax > 0 ? SudokuPaddingMax : null,
            TrustTunnelQuic = TrustTunnelQuic ? true : null,
            SshPrivateKey = SshPrivateKey.NullIfEmpty(),
            SshHostKey = SshHostKey.NullIfEmpty(),
            JuicityPinnedCertSha = JuicityPinnedCertSha.NullIfEmpty(),
            GooseScriptKeys = GooseScriptKeys.NullIfEmpty(),
            GooseSni = GooseSni.NullIfEmpty(),
            ShadowTlsVersion = int.TryParse(ShadowTlsVersion, out var shadowTlsVersion) && shadowTlsVersion > 0 ? shadowTlsVersion : null,
            ShadowTlsInnerMethod = ShadowTlsInnerMethod.NullIfEmpty(),
            ShadowTlsInnerPassword = ShadowTlsInnerPassword.NullIfEmpty(),
            SsrMethod = SsrMethod.NullIfEmpty(),
            SsrProtocol = SsrProtocol.NullIfEmpty(),
            SsrProtocolParam = SsrProtocolParam.NullIfEmpty(),
            SsrObfs = SsrObfs.NullIfEmpty(),
            SsrObfsParam = SsrObfsParam.NullIfEmpty(),
            DnsResolvers = DnsResolvers.NullIfEmpty(),
            DnsSmartPool = DnsSmartPool ? null : false,
            DnsSocksPassword = DnsSocksPassword.NullIfEmpty(),
            DnsttRecordType = DnsttRecordType.NullIfEmpty(),
            DnsttUtls = DnsttUtls.NullIfEmpty(),
            DnsttMtu = int.TryParse(DnsttMtu, out var dnsttMtu) && dnsttMtu > 0 ? dnsttMtu : null,
            DnsttRps = double.TryParse(DnsttRps, System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out var dnsttRps) && dnsttRps > 0
                ? dnsttRps : null,
            DnsttCompat = DnsttCompat ? true : null,
            MasterDnsEncryption = MasterDnsEncryption.NullIfEmpty(),
            MasterDnsMode = MasterDnsMode.NullIfEmpty(),
            MasterDnsBalancing = MasterDnsBalancing.NullIfEmpty(),
            MasterDnsPacketDuplication = int.TryParse(MasterDnsPacketDuplication,
                out var packetDuplication) && packetDuplication > 0 ? packetDuplication : null,
            SoarTcp = SoarTcp.NullIfEmpty(),
            PsiphonEgressRegion = PsiphonEgressRegion.NullIfEmpty(),
            PsiphonProtocolMode = PsiphonProtocolMode.NullIfEmpty(),
            PsiphonSponsorId = PsiphonSponsorId.NullIfEmpty(),
            PsiphonPropagationChannelId = PsiphonPropagationChannelId.NullIfEmpty(),
            PsiphonConfig = PsiphonConfig.NullIfEmpty(),
            TorBridges = TorBridges.NullIfEmpty(),
            TorTransportPlugin = TorTransportPlugin.NullIfEmpty(),
            TorExitNodes = TorExitNodes.NullIfEmpty(),
            TorExecutablePath = TorExecutablePath.NullIfEmpty(),
            WarpMode = WarpMode.NullIfEmpty(),
            WarpLicense = WarpLicense.NullIfEmpty(),
            WarpMtu = int.TryParse(WarpMtu, out var warpMtu) && warpMtu > 0 ? warpMtu : null,
            WarpNoiseCount = WarpNoiseCount.NullIfEmpty(),
            WarpNoiseSize = WarpNoiseSize.NullIfEmpty(),
            WarpNoiseDelay = WarpNoiseDelay.NullIfEmpty(),
            WarpNoiseMode = WarpNoiseMode.NullIfEmpty(),
            WarpScanner = WarpScanner ? true : null,
            WarpVhttp = WarpVhttp.NullIfEmpty(),
            AwgJc = int.TryParse(AwgJc, out var awgJc) && awgJc > 0 ? awgJc : null,
            AwgJmin = int.TryParse(AwgJmin, out var awgJmin) && awgJmin > 0 ? awgJmin : null,
            AwgJmax = int.TryParse(AwgJmax, out var awgJmax) && awgJmax > 0 ? awgJmax : null,
            AwgS1 = int.TryParse(AwgS1, out var awgS1) && awgS1 > 0 ? awgS1 : null,
            AwgS2 = int.TryParse(AwgS2, out var awgS2) && awgS2 > 0 ? awgS2 : null,
            AwgS3 = int.TryParse(AwgS3, out var awgS3) && awgS3 > 0 ? awgS3 : null,
            AwgS4 = int.TryParse(AwgS4, out var awgS4) && awgS4 > 0 ? awgS4 : null,
            AwgH1 = AwgH1.NullIfEmpty(),
            AwgH2 = AwgH2.NullIfEmpty(),
            AwgH3 = AwgH3.NullIfEmpty(),
            AwgH4 = AwgH4.NullIfEmpty(),
            AwgI1 = AwgI1.NullIfEmpty(),
            AwgAllowedIps = AwgAllowedIps.NullIfEmpty(),
            AwgKeepalive = int.TryParse(AwgKeepalive, out var awgKeepalive) && awgKeepalive > 0 ? awgKeepalive : null,
            OvpnNetwork = OvpnNetwork.NullIfEmpty(),
            OvpnServers = OvpnServers.NullIfEmpty(),
            OvpnCa = OvpnCa.NullIfEmpty(),
            OvpnCert = OvpnCert.NullIfEmpty(),
            OvpnKey = OvpnKey.NullIfEmpty(),
            OvpnCipher = OvpnCipher.NullIfEmpty(),
            OvpnDataCiphers = OvpnDataCiphers.NullIfEmpty(),
            OvpnAuth = OvpnAuth.NullIfEmpty(),
            OvpnTlsAuthKey = OvpnTlsAuthKey.NullIfEmpty(),
            OvpnTlsCryptKey = OvpnTlsCryptKey.NullIfEmpty(),
            OvpnKeyDirection = OvpnKeyDirection.NullIfEmpty(),
            OcFlavor = OcFlavor.NullIfEmpty(),
            OcAuthGroup = OcAuthGroup.NullIfEmpty(),
            OcCookie = OcCookie.NullIfEmpty(),
            OcCamouflageSecret = OcCamouflageSecret.NullIfEmpty(),
            OcPath = OcPath.NullIfEmpty(),
            OcNoUdp = OcNoUdp ? true : null,
            OcPin = OcPin.NullIfEmpty(),
            OcCa = OcCa.NullIfEmpty(),
            OcClientCert = OcClientCert.NullIfEmpty(),
            OcClientKey = OcClientKey.NullIfEmpty(),
            OcBaseMtu = int.TryParse(OcBaseMtu, out var ocBaseMtu) && ocBaseMtu > 0 ? ocBaseMtu : null,
            OcTotpSecret = OcTotpSecret.NullIfEmpty(),
            IkePsk = IkePsk.NullIfEmpty(),
            IkeLocalId = IkeLocalId.NullIfEmpty(),
            IkeRemoteId = IkeRemoteId.NullIfEmpty(),
            IkeCa = IkeCa.NullIfEmpty(),
            IkeClientCert = IkeClientCert.NullIfEmpty(),
            IkeClientKey = IkeClientKey.NullIfEmpty(),
            IkeTransport = IkeTransport.NullIfEmpty(),
            SstpAuthMethods = SstpAuthMethods.NullIfEmpty(),
            SstpMppe = SstpMppe ? true : null,
            SstpHost = SstpHost.NullIfEmpty(),
            SstpPath = SstpPath.NullIfEmpty(),
            SstpIdentity = SstpIdentity.NullIfEmpty(),
            SstpCa = SstpCa.NullIfEmpty(),
            SstpClientCert = SstpClientCert.NullIfEmpty(),
            SstpClientKey = SstpClientKey.NullIfEmpty(),
            TsAuthKey = TsAuthKey.NullIfEmpty(),
            TsControlUrl = TsControlUrl.NullIfEmpty(),
            TsHostname = TsHostname.NullIfEmpty(),
            TsExitNode = TsExitNode.NullIfEmpty(),
            TsExitNodeAllowLan = TsExitNodeAllowLan ? true : null,
            TsAcceptRoutes = TsAcceptRoutes ? true : null,
            TsEphemeral = TsEphemeral ? true : null,
            TsAdvertiseRoutes = TsAdvertiseRoutes.NullIfEmpty(),
            TsAdvertiseTags = TsAdvertiseTags.NullIfEmpty(),
            TsAdvertiseExitNode = TsAdvertiseExitNode ? true : null,
            BondLegs = BondLegs.NullIfEmpty(),
            BondDownloadRatios = BondDownloadRatios.NullIfEmpty(),
            BondUploadRatios = BondUploadRatios.NullIfEmpty(),
            BondCounts = BondCounts.NullIfEmpty(),
            CallPlatform = CallPlatform.NullIfEmpty(),
            CallJoinLink = CallJoinLink.NullIfEmpty(),
            CallMode = CallMode.NullIfEmpty(),
            CallCookies = CallCookies.NullIfEmpty(),
            CallReadBuffer = int.TryParse(CallReadBuffer, out var callReadBuffer) ? callReadBuffer : null,
            CallMaxBufferedAmount = int.TryParse(CallMaxBufferedAmount, out var callMaxBuffered) ? callMaxBuffered : null,
            CallMemoryLimit = long.TryParse(CallMemoryLimit, out var callMemoryLimit) ? callMemoryLimit : null,
            CallCredentialsPath = CallCredentialsPath.NullIfEmpty(),
            Hy2RealmUrl = realm?.ToUri().NullIfEmpty(),
            GeckoMinPacketSize = GeckoMinPacketSize > 0 ? GeckoMinPacketSize.ToString() : null,
            GeckoMaxPacketSize = GeckoMaxPacketSize > 0 ? GeckoMaxPacketSize.ToString() : null,
            MasquePath = MasquePath.NullIfEmpty(),
            MasqueHeaders = MasqueHeaders.NullIfEmpty(),
            WarpPublicKey = WarpPublicKey.NullIfEmpty(),
            WarpPrivateKey = WarpPrivateKey.NullIfEmpty(),
            WarpAddress = WarpAddress.NullIfEmpty(),
        });
        SelectedSource.SetTransportExtra(new TransportExtraItem
        {
            RawHeaderType = RawHeaderType.NullIfEmpty(),
            Host = Host.NullIfEmpty(),
            Path = Path.NullIfEmpty(),
            XhttpMode = XhttpMode.NullIfEmpty(),
            XhttpExtra = XhttpExtra.NullIfEmpty(),
            GrpcAuthority = GrpcAuthority.NullIfEmpty(),
            GrpcServiceName = GrpcServiceName.NullIfEmpty(),
            GrpcMode = GrpcMode.NullIfEmpty(),
            KcpHeaderType = KcpHeaderType.NullIfEmpty(),
            KcpSeed = KcpSeed.NullIfEmpty(),
            KcpMtu = KcpMtu > 0 ? KcpMtu : null,
            XdriveService = XdriveService.NullIfEmpty(),
            XdriveRemoteFolder = XdriveRemoteFolder.NullIfEmpty(),
            XdriveSecrets = XdriveSecrets.NullIfEmpty(),
            XdriveS3Endpoint = XdriveS3Endpoint.NullIfEmpty(),
            XdriveS3Region = XdriveS3Region.NullIfEmpty(),
            XdriveS3Bucket = XdriveS3Bucket.NullIfEmpty(),
            XdriveS3PathStyle = XdriveS3PathStyle,
            XdriveExtra = XdriveExtra.NullIfEmpty()
        });
        SelectedSource.SetMuxExtra(new()
        {
            Xray = new()
            {
                Enabled = MuxEnabled4Ray,
                MaxInnerConns = MuxMaxInnerConns4Ray,
                XudpMaxInnerConns = MuxXudpMaxInnerConns4Ray,
                XudpProxyUDP443 = MuxXudpProxyUDP4434Ray.NullIfEmpty(),
                MaxReuseTimes = MuxMaxReuseTimes4Ray,
                XudpMaxReuseTimes = MuxXudpMaxReuseTimes4Ray,
            },
            SingBox = new()
            {
                Enabled = MuxEnabled4Box,
                Protocol = MuxProtocol4Box.NullIfEmpty(),
                MaxConnections = MuxMaxConnections4Box,
                MinStreams = MuxMinStreams4Box,
                MaxStreams = MuxMaxStreams4Box,
                Padding = MuxPadding4Box,
            }
        });

        if (await ConfigDbHandler.AddServer(SelectedSource) == 0)
        {
            NoticeManager.Instance.Enqueue(ResUI.OperationSuccess);
            RequestClose?.Invoke(this, EventArgs.Empty);
        }
        else
        {
            NoticeManager.Instance.Enqueue(ResUI.OperationFailed);
        }
    }

    private void UpdateCertTip(string? errorMessage = null)
    {
        CertTip = errorMessage.IsNullOrEmpty()
            ? ((Cert.IsNullOrEmpty() && CertSha.IsNullOrEmpty()) ? ResUI.CertNotSet : ResUI.CertSet)
            : errorMessage;
    }

    private void ApplyXdriveProviderPreset(string provider)
    {
        switch (provider)
        {
            case "Cloudflare R2":
                XdriveService = "s3";
                if (XdriveS3Region.IsNullOrEmpty())
                {
                    XdriveS3Region = "auto";
                }

                XdriveS3PathStyle = true;
                break;

            case "Google Drive":
                XdriveService = "google-drive";
                SelectedSource.StreamSecurity = Global.StreamSecurity;
                if (SelectedSource.Sni.IsNullOrEmpty())
                {
                    SelectedSource.Sni = "www.google.com";
                }

                if (SelectedSource.Alpn.IsNullOrEmpty())
                {
                    SelectedSource.Alpn = "h2";
                }

                if (SelectedSource.Address.IsNullOrEmpty())
                {
                    SelectedSource.Address = "www.google.com";
                }

                if (SelectedSource.Port <= 0)
                {
                    SelectedSource.Port = 443;
                }

                break;

            case "AWS S3 (Global)":
                XdriveService = "s3";
                if (XdriveS3Region.IsNullOrEmpty())
                {
                    XdriveS3Region = "ap-northeast-1";
                }

                XdriveS3PathStyle = false;
                break;

            case "Yandex Cloud S3":
                XdriveService = "s3";
                if (XdriveS3Region.IsNullOrEmpty())
                {
                    XdriveS3Region = "ru-central1";
                }

                XdriveS3PathStyle = true;
                break;

            case "ArvanCloud S3":
                XdriveService = "s3";
                if (XdriveS3Region.IsNullOrEmpty())
                {
                    XdriveS3Region = "ir-tbz-sh1";
                }

                XdriveS3PathStyle = true;
                break;

            case "Custom S3":
                XdriveService = "s3";
                break;
        }
    }

    private void UpdateCertSha()
    {
        if (Cert.IsNullOrEmpty())
        {
            return;
        }

        var certList = CertPemManager.ParsePemChain(Cert);
        if (certList.Count == 0)
        {
            return;
        }

        List<string> shaList = [];
        foreach (var cert in certList)
        {
            var sha = CertPemManager.GetCertSha256Thumbprint(cert);
            if (sha.IsNullOrEmpty())
            {
                return;
            }
            shaList.Add(sha);
        }
        CertSha = string.Join(',', shaList);
    }

    private async Task FetchCert()
    {
        if (SelectedSource.StreamSecurity != Global.StreamSecurity)
        {
            return;
        }
        var domain = SelectedSource.Address;
        var serverName = SelectedSource.Sni;
        if (serverName.IsNullOrEmpty())
        {
            serverName = GetCurrentTransportHost();
        }
        if (serverName.IsNullOrEmpty())
        {
            serverName = SelectedSource.Address;
        }
        if (SelectedSource.Port > 0)
        {
            domain += $":{SelectedSource.Port}";
        }

        (Cert, var certError) = await CertPemManager.Instance.GetCertPemAsync(domain, serverName,
            verifyPeerCertByName: Utils.String2List(SelectedSource.VerifyPeerCertByName));
        UpdateCertTip(certError);
    }

    private async Task FetchCertChain()
    {
        if (SelectedSource.StreamSecurity != Global.StreamSecurity)
        {
            return;
        }
        var domain = SelectedSource.Address;
        var serverName = SelectedSource.Sni;
        if (serverName.IsNullOrEmpty())
        {
            serverName = GetCurrentTransportHost();
        }
        if (serverName.IsNullOrEmpty())
        {
            serverName = SelectedSource.Address;
        }
        if (SelectedSource.Port > 0)
        {
            domain += $":{SelectedSource.Port}";
        }

        var (certs, certError) = await CertPemManager.Instance.GetCertChainPemAsync(domain, serverName,
            verifyPeerCertByName: Utils.String2List(SelectedSource.VerifyPeerCertByName));
        Cert = CertPemManager.ConcatenatePemChain(certs);
        UpdateCertTip(certError);
    }

    private string GetCurrentTransportHost()
    {
        return SelectedSource.GetNetwork() switch
        {
            nameof(ETransport.raw) => Host,
            nameof(ETransport.ws) => Host,
            nameof(ETransport.httpupgrade) => Host,
            nameof(ETransport.xhttp) => Host,
            nameof(ETransport.grpc) => GrpcAuthority,
            nameof(ETransport.xdrive) => XdriveS3Endpoint,
            _ => string.Empty,
        };
    }
}
