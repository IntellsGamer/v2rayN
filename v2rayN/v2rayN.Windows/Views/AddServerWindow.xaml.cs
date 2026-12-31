using System.Windows.Controls;

namespace v2rayN.Views;

public partial class AddServerWindow
{
    public AddServerWindow()
    {
        InitializeComponent();

        Loaded += Window_Loaded;
        cmbNetwork.SelectionChanged += CmbNetwork_SelectionChanged;
        cmbHeaderTypeRaw.SelectionChanged += CmbHeaderTypeRaw_SelectionChanged;
        cmbStreamSecurity.SelectionChanged += CmbStreamSecurity_SelectionChanged;
        btnGUID.Click += btnGUID_Click;
        btnGUID5.Click += btnGUID_Click;

        cmbCoreType.ItemsSource = Global.CoreTypes.AppendEmpty();
        cmbNetwork.ItemsSource = Global.Networks;

        cmbHeaderTypeRaw.ItemsSource = new List<string> { Global.None, Global.RawHeaderHttp };

        var kcpHeaderTypes = new List<string> { Global.None };
        kcpHeaderTypes.AddRange(Global.KcpHeaderTypes);
        cmbHeaderTypeKcp.ItemsSource = kcpHeaderTypes;

        cmbHeaderTypeXhttp.ItemsSource = Global.XhttpMode;
        cmbHeaderTypeGrpc.ItemsSource = new List<string> { Global.GrpcGunMode, Global.GrpcMultiMode };

        cmbFingerprint.ItemsSource = Global.Fingerprints;
        cmbFingerprint2.ItemsSource = Global.Fingerprints;
        cmbAlpn.ItemsSource = Global.Alpns;

        cmbMuxProtocol4Box.ItemsSource = Global.SingboxMuxs;
        cmbMuxXudpProxyUDP4434Ray.ItemsSource = Global.XudpProxyUDP443Options;

        gridTlsMore.Visibility = Visibility.Collapsed;
        gridMux.Visibility = Visibility.Collapsed;

        this.WhenActivated(disposables =>
        {
            this.WhenAnyValue(v => v.ViewModel.SelectedSource)
                .KeepNotNull()
                .Subscribe(InitializeData)
                .DisposeWith(disposables);

            var configTypeBindings = new SingleReplaceableDisposable();
            configTypeBindings.DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.CoreType, v => v.cmbCoreType.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Remarks, v => v.txtRemarks.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Address, v => v.txtAddress.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Port, v => v.txtPort.Text).DisposeWith(disposables);

            this.WhenAnyValue(v => v.ViewModel.SelectedSource.ConfigType)
                .Subscribe(configType =>
                {
                    var currentTypeDisposables = new MultipleDisposable();
                    configTypeBindings.Create(currentTypeDisposables);

                    switch (configType)
                    {
                        case EConfigType.VMess:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AlterId, v => v.txtAlterId.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.VmessSecurity, v => v.cmbSecurity.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Shadowsocks:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId3.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SsMethod, v => v.cmbSecurity3.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Uot, v => v.togUotEnabled3.IsChecked).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.SOCKS:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId4.Text)
                                .DisposeWith(disposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtSecurity4.Text)
                                .DisposeWith(disposables);
                            break;

                        case EConfigType.HTTP:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId4.Text)
                                .DisposeWith(disposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtSecurity4.Text)
                                .DisposeWith(disposables);
                            this.Bind(ViewModel, vm => vm.HttpHeadersJson, v => v.txtHttpHeadersJson.Text)
                                .DisposeWith(disposables);
                            break;

                        case EConfigType.VLESS:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId5.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Flow, v => v.cmbFlow5.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.VlessEncryption, v => v.txtSecurity5.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Trojan:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId6.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Hysteria2:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SalamanderPass, v => v.txtPath7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Ports, v => v.txtPorts7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.HopInterval, v => v.txtHopInt7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.UpMbps, v => v.txtUpMbps7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DownMbps, v => v.txtDownMbps7.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Hy2RealmUrl, v => v.txtHy2RealmUrl.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.GeckoMinPacketSize, v => v.txtMinGeckoPacketSize.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.GeckoMaxPacketSize, v => v.txtMaxGeckoPacketSize.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.TUIC:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId8.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity8.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CongestionControl, v => v.cmbCongestionControl8.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.WireGuard:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgPublicKey, v => v.txtPublicKey9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgPresharedKey, v => v.txtPreSharedKey9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgReserved, v => v.txtPath9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgInterfaceAddress, v => v.txtRequestHost9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgMtu, v => v.txtShortId9.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgDns, v => v.txtDns.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Anytls:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId11.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Naive:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId12.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity12.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.NaiveQuic, v => v.togNaiveQuic12.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CongestionControl, v => v.cmbCongestionControl12.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.InsecureConcurrency, v => v.txtInsecureConcurrency12.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.Uot, v => v.togUotEnabled12.IsChecked).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.MASQUE:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId14.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity14.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MasquePath, v => v.txtPath14.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MasqueHeaders, v => v.txtHeaders14.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpPublicKey, v => v.txtWarpPublicKey.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpPrivateKey, v => v.txtWarpPrivateKey.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpAddress, v => v.txtWarpAddress.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Snell:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId15.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SnellVersion, v => v.cmbSnellVersion15.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SnellObfsMode, v => v.cmbSnellObfsMode15.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SnellObfsHost, v => v.txtSnellObfsHost15.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SnellUserKey, v => v.txtSnellUserKey15.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SnellReuse, v => v.togSnellReuse15.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SnellMode, v => v.cmbSnellMode15.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Mieru:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId16.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity16.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MieruProtocol, v => v.cmbMieruProtocol16.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MieruPortRange, v => v.txtMieruPortRange16.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MieruMultiplexing, v => v.txtMieruMultiplexing16.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MieruHandshakeMode, v => v.txtMieruHandshakeMode16.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Sudoku:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId17.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SudokuAeadMethod, v => v.txtSudokuAeadMethod17.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SudokuTableType, v => v.txtSudokuTableType17.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SudokuPaddingMin, v => v.txtSudokuPaddingMin17.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SudokuPaddingMax, v => v.txtSudokuPaddingMax17.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.TrustTunnel:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId18.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity18.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TrustTunnelQuic, v => v.togTrustTunnelQuic18.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CongestionControl, v => v.cmbCongestionControl18.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.SSH:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId19.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity19.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SshPrivateKey, v => v.txtSshPrivateKey19.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SshHostKey, v => v.txtSshHostKey19.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.ShadowQUIC:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId20.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity20.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Sni, v => v.txtSni20.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CongestionControl, v => v.cmbCongestionControl20.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Juicity:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtId21.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSecurity21.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CongestionControl, v => v.cmbCongestionControl21.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.JuicityPinnedCertSha, v => v.txtJuicityPinnedCertSha21.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.GooseRelay:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId22.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.GooseScriptKeys, v => v.txtGooseScriptKeys22.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.GooseSni, v => v.txtGooseSni22.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.ShadowTLS:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId23.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.ShadowTlsVersion, v => v.cmbShadowTlsVersion23.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.ShadowTlsInnerMethod, v => v.cmbShadowTlsInnerMethod23.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.ShadowTlsInnerPassword, v => v.txtShadowTlsInnerPassword23.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.ShadowsocksR:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId24.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SsrMethod, v => v.cmbSsrMethod24.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SsrProtocol, v => v.cmbSsrProtocol24.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SsrProtocolParam, v => v.txtSsrProtocolParam24.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SsrObfs, v => v.cmbSsrObfs24.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SsrObfsParam, v => v.txtSsrObfsParam24.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.DNSTT:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId25.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsResolvers, v => v.txtDnsResolvers25.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsSmartPool, v => v.togDnsSmartPool25.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsttRecordType, v => v.cmbDnsttRecordType25.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsttUtls, v => v.txtDnsttUtls25.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsttMtu, v => v.txtDnsttMtu25.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsttRps, v => v.txtDnsttRps25.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsttCompat, v => v.togDnsttCompat25.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtDnsSocksUsername25.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsSocksPassword, v => v.txtDnsSocksPassword25.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.MasterDNS:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId26.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsResolvers, v => v.txtDnsResolvers26.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsSmartPool, v => v.togDnsSmartPool26.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MasterDnsEncryption, v => v.cmbMasterDnsEncryption26.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MasterDnsMode, v => v.cmbMasterDnsMode26.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MasterDnsBalancing, v => v.cmbMasterDnsBalancing26.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.MasterDnsPacketDuplication, v => v.txtMasterDnsPacketDuplication26.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtDnsSocksUsername26.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsSocksPassword, v => v.txtDnsSocksPassword26.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Soar:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtId27.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsResolvers, v => v.txtDnsResolvers27.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.DnsSmartPool, v => v.togDnsSmartPool27.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SoarTcp, v => v.cmbSoarTcp27.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Psiphon:
                            this.Bind(ViewModel, vm => vm.PsiphonEgressRegion, v => v.txtPsiphonEgressRegion28.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.PsiphonProtocolMode, v => v.cmbPsiphonProtocolMode28.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.PsiphonSponsorId, v => v.txtPsiphonSponsorId28.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.PsiphonPropagationChannelId, v => v.txtPsiphonPropagationChannelId28.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.PsiphonConfig, v => v.txtPsiphonConfig28.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Tor:
                            this.Bind(ViewModel, vm => vm.TorBridges, v => v.txtTorBridges29.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TorTransportPlugin, v => v.txtTorTransportPlugin29.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TorExitNodes, v => v.txtTorExitNodes29.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TorExecutablePath, v => v.txtTorExecutablePath29.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.WARP:
                            this.Bind(ViewModel, vm => vm.WarpMode, v => v.cmbWarpMode30.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpLicense, v => v.txtWarpLicense30.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpMtu, v => v.txtWarpMtu30.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpNoiseCount, v => v.txtWarpNoiseCount30.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpNoiseSize, v => v.txtWarpNoiseSize30.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpNoiseDelay, v => v.txtWarpNoiseDelay30.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpNoiseMode, v => v.cmbWarpNoiseMode30.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpScanner, v => v.togWarpScanner30.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WarpVhttp, v => v.cmbWarpVhttp30.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.AmneziaWG:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtAwgPrivateKey31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgPublicKey, v => v.txtAwgPublicKey31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgPresharedKey, v => v.txtAwgPresharedKey31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgInterfaceAddress, v => v.txtAwgInterfaceAddress31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgAllowedIps, v => v.txtAwgAllowedIps31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgReserved, v => v.txtAwgReserved31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgMtu, v => v.txtAwgMtu31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.WgDns, v => v.txtAwgDns31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgKeepalive, v => v.txtAwgKeepalive31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgJc, v => v.txtAwgJc31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgJmin, v => v.txtAwgJmin31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgJmax, v => v.txtAwgJmax31.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgS1, v => v.txtAwgS131.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgS2, v => v.txtAwgS231.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgS3, v => v.txtAwgS331.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgS4, v => v.txtAwgS431.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgH1, v => v.txtAwgH131.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgH2, v => v.txtAwgH231.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgH3, v => v.txtAwgH331.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgH4, v => v.txtAwgH431.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AwgI1, v => v.txtAwgI131.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.OpenVPN:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtOvpnUsername32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtOvpnPassword32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnNetwork, v => v.cmbOvpnNetwork32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnServers, v => v.txtOvpnServers32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnCa, v => v.txtOvpnCa32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnCert, v => v.txtOvpnCert32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnKey, v => v.txtOvpnKey32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnCipher, v => v.txtOvpnCipher32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnDataCiphers, v => v.txtOvpnDataCiphers32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnAuth, v => v.txtOvpnAuth32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnTlsAuthKey, v => v.txtOvpnTlsAuthKey32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnTlsCryptKey, v => v.txtOvpnTlsCryptKey32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OvpnKeyDirection, v => v.txtOvpnKeyDirection32.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Sni, v => v.txtOvpnSni32.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.OpenConnect:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtOcUsername33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtOcPassword33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcFlavor, v => v.cmbOcFlavor33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcAuthGroup, v => v.txtOcAuthGroup33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcPath, v => v.txtOcPath33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcCookie, v => v.txtOcCookie33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcCamouflageSecret, v => v.txtOcCamouflageSecret33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcNoUdp, v => v.togOcNoUdp33.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Sni, v => v.txtOcSni33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AllowInsecure, v => v.togOcAllowInsecure33.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcPin, v => v.txtOcPin33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcCa, v => v.txtOcCa33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcClientCert, v => v.txtOcClientCert33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcClientKey, v => v.txtOcClientKey33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcBaseMtu, v => v.txtOcBaseMtu33.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.OcTotpSecret, v => v.txtOcTotpSecret33.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.IKEv2:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtIkeUsername34.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtIkePassword34.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.IkePsk, v => v.txtIkePsk34.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.IkeLocalId, v => v.txtIkeLocalId34.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.IkeRemoteId, v => v.txtIkeRemoteId34.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.IkeTransport, v => v.cmbIkeTransport34.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.IkeCa, v => v.txtIkeCa34.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.IkeClientCert, v => v.txtIkeClientCert34.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.IkeClientKey, v => v.txtIkeClientKey34.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.SSTP:
                            this.Bind(ViewModel, vm => vm.SelectedSource.Username, v => v.txtSstpUsername35.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Password, v => v.txtSstpPassword35.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SstpAuthMethods, v => v.txtSstpAuthMethods35.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SstpMppe, v => v.togSstpMppe35.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SstpHost, v => v.txtSstpHost35.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SstpPath, v => v.txtSstpPath35.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SstpIdentity, v => v.txtSstpIdentity35.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SelectedSource.Sni, v => v.txtSstpSni35.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.AllowInsecure, v => v.togSstpAllowInsecure35.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SstpCa, v => v.txtSstpCa35.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SstpClientCert, v => v.txtSstpClientCert35.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.SstpClientKey, v => v.txtSstpClientKey35.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Tailscale:
                            this.Bind(ViewModel, vm => vm.TsAuthKey, v => v.txtTsAuthKey36.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TsControlUrl, v => v.txtTsControlUrl36.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TsHostname, v => v.txtTsHostname36.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TsExitNode, v => v.txtTsExitNode36.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TsExitNodeAllowLan, v => v.togTsExitNodeAllowLan36.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TsAcceptRoutes, v => v.togTsAcceptRoutes36.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TsEphemeral, v => v.togTsEphemeral36.IsChecked).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TsAdvertiseRoutes, v => v.txtTsAdvertiseRoutes36.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TsAdvertiseTags, v => v.txtTsAdvertiseTags36.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.TsAdvertiseExitNode, v => v.togTsAdvertiseExitNode36.IsChecked).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Bond:
                            this.Bind(ViewModel, vm => vm.BondLegs, v => v.txtBondLegs37.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.BondDownloadRatios, v => v.txtBondDownloadRatios37.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.BondUploadRatios, v => v.txtBondUploadRatios37.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.BondCounts, v => v.txtBondCounts37.Text).DisposeWith(currentTypeDisposables);
                            break;

                        case EConfigType.Call:
                            this.Bind(ViewModel, vm => vm.CallPlatform, v => v.cmbCallPlatform38.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CallJoinLink, v => v.txtCallJoinLink38.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CallMode, v => v.cmbCallMode38.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CallCookies, v => v.txtCallCookies38.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CallReadBuffer, v => v.txtCallReadBuffer38.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CallMaxBufferedAmount, v => v.txtCallMaxBufferedAmount38.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CallMemoryLimit, v => v.txtCallMemoryLimit38.Text).DisposeWith(currentTypeDisposables);
                            this.Bind(ViewModel, vm => vm.CallCredentialsPath, v => v.txtCallCredentialsPath38.Text).DisposeWith(currentTypeDisposables);
                            break;
                    }
                })
                .DisposeWith(disposables);

            //mux
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.togMux4Ray.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMaxInnerConns4Ray, v => v.txtMuxMaxInnerConns4Ray.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxXudpMaxInnerConns4Ray, v => v.txtMuxXudpMaxInnerConns4Ray.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxXudpProxyUDP4434Ray, v => v.cmbMuxXudpProxyUDP4434Ray.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMaxReuseTimes4Ray, v => v.txtMuxMaxReuseTimes4Ray.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxXudpMaxReuseTimes4Ray, v => v.txtMuxXudpMaxReuseTimes4Ray.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.txtMuxMaxInnerConns4Ray.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.txtMuxXudpMaxInnerConns4Ray.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.cmbMuxXudpProxyUDP4434Ray.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.txtMuxMaxReuseTimes4Ray.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Ray, v => v.txtMuxXudpMaxReuseTimes4Ray.IsEnabled).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.togMux4Box.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxProtocol4Box, v => v.cmbMuxProtocol4Box.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMaxConnections4Box, v => v.txtMuxMaxConnections4Box.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMinStreams4Box, v => v.txtMuxMinStreams4Box.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxMaxStreams4Box, v => v.txtMuxMaxStreams4Box.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxPadding4Box, v => v.togMuxPadding4Box.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.cmbMuxProtocol4Box.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.txtMuxMaxConnections4Box.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.txtMuxMinStreams4Box.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.txtMuxMaxStreams4Box.IsEnabled).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.MuxEnabled4Box, v => v.togMuxPadding4Box.IsEnabled).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.Network, v => v.cmbNetwork.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.RawHeaderType, v => v.cmbHeaderTypeRaw.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Host, v => v.txtRequestHostRaw.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Path, v => v.txtPathRaw.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.KcpHeaderType, v => v.cmbHeaderTypeKcp.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.KcpSeed, v => v.txtKcpSeed.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.KcpMtu, v => v.txtKcpMtu.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.Host, v => v.txtRequestHostWs.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Path, v => v.txtPathWs.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.Host, v => v.txtRequestHostHttpupgrade.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Path, v => v.txtPathHttpupgrade.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.XhttpMode, v => v.cmbHeaderTypeXhttp.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Host, v => v.txtRequestHostXhttp.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Path, v => v.txtPathXhttp.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XhttpExtra, v => v.txtExtraXhttp.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.GrpcMode, v => v.cmbHeaderTypeGrpc.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.GrpcAuthority, v => v.txtRequestHostGrpc.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.GrpcServiceName, v => v.txtPathGrpc.Text).DisposeWith(disposables);

            cmbProviderXdrive.ItemsSource = Global.XdriveProviders;
            this.Bind(ViewModel, vm => vm.XdriveProvider, v => v.cmbProviderXdrive.Text).DisposeWith(disposables);
            cmbServiceXdrive.ItemsSource = Global.XdriveServices;
            this.Bind(ViewModel, vm => vm.XdriveService, v => v.cmbServiceXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveRemoteFolder, v => v.txtRemoteFolderXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveSecrets, v => v.txtSecretsXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveS3Endpoint, v => v.txtEndpointXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveS3Bucket, v => v.txtBucketXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveS3Region, v => v.txtRegionXdrive.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveS3PathStyle, v => v.togPathStyleXdrive.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.XdriveExtra, v => v.txtExtraXdrive.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.SelectedSource.StreamSecurity, v => v.cmbStreamSecurity.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Sni, v => v.txtSNI.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.AllowInsecure, v => v.togAllowInsecure.IsChecked).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Fingerprint, v => v.cmbFingerprint.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Alpn, v => v.cmbAlpn.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.CertSha, v => v.txtCertSha256Pinning.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.CertTip, v => v.labCertPinning.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Cert, v => v.txtCert.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.Cert, v => v.txtCert.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.EchConfigList, v => v.txtEchConfigList.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.VerifyPeerCertByName, v => v.txtVerifyPeerCertByName.Text).DisposeWith(disposables);

            //reality
            this.Bind(ViewModel, vm => vm.SelectedSource.Sni, v => v.txtSNI2.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Fingerprint, v => v.cmbFingerprint2.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.PublicKey, v => v.txtPublicKey.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.ShortId, v => v.txtShortId.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.SpiderX, v => v.txtSpiderX.Text).DisposeWith(disposables);
            this.Bind(ViewModel, vm => vm.SelectedSource.Mldsa65Verify, v => v.txtMldsa65Verify.Text).DisposeWith(disposables);

            this.Bind(ViewModel, vm => vm.SelectedSource.Finalmask, v => v.txtFinalmask.Text).DisposeWith(disposables);

            this.BindCommand(ViewModel, vm => vm.FetchCertCmd, v => v.btnFetchCert).DisposeWith(disposables);
            this.BindCommand(ViewModel, vm => vm.FetchCertChainCmd, v => v.btnFetchCertChain).DisposeWith(disposables);
            this.BindCommand(ViewModel, vm => vm.SaveCmd, v => v.btnSave).DisposeWith(disposables);
        });

        WindowsUtils.SetDarkBorder(this, ConfigTextHandler.Config.UiItem.CurrentTheme);
    }

    private void InitializeData(ProfileItem profileItem)
    {
        Title = $"{profileItem.ConfigType}";
        var lstStreamSecurity = new List<string> { string.Empty, Global.StreamSecurity };
        switch (profileItem.ConfigType)
        {
            case EConfigType.VMess:
                gridVMess.Visibility = Visibility.Visible;
                cmbSecurity.ItemsSource = Global.VmessSecurities;
                break;

            case EConfigType.Shadowsocks:
                gridSs.Visibility = Visibility.Visible;
                cmbSecurity3.ItemsSource = AppManager.Instance.GetShadowsocksSecurities(profileItem);
                break;

            case EConfigType.SOCKS:
                gridSocks.Visibility = Visibility.Visible;
                break;

            case EConfigType.HTTP:
                gridSocks.Visibility = Visibility.Visible;
                tbHttpHeaders.Visibility = Visibility.Visible;
                txtHttpHeadersJson.Visibility = Visibility.Visible;
                break;

            case EConfigType.VLESS:
                gridVLESS.Visibility = Visibility.Visible;
                lstStreamSecurity.Add(Global.StreamSecurityReality);
                cmbFlow5.ItemsSource = Global.Flows;
                break;

            case EConfigType.Trojan:
                gridTrojan.Visibility = Visibility.Visible;
                lstStreamSecurity.Add(Global.StreamSecurityReality);
                break;

            case EConfigType.Hysteria2:
                gridHysteria2.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                cmbFingerprint.IsEnabled = false;
                cmbAlpn.IsEnabled = false;
                break;

            case EConfigType.TUIC:
                gridTuic.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                cmbFingerprint.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbCongestionControl8.ItemsSource = Global.TuicCongestionControls;
                break;

            case EConfigType.WireGuard:
                gridWireguard.Visibility = Visibility.Visible;

                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;

                break;

            case EConfigType.Anytls:
                gridAnytls.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                lstStreamSecurity.Add(Global.StreamSecurityReality);
                gridFinalmask.Visibility = Visibility.Collapsed;
                break;

            case EConfigType.Naive:
                gridNaive.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                cmbFingerprint.IsEnabled = false;
                cmbAlpn.IsEnabled = false;
                togAllowInsecure.IsEnabled = false;

                cmbCongestionControl12.ItemsSource = Global.NaiveCongestionControls;
                break;

            case EConfigType.MASQUE:
                gridMasque.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                lstStreamSecurity.Remove(string.Empty);
                if (string.IsNullOrEmpty(profileItem.StreamSecurity))
                {
                    profileItem.StreamSecurity = lstStreamSecurity.First();
                }
                break;

            case EConfigType.Snell:
                gridSnell.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbSnellVersion15.ItemsSource = Global.SnellVersions.Select(v => v.ToString()).ToList();
                cmbSnellObfsMode15.ItemsSource = Global.SnellObfsModes;
                cmbSnellMode15.ItemsSource = Global.SnellModes;
                break;

            case EConfigType.Mieru:
                gridMieru.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbMieruProtocol16.ItemsSource = new List<string> { "TCP", "UDP" };
                break;

            case EConfigType.Sudoku:
                gridSudoku.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                break;

            case EConfigType.TrustTunnel:
                gridTrustTunnel.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                lstStreamSecurity.Remove(string.Empty);
                if (string.IsNullOrEmpty(profileItem.StreamSecurity))
                {
                    profileItem.StreamSecurity = lstStreamSecurity.First();
                }

                cmbCongestionControl18.ItemsSource = Global.TuicCongestionControls;
                break;

            case EConfigType.SSH:
                gridSsh.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                break;

            case EConfigType.ShadowQUIC:
                gridShadowQuic.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbCongestionControl20.ItemsSource = Global.TuicCongestionControls;
                break;

            case EConfigType.Juicity:
                gridJuicity.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                lstStreamSecurity.Remove(string.Empty);
                if (string.IsNullOrEmpty(profileItem.StreamSecurity))
                {
                    profileItem.StreamSecurity = lstStreamSecurity.First();
                }

                cmbCongestionControl21.ItemsSource = Global.TuicCongestionControls;
                break;

            case EConfigType.GooseRelay:
                gridGooseRelay.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                break;

            case EConfigType.ShadowTLS:
                gridShadowTls.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                lstStreamSecurity.Remove(string.Empty);
                if (string.IsNullOrEmpty(profileItem.StreamSecurity))
                {
                    profileItem.StreamSecurity = lstStreamSecurity.First();
                }

                cmbShadowTlsVersion23.ItemsSource = Global.ShadowTlsVersions.Select(v => v.ToString()).ToList();
                cmbShadowTlsInnerMethod23.ItemsSource = Global.SsSecuritiesInSingbox;
                break;

            case EConfigType.ShadowsocksR:
                gridShadowsocksR.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbSsrMethod24.ItemsSource = Global.SsrMethods;
                cmbSsrProtocol24.ItemsSource = Global.SsrProtocols;
                cmbSsrObfs24.ItemsSource = Global.SsrObfsModes;
                break;

            case EConfigType.DNSTT:
                gridDnstt.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbDnsttRecordType25.ItemsSource = Global.DnsttRecordTypes;
                break;

            case EConfigType.MasterDNS:
                gridMasterDns.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbMasterDnsEncryption26.ItemsSource = Global.MasterDnsEncryptions;
                cmbMasterDnsMode26.ItemsSource = Global.MasterDnsModes;
                cmbMasterDnsBalancing26.ItemsSource = Global.MasterDnsBalancingModes;
                break;

            case EConfigType.Soar:
                gridSoar.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbSoarTcp27.ItemsSource = Global.SoarTcpModes;
                break;

            case EConfigType.Psiphon:
                gridPsiphon.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbPsiphonProtocolMode28.ItemsSource = Global.PsiphonProtocolModes;
                break;

            case EConfigType.Tor:
                gridTor.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                break;

            case EConfigType.WARP:
                gridWarp.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;

                cmbWarpMode30.ItemsSource = Global.WarpModes;
                cmbWarpNoiseMode30.ItemsSource = Global.WarpNoiseModes;
                cmbWarpVhttp30.ItemsSource = Global.WarpVhttpModes;
                break;

            case EConfigType.AmneziaWG:
                gridAmneziaWg.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                break;

            case EConfigType.OpenVPN:
                gridOpenVpn.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                cmbOvpnNetwork32.ItemsSource = Global.OpenVpnNetworks;
                break;

            case EConfigType.OpenConnect:
                gridOpenConnect.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                cmbOcFlavor33.ItemsSource = Global.OpenConnectFlavors;
                break;

            case EConfigType.IKEv2:
                gridIkev2.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                cmbIkeTransport34.ItemsSource = Global.Ikev2Transports;
                break;

            case EConfigType.SSTP:
                gridSstp.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                break;

            case EConfigType.Tailscale:
                gridTailscale.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                break;

            case EConfigType.Bond:
                gridBond.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                break;

            case EConfigType.Call:
                gridCall.Visibility = Visibility.Visible;
                sepa2.Visibility = Visibility.Collapsed;
                gridTransport.Visibility = Visibility.Collapsed;
                gridTls.Visibility = Visibility.Collapsed;
                gridTlsMore.Visibility = Visibility.Collapsed;
                gridRealityMore.Visibility = Visibility.Collapsed;
                cmbCoreType.IsEnabled = false;
                gridFinalmask.Visibility = Visibility.Collapsed;
                cmbCallPlatform38.ItemsSource = Global.CallPlatforms;
                cmbCallMode38.ItemsSource = Global.CallModes;
                break;
        }

        // Keep the mux editor reachable when the stored profile has mux enabled on a type that does not support it,
        // otherwise the user has no way to turn it off.
        var muxExtra = profileItem.GetMuxExtra();
        var mux4Ray = Global.XrayMuxSupportConfigType.Contains(profileItem.ConfigType) || muxExtra.Xray?.Enabled == true;
        var mux4Sbox = Global.SingboxMuxSupportConfigType.Contains(profileItem.ConfigType) || muxExtra.SingBox?.Enabled == true;
        gridMux.Visibility = mux4Ray || mux4Sbox ? Visibility.Visible : Visibility.Collapsed;
        stkMux4Ray.Visibility = stkMuxSetting4Ray.Visibility = mux4Ray ? Visibility.Visible : Visibility.Collapsed;
        stkMux4Box.Visibility = stkMuxSetting4Box.Visibility = mux4Sbox ? Visibility.Visible : Visibility.Collapsed;

        cmbStreamSecurity.ItemsSource = lstStreamSecurity;
        cmbStreamSecurity.SelectedItem = profileItem.StreamSecurity;
    }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        txtRemarks.Focus();
    }

    private void CmbNetwork_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        SetTransportGridVisibility();
    }

    private void CmbHeaderTypeRaw_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        SetRawHttpFieldsVisibility();
    }

    private void CmbStreamSecurity_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var security = cmbStreamSecurity.SelectedItem?.ToString();
        if (security == Global.StreamSecurityReality)
        {
            gridRealityMore.Visibility = Visibility.Visible;
            gridTlsMore.Visibility = Visibility.Collapsed;
        }
        else if (security == Global.StreamSecurity)
        {
            gridRealityMore.Visibility = Visibility.Collapsed;
            gridTlsMore.Visibility = Visibility.Visible;
        }
        else
        {
            gridRealityMore.Visibility = Visibility.Collapsed;
            gridTlsMore.Visibility = Visibility.Collapsed;
        }
    }

    private void btnGUID_Click(object sender, RoutedEventArgs e)
    {
        txtId.Text =
        txtId5.Text = Utils.GetGuid();
    }

    private void SetTransportGridVisibility()
    {
        var network = cmbNetwork.SelectedItem?.ToString();
        if (network.IsNullOrEmpty())
        {
            network = Global.DefaultNetwork;
        }

        gridTransportRaw.Visibility = Visibility.Collapsed;
        gridTransportKcp.Visibility = Visibility.Collapsed;
        gridTransportWs.Visibility = Visibility.Collapsed;
        gridTransportHttpupgrade.Visibility = Visibility.Collapsed;
        gridTransportXhttp.Visibility = Visibility.Collapsed;
        gridTransportGrpc.Visibility = Visibility.Collapsed;
        gridTransportXdrive.Visibility = Visibility.Collapsed;

        switch (network)
        {
            case nameof(ETransport.raw):
                gridTransportRaw.Visibility = Visibility.Visible;
                break;

            case nameof(ETransport.kcp):
                gridTransportKcp.Visibility = Visibility.Visible;
                break;

            case nameof(ETransport.ws):
                gridTransportWs.Visibility = Visibility.Visible;
                break;

            case nameof(ETransport.httpupgrade):
                gridTransportHttpupgrade.Visibility = Visibility.Visible;
                break;

            case nameof(ETransport.xhttp):
                gridTransportXhttp.Visibility = Visibility.Visible;
                break;

            case nameof(ETransport.grpc):
                gridTransportGrpc.Visibility = Visibility.Visible;
                break;

            case nameof(ETransport.xdrive):
                gridTransportXdrive.Visibility = Visibility.Visible;
                break;

            default:
                gridTransportRaw.Visibility = Visibility.Visible;
                break;
        }

        SetRawHttpFieldsVisibility();
    }

    private void SetRawHttpFieldsVisibility()
    {
        var network = cmbNetwork.SelectedItem?.ToString();
        if (network.IsNullOrEmpty())
        {
            network = Global.DefaultNetwork;
        }

        var rawHeaderType = cmbHeaderTypeRaw.SelectedItem?.ToString();
        var showRawHttpFields = network == nameof(ETransport.raw)
                                && rawHeaderType == Global.RawHeaderHttp;
        gridTransportRawHttp.Visibility = showRawHttpFields
            ? Visibility.Visible
            : Visibility.Collapsed;
    }
}
