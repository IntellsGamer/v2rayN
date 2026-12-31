namespace ServiceLib.Tests.Fmt;

public class FmtHandlerTests
{
    /// <summary>
    /// One profile factory per protocol that <see cref="FmtHandler.GetShareUri" /> can export.
    /// The suite below asserts that this map and <see cref="Global.ProtocolShares" /> agree, so a
    /// newly exportable protocol cannot be added without a round-trip case.
    /// </summary>
    private static readonly Dictionary<EConfigType, Func<ProfileItem>> ShareProfileFactories = new()
    {
        [EConfigType.VMess] = CreateVmessProfile,
        [EConfigType.Shadowsocks] = CreateShadowsocksProfile,
        [EConfigType.SOCKS] = CreateSocksProfile,
        [EConfigType.VLESS] = CreateVlessProfile,
        [EConfigType.Trojan] = CreateTrojanProfile,
        [EConfigType.Hysteria2] = CreateHysteria2Profile,
        [EConfigType.TUIC] = CreateTuicProfile,
        [EConfigType.WireGuard] = CreateWireguardProfile,
        [EConfigType.Anytls] = CreateAnytlsProfile,
        [EConfigType.Naive] = () => CreateNaiveProfile(false),
        [EConfigType.Snell] = CreateSnellProfile,
        [EConfigType.Mieru] = CreateMieruProfile,
        [EConfigType.Sudoku] = CreateSudokuProfile,
        [EConfigType.TrustTunnel] = CreateTrustTunnelProfile,
        [EConfigType.SSH] = CreateSshProfile,
        [EConfigType.ShadowQUIC] = CreateShadowQuicProfile,
        [EConfigType.Juicity] = CreateJuicityProfile,
        [EConfigType.GooseRelay] = CreateGooseRelayProfile,
        [EConfigType.ShadowTLS] = CreateShadowTlsProfile,
        [EConfigType.ShadowsocksR] = CreateShadowsocksRProfile,
        [EConfigType.DNSTT] = CreateDnsttProfile,
        [EConfigType.MasterDNS] = CreateMasterDnsProfile,
        [EConfigType.Soar] = CreateSoarProfile,
        [EConfigType.Psiphon] = CreatePsiphonProfile,
        [EConfigType.Tor] = CreateTorProfile,
        [EConfigType.WARP] = CreateWarpProfile,
        [EConfigType.AmneziaWG] = CreateAmneziaWgProfile,
        [EConfigType.OpenVPN] = CreateOpenVpnProfile,
        [EConfigType.OpenConnect] = CreateOpenConnectProfile,
        [EConfigType.IKEv2] = CreateIkev2Profile,
        [EConfigType.SSTP] = CreateSstpProfile,
        [EConfigType.Tailscale] = CreateTailscaleProfile,
        [EConfigType.Bond] = CreateBondProfile,
        [EConfigType.Call] = CreateCallProfile,
    };

    [Test]
    public async Task ShareUriSuite_ShouldCoverAndRoundTripEveryExportableProtocol()
    {
        var uncovered = string.Join(", ", Global.ProtocolShares.Keys.Except(ShareProfileFactories.Keys));
        var unexpected = string.Join(", ", ShareProfileFactories.Keys.Except(Global.ProtocolShares.Keys));

        await uncovered.Should().BeEqualTo(string.Empty);
        await unexpected.Should().BeEqualTo(string.Empty);

        foreach (var (configType, factory) in ShareProfileFactories)
        {
            var source = factory();

            var resolved = await ExportThenImport(source);

            await resolved.ConfigType.Should().BeEqualTo(configType);
            await resolved.Address.Should().BeEqualTo(source.Address);
            await resolved.Port.Should().BeEqualTo(source.Port);
        }
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Vmess_ShouldRoundTripBasicFields()
    {
        var source = CreateVmessProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.GetProtocolExtra().AlterId.Should().BeEqualTo(source.GetProtocolExtra().AlterId);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Vless_ShouldRoundTripBasicFields()
    {
        var source = CreateVlessProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.GetProtocolExtra().VlessEncryption.Should().BeEqualTo(Global.None);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Shadowsocks_ShouldRoundTripBasicFields()
    {
        var source = CreateShadowsocksProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.GetProtocolExtra().SsMethod.Should().BeEqualTo(source.GetProtocolExtra().SsMethod);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Socks_ShouldRoundTripBasicFields()
    {
        var source = CreateSocksProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Trojan_ShouldRoundTripBasicFields()
    {
        var source = CreateTrojanProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await AssertRawTransportFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.GetAllowInsecure().Should().BeTrue();

        // Trojan is the one exporter that writes both spellings of the flag.
        await AssertExportContains(source, "allowInsecure=1", "insecure=1");
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Tuic_ShouldRoundTripUserInfoAndCongestionControl()
    {
        var source = CreateTuicProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.Alpn.Should().BeEqualTo(source.Alpn);
        await resolved.GetProtocolExtra().CongestionControl.Should()
            .BeEqualTo(source.GetProtocolExtra().CongestionControl);
        await resolved.GetAllowInsecure().Should().BeTrue();

        await AssertExportContains(source, "allow_insecure=1");
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Anytls_ShouldRoundTripBasicFields()
    {
        var source = CreateAnytlsProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await AssertRawTransportFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.Alpn.Should().BeEqualTo(source.Alpn);
        await resolved.GetAllowInsecure().Should().BeTrue();

        await AssertExportContains(source, "insecure=1");
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Hysteria2_ShouldRoundTripObfsAndNormalizePortRange()
    {
        var source = CreateHysteria2Profile();

        var resolved = await ExportThenImport(source);
        var sourceExtra = source.GetProtocolExtra();
        var resolvedExtra = resolved.GetProtocolExtra();

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.Alpn.Should().BeEqualTo(source.Alpn);
        await resolved.EchConfigList.Should().BeEqualTo(source.EchConfigList);
        await resolved.GetAllowInsecure().Should().BeTrue();
        await resolvedExtra.SalamanderPass.Should().BeEqualTo(sourceExtra.SalamanderPass);

        // Hysteria2Fmt stores a port range internally as "5000:6000" and emits the URI form.
        await resolvedExtra.Ports.Should().BeEqualTo("5000-6000");

        await AssertExportContains(source, "insecure=1", "obfs=salamander", "mport=5000-6000");
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Wireguard_ShouldRoundTripKeysAndInterface()
    {
        var source = CreateWireguardProfile();

        var resolved = await ExportThenImport(source);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await extra.WgPublicKey.Should().BeEqualTo(sourceExtra.WgPublicKey);
        await extra.WgPresharedKey.Should().BeEqualTo(sourceExtra.WgPresharedKey);
        await extra.WgReserved.Should().BeEqualTo(sourceExtra.WgReserved);
        await extra.WgInterfaceAddress.Should().BeEqualTo(sourceExtra.WgInterfaceAddress);
        await extra.WgMtu.Should().BeEqualTo(sourceExtra.WgMtu);
    }

    [Test]
    public async Task GetShareUri_Wireguard_ShouldEncodeKeysAndBracketIpv6()
    {
        var source = CreateWireguardProfile();

        // Base64 keys carry '/', '+' and '=', and the address is an IPv6 literal: both have to
        // survive the wire form, which a round trip through the same encoder would not prove.
        await AssertExportContains(
            source,
            Uri.EscapeDataString(source.Password),
            Uri.EscapeDataString(source.GetProtocolExtra().WgPublicKey ?? string.Empty),
            "@[2001:db8::40]:51820");
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Naive_ShouldRoundTripCredentialsOverHttps()
    {
        var source = CreateNaiveProfile(false);

        var resolved = await ExportThenImport(source, Global.NaiveHttpsProtocolShare);

        await AssertCommonShareFields(source, resolved);
        await AssertRawTransportFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.GetProtocolExtra().InsecureConcurrency.Should()
            .BeEqualTo(source.GetProtocolExtra().InsecureConcurrency);

        // NaiveFmt only ever sets this flag on the quic branch, so the https branch leaves it
        // unset rather than false - assert "is not quic" instead of an explicit false.
        await (resolved.GetProtocolExtra().NaiveQuic == true).Should().BeFalse();
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_NaiveQuic_ShouldRoundTripQuicScheme()
    {
        var source = CreateNaiveProfile(true);

        var resolved = await ExportThenImport(source, Global.NaiveQuicProtocolShare);

        await AssertCommonShareFields(source, resolved);
        await AssertRawTransportFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.GetProtocolExtra().InsecureConcurrency.Should()
            .BeEqualTo(source.GetProtocolExtra().InsecureConcurrency);
        await resolved.GetProtocolExtra().NaiveQuic.Should().BeTrue();
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Snell_ShouldRoundTripVersion6Fields()
    {
        var source = CreateSnellProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.SnellVersion.Should().BeEqualTo(sourceExtra.SnellVersion);
        await extra.SnellMode.Should().BeEqualTo(sourceExtra.SnellMode);
        await extra.SnellReuse.Should().BeEqualTo(sourceExtra.SnellReuse);
        await extra.SnellUserKey.Should().BeEqualTo(sourceExtra.SnellUserKey);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Mieru_ShouldRoundTripFields()
    {
        var source = CreateMieruProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.MieruProtocol.Should().BeEqualTo(sourceExtra.MieruProtocol);
        await extra.MieruPortRange.Should().BeEqualTo(sourceExtra.MieruPortRange);
        await extra.MieruMultiplexing.Should().BeEqualTo(sourceExtra.MieruMultiplexing);
        await extra.MieruHandshakeMode.Should().BeEqualTo(sourceExtra.MieruHandshakeMode);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Sudoku_ShouldRoundTripFields()
    {
        var source = CreateSudokuProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.SudokuAeadMethod.Should().BeEqualTo(sourceExtra.SudokuAeadMethod);
        await extra.SudokuTableType.Should().BeEqualTo(sourceExtra.SudokuTableType);
        await extra.SudokuPaddingMin.Should().BeEqualTo(sourceExtra.SudokuPaddingMin);
        await extra.SudokuPaddingMax.Should().BeEqualTo(sourceExtra.SudokuPaddingMax);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_TrustTunnel_ShouldRoundTripFields()
    {
        var source = CreateTrustTunnelProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.StreamSecurity.Should().BeEqualTo(Global.StreamSecurity);
        await resolved.GetAllowInsecure().Should().BeTrue();
        var extra = resolved.GetProtocolExtra();
        await extra.TrustTunnelQuic.Should().BeTrue();
        await extra.CongestionControl.Should().BeEqualTo(source.GetProtocolExtra().CongestionControl);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Ssh_ShouldRoundTripCredentials()
    {
        var source = CreateSshProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_ShadowQuic_ShouldRoundTripFields()
    {
        var source = CreateShadowQuicProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.GetProtocolExtra().CongestionControl
            .Should().BeEqualTo(source.GetProtocolExtra().CongestionControl);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Juicity_ShouldRoundTripFields()
    {
        var source = CreateJuicityProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.Alpn.Should().BeEqualTo("h3");
        await resolved.StreamSecurity.Should().BeEqualTo(Global.StreamSecurity);
        await resolved.GetAllowInsecure().Should().BeTrue();
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.CongestionControl.Should().BeEqualTo(sourceExtra.CongestionControl);
        await extra.JuicityPinnedCertSha.Should().BeEqualTo(sourceExtra.JuicityPinnedCertSha);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_GooseRelay_ShouldRoundTripFields()
    {
        var source = CreateGooseRelayProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.GooseScriptKeys.Should().BeEqualTo(sourceExtra.GooseScriptKeys);
        await extra.GooseSni.Should().BeEqualTo(sourceExtra.GooseSni);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_ShadowTls_ShouldRoundTripFields()
    {
        var source = CreateShadowTlsProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.Fingerprint.Should().BeEqualTo(source.Fingerprint);
        await resolved.StreamSecurity.Should().BeEqualTo(Global.StreamSecurity);
        await resolved.GetAllowInsecure().Should().BeTrue();
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.ShadowTlsVersion.Should().BeEqualTo(sourceExtra.ShadowTlsVersion);
        await extra.ShadowTlsInnerMethod.Should().BeEqualTo(sourceExtra.ShadowTlsInnerMethod);
        await extra.ShadowTlsInnerPassword.Should().BeEqualTo(sourceExtra.ShadowTlsInnerPassword);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_ShadowsocksR_ShouldRoundTripFields()
    {
        var source = CreateShadowsocksRProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.SsrMethod.Should().BeEqualTo(sourceExtra.SsrMethod);
        await extra.SsrProtocol.Should().BeEqualTo(sourceExtra.SsrProtocol);
        await extra.SsrProtocolParam.Should().BeEqualTo(sourceExtra.SsrProtocolParam);
        await extra.SsrObfs.Should().BeEqualTo(sourceExtra.SsrObfs);
        await extra.SsrObfsParam.Should().BeEqualTo(sourceExtra.SsrObfsParam);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Dnstt_ShouldRoundTripFields()
    {
        var source = CreateDnsttProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Username.Should().BeEqualTo(source.Username);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.DnsResolvers.Should().BeEqualTo(sourceExtra.DnsResolvers);
        await extra.DnsSocksPassword.Should().BeEqualTo(sourceExtra.DnsSocksPassword);
        await extra.DnsttRecordType.Should().BeEqualTo(sourceExtra.DnsttRecordType);
        await extra.DnsttUtls.Should().BeEqualTo(sourceExtra.DnsttUtls);
        await extra.DnsttMtu.Should().BeEqualTo(sourceExtra.DnsttMtu);
        await extra.DnsttRps.Should().BeEqualTo(sourceExtra.DnsttRps);
        await extra.DnsttCompat.Should().BeEqualTo(sourceExtra.DnsttCompat);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_MasterDns_ShouldRoundTripFields()
    {
        var source = CreateMasterDnsProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.DnsResolvers.Should().BeEqualTo(sourceExtra.DnsResolvers);
        await extra.MasterDnsEncryption.Should().BeEqualTo(sourceExtra.MasterDnsEncryption);
        await extra.MasterDnsMode.Should().BeEqualTo(sourceExtra.MasterDnsMode);
        await extra.MasterDnsBalancing.Should().BeEqualTo(sourceExtra.MasterDnsBalancing);
        await extra.MasterDnsPacketDuplication.Should().BeEqualTo(sourceExtra.MasterDnsPacketDuplication);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Soar_ShouldRoundTripFields()
    {
        var source = CreateSoarProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.DnsResolvers.Should().BeEqualTo(sourceExtra.DnsResolvers);
        await extra.SoarTcp.Should().BeEqualTo(sourceExtra.SoarTcp);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Psiphon_ShouldRoundTripFields()
    {
        var source = CreatePsiphonProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.PsiphonEgressRegion.Should().BeEqualTo(sourceExtra.PsiphonEgressRegion);
        await extra.PsiphonProtocolMode.Should().BeEqualTo(sourceExtra.PsiphonProtocolMode);
        await extra.PsiphonSponsorId.Should().BeEqualTo(sourceExtra.PsiphonSponsorId);
        await extra.PsiphonPropagationChannelId.Should().BeEqualTo(sourceExtra.PsiphonPropagationChannelId);
        await extra.PsiphonConfig.Should().BeEqualTo(sourceExtra.PsiphonConfig);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Tor_ShouldRoundTripFields()
    {
        var source = CreateTorProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.TorBridges.Should().BeEqualTo(sourceExtra.TorBridges);
        await extra.TorTransportPlugin.Should().BeEqualTo(sourceExtra.TorTransportPlugin);
        await extra.TorExitNodes.Should().BeEqualTo(sourceExtra.TorExitNodes);
        await extra.TorExecutablePath.Should().BeEqualTo(sourceExtra.TorExecutablePath);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Warp_ShouldRoundTripFields()
    {
        var source = CreateWarpProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.WarpMode.Should().BeEqualTo(sourceExtra.WarpMode);
        await extra.WarpLicense.Should().BeEqualTo(sourceExtra.WarpLicense);
        await extra.WarpMtu.Should().BeEqualTo(sourceExtra.WarpMtu);
        await extra.WarpNoiseCount.Should().BeEqualTo(sourceExtra.WarpNoiseCount);
        await extra.WarpNoiseSize.Should().BeEqualTo(sourceExtra.WarpNoiseSize);
        await extra.WarpNoiseDelay.Should().BeEqualTo(sourceExtra.WarpNoiseDelay);
        await extra.WarpNoiseMode.Should().BeEqualTo(sourceExtra.WarpNoiseMode);
        await extra.WarpScanner.Should().BeEqualTo(sourceExtra.WarpScanner);
        await extra.WarpVhttp.Should().BeEqualTo(sourceExtra.WarpVhttp);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_AmneziaWg_ShouldRoundTripFields()
    {
        var source = CreateAmneziaWgProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Password.Should().BeEqualTo(source.Password);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.WgPublicKey.Should().BeEqualTo(sourceExtra.WgPublicKey);
        await extra.WgPresharedKey.Should().BeEqualTo(sourceExtra.WgPresharedKey);
        await extra.WgInterfaceAddress.Should().BeEqualTo(sourceExtra.WgInterfaceAddress);
        await extra.AwgAllowedIps.Should().BeEqualTo(sourceExtra.AwgAllowedIps);
        await extra.WgReserved.Should().BeEqualTo(sourceExtra.WgReserved);
        await extra.WgMtu.Should().BeEqualTo(sourceExtra.WgMtu);
        await extra.WgDns.Should().BeEqualTo(sourceExtra.WgDns);
        await extra.AwgKeepalive.Should().BeEqualTo(sourceExtra.AwgKeepalive);
        await extra.AwgJc.Should().BeEqualTo(sourceExtra.AwgJc);
        await extra.AwgJmin.Should().BeEqualTo(sourceExtra.AwgJmin);
        await extra.AwgJmax.Should().BeEqualTo(sourceExtra.AwgJmax);
        await extra.AwgS1.Should().BeEqualTo(sourceExtra.AwgS1);
        await extra.AwgS2.Should().BeEqualTo(sourceExtra.AwgS2);
        await extra.AwgS3.Should().BeEqualTo(sourceExtra.AwgS3);
        await extra.AwgS4.Should().BeEqualTo(sourceExtra.AwgS4);
        await extra.AwgH1.Should().BeEqualTo(sourceExtra.AwgH1);
        await extra.AwgH2.Should().BeEqualTo(sourceExtra.AwgH2);
        await extra.AwgH3.Should().BeEqualTo(sourceExtra.AwgH3);
        await extra.AwgH4.Should().BeEqualTo(sourceExtra.AwgH4);
        await extra.AwgI1.Should().BeEqualTo(sourceExtra.AwgI1);
        await AssertExportContains(source, "jc=4", "jmin=40", "jmax=70", "s1=15", "s2=18");
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_OpenVpn_ShouldRoundTripFields()
    {
        var source = CreateOpenVpnProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.OvpnNetwork.Should().BeEqualTo(sourceExtra.OvpnNetwork);
        await extra.OvpnServers.Should().BeEqualTo(sourceExtra.OvpnServers);
        await extra.OvpnCa.Should().BeEqualTo(sourceExtra.OvpnCa);
        await extra.OvpnCert.Should().BeEqualTo(sourceExtra.OvpnCert);
        await extra.OvpnKey.Should().BeEqualTo(sourceExtra.OvpnKey);
        await extra.OvpnCipher.Should().BeEqualTo(sourceExtra.OvpnCipher);
        await extra.OvpnDataCiphers.Should().BeEqualTo(sourceExtra.OvpnDataCiphers);
        await extra.OvpnAuth.Should().BeEqualTo(sourceExtra.OvpnAuth);
        await extra.OvpnTlsAuthKey.Should().BeEqualTo(sourceExtra.OvpnTlsAuthKey);
        await extra.OvpnKeyDirection.Should().BeEqualTo(sourceExtra.OvpnKeyDirection);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_OpenConnect_ShouldRoundTripFields()
    {
        var source = CreateOpenConnectProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.GetAllowInsecure().Should().BeTrue();
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.OcFlavor.Should().BeEqualTo(sourceExtra.OcFlavor);
        await extra.OcAuthGroup.Should().BeEqualTo(sourceExtra.OcAuthGroup);
        await extra.OcPath.Should().BeEqualTo(sourceExtra.OcPath);
        await extra.OcCookie.Should().BeEqualTo(sourceExtra.OcCookie);
        await extra.OcCamouflageSecret.Should().BeEqualTo(sourceExtra.OcCamouflageSecret);
        await extra.OcNoUdp.Should().BeEqualTo(sourceExtra.OcNoUdp);
        await extra.OcPin.Should().BeEqualTo(sourceExtra.OcPin);
        await extra.OcCa.Should().BeEqualTo(sourceExtra.OcCa);
        await extra.OcClientCert.Should().BeEqualTo(sourceExtra.OcClientCert);
        await extra.OcClientKey.Should().BeEqualTo(sourceExtra.OcClientKey);
        await extra.OcBaseMtu.Should().BeEqualTo(sourceExtra.OcBaseMtu);
        await extra.OcTotpSecret.Should().BeEqualTo(sourceExtra.OcTotpSecret);
        await AssertExportContains(source, "flavor=gp", "group=staff", "insecure=1", "no_udp=1");
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Ikev2_ShouldRoundTripFields()
    {
        var source = CreateIkev2Profile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.IkePsk.Should().BeEqualTo(sourceExtra.IkePsk);
        await extra.IkeLocalId.Should().BeEqualTo(sourceExtra.IkeLocalId);
        await extra.IkeRemoteId.Should().BeEqualTo(sourceExtra.IkeRemoteId);
        await extra.IkeTransport.Should().BeEqualTo(sourceExtra.IkeTransport);
        await extra.IkeCa.Should().BeEqualTo(sourceExtra.IkeCa);
        await extra.IkeClientCert.Should().BeEqualTo(sourceExtra.IkeClientCert);
        await extra.IkeClientKey.Should().BeEqualTo(sourceExtra.IkeClientKey);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Sstp_ShouldRoundTripFields()
    {
        var source = CreateSstpProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        await resolved.Username.Should().BeEqualTo(source.Username);
        await resolved.Password.Should().BeEqualTo(source.Password);
        await resolved.Sni.Should().BeEqualTo(source.Sni);
        await resolved.GetAllowInsecure().Should().BeTrue();
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.SstpAuthMethods.Should().BeEqualTo(sourceExtra.SstpAuthMethods);
        await extra.SstpMppe.Should().BeEqualTo(sourceExtra.SstpMppe);
        await extra.SstpHost.Should().BeEqualTo(sourceExtra.SstpHost);
        await extra.SstpPath.Should().BeEqualTo(sourceExtra.SstpPath);
        await extra.SstpIdentity.Should().BeEqualTo(sourceExtra.SstpIdentity);
        await extra.SstpCa.Should().BeEqualTo(sourceExtra.SstpCa);
        await extra.SstpClientCert.Should().BeEqualTo(sourceExtra.SstpClientCert);
        await extra.SstpClientKey.Should().BeEqualTo(sourceExtra.SstpClientKey);
        await AssertExportContains(source, "insecure=1", "mppe=1");
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Tailscale_ShouldRoundTripFields()
    {
        var source = CreateTailscaleProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.TsAuthKey.Should().BeEqualTo(sourceExtra.TsAuthKey);
        await extra.TsControlUrl.Should().BeEqualTo(sourceExtra.TsControlUrl);
        await extra.TsHostname.Should().BeEqualTo(sourceExtra.TsHostname);
        await extra.TsExitNode.Should().BeEqualTo(sourceExtra.TsExitNode);
        await extra.TsExitNodeAllowLan.Should().BeEqualTo(sourceExtra.TsExitNodeAllowLan);
        await extra.TsAcceptRoutes.Should().BeEqualTo(sourceExtra.TsAcceptRoutes);
        await extra.TsEphemeral.Should().BeEqualTo(sourceExtra.TsEphemeral);
        await extra.TsAdvertiseRoutes.Should().BeEqualTo(sourceExtra.TsAdvertiseRoutes);
        await extra.TsAdvertiseTags.Should().BeEqualTo(sourceExtra.TsAdvertiseTags);
        await extra.TsAdvertiseExitNode.Should().BeEqualTo(sourceExtra.TsAdvertiseExitNode);
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Bond_ShouldRoundTripFields()
    {
        var source = CreateBondProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.BondLegs.Should().BeEqualTo(sourceExtra.BondLegs);
        await extra.BondDownloadRatios.Should().BeEqualTo(sourceExtra.BondDownloadRatios);
        await extra.BondUploadRatios.Should().BeEqualTo(sourceExtra.BondUploadRatios);
        await extra.BondCounts.Should().BeEqualTo(sourceExtra.BondCounts);
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task Bond_InvalidRatiosOrLegType_ShouldNotBeValid()
    {
        var badRatios = CreateBondProfile();
        badRatios.SetProtocolExtra(badRatios.GetProtocolExtra() with
        {
            BondDownloadRatios = "30,60",
        });
        await badRatios.IsValid().Should().BeFalse();

        var endpointLeg = CreateBondProfile();
        endpointLeg.SetProtocolExtra(endpointLeg.GetProtocolExtra() with
        {
            BondLegs = "tailscale://tskey-auth-test@#leg\n"
                + "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#leg-b",
        });
        await endpointLeg.IsValid().Should().BeFalse();

        var noLegs = CreateBondProfile();
        noLegs.SetProtocolExtra(noLegs.GetProtocolExtra() with { BondLegs = null });
        await noLegs.IsValid().Should().BeFalse();
    }

    [Test]
    public async Task GetShareUriAndResolveConfig_Call_ShouldRoundTripFields()
    {
        var source = CreateCallProfile();

        var resolved = await ExportThenImport(source);

        await AssertCommonShareFields(source, resolved);
        var extra = resolved.GetProtocolExtra();
        var sourceExtra = source.GetProtocolExtra();
        await extra.CallPlatform.Should().BeEqualTo(sourceExtra.CallPlatform);
        await extra.CallJoinLink.Should().BeEqualTo(sourceExtra.CallJoinLink);
        await extra.CallMode.Should().BeEqualTo(sourceExtra.CallMode);
        await extra.CallCookies.Should().BeEqualTo(sourceExtra.CallCookies);
        await extra.CallReadBuffer.Should().BeEqualTo(sourceExtra.CallReadBuffer);
        await extra.CallMaxBufferedAmount.Should().BeEqualTo(sourceExtra.CallMaxBufferedAmount);
        await extra.CallMemoryLimit.Should().BeEqualTo(sourceExtra.CallMemoryLimit);
        await extra.CallCredentialsPath.Should().BeEqualTo(sourceExtra.CallCredentialsPath);
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task Call_InvalidPlatformModeOrCredentialsPath_ShouldNotBeValid()
    {
        var badMode = CreateCallProfile();
        badMode.SetProtocolExtra(badMode.GetProtocolExtra() with { CallMode = "audio" });
        await badMode.IsValid().Should().BeFalse();

        var badPath = CreateCallProfile();
        badPath.SetProtocolExtra(badPath.GetProtocolExtra() with
        {
            CallCredentialsPath = "../box.json",
        });
        await badPath.IsValid().Should().BeFalse();

        var resolved = FmtHandler.ResolveConfig(
            "call://unknown?join_link=https%3A%2F%2Fexample.com%2Fcall#x", out _);
        await (resolved == null).Should().BeTrue();
    }

    [Test]
    [Arguments("p:a@ss#% +/=")]
    [Arguments("пароль 東京")]
    public async Task GetShareUriAndResolveConfig_Trojan_ShouldRoundTripEncodedCredentials(string password)
    {
        var source = CreateTrojanProfile();
        source.Password = password;
        source.Remarks = "Trojan — тест 東京 #1";

        var resolved = await ExportThenImport(source);

        await resolved.Password.Should().BeEqualTo(password);
        await resolved.Remarks.Should().BeEqualTo(source.Remarks);
    }

    [Test]
    public async Task ResolveConfig_UnsupportedProtocol_ShouldReturnNull()
    {
        var resolved = FmtHandler.ResolveConfig("not-a-share-uri", out var msg);

        await resolved.Should().BeNull();
        await msg.Should().NotBeNull();
        await msg.Should().NotBeEmpty();
    }

    [Test]
    public async Task GetShareUri_UnsupportedConfigType_ShouldReturnNull()
    {
        var item = new ProfileItem { ConfigType = EConfigType.PolicyGroup, Remarks = "group", };

        var uri = FmtHandler.GetShareUri(item);

        await uri.Should().BeNull();
    }

    private static async Task AssertCommonShareFields(ProfileItem source, ProfileItem resolved)
    {
        await resolved.ConfigType.Should().BeEqualTo(source.ConfigType);
        await resolved.Remarks.Should().BeEqualTo(source.Remarks);
        await resolved.Address.Should().BeEqualTo(source.Address);
        await resolved.Port.Should().BeEqualTo(source.Port);
    }

    /// <summary>
    /// Only for protocols whose exporter goes through the shared transport query
    /// (<c>security</c>, <c>type</c>, <c>headerType</c>). TUIC, Hysteria2 and WireGuard do not.
    /// </summary>
    private static async Task AssertRawTransportFields(ProfileItem source, ProfileItem resolved)
    {
        await resolved.Network.Should().BeEqualTo(source.Network);
        await resolved.StreamSecurity.Should().BeEqualTo(source.StreamSecurity);
        await resolved.GetTransportExtra().RawHeaderType.Should()
            .BeEqualTo(source.GetTransportExtra().RawHeaderType);
    }

    /// <summary>
    /// Asserts on the wire form itself. A round trip cannot catch an exporter and an importer that
    /// agree on the wrong spelling of a parameter, and the insecure flag is spelled differently by
    /// every protocol.
    /// </summary>
    private static async Task AssertExportContains(ProfileItem source, params string[] expectedFragments)
    {
        var uri = FmtHandler.GetShareUri(source);

        await uri.Should().NotBeNull();

        foreach (var fragment in expectedFragments)
        {
            await uri!.Contains(fragment, StringComparison.Ordinal).Should()
                .BeTrue().Because($"uri: {uri}, expected fragment: {fragment}");
        }
    }

    private static string ExpectedShareScheme(ProfileItem item)
    {
        if (item.ConfigType != EConfigType.Naive)
        {
            return Global.ProtocolShares[item.ConfigType];
        }

        // NaiveFmt never emits the "naive://" prefix that Global.ProtocolShares records for the
        // type; that entry is only read when importing.
        return item.GetProtocolExtra().NaiveQuic == true
            ? Global.NaiveQuicProtocolShare
            : Global.NaiveHttpsProtocolShare;
    }

    private static async Task<ProfileItem> ExportThenImport(ProfileItem source)
    {
        return await ExportThenImport(source, ExpectedShareScheme(source));
    }

    private static async Task<ProfileItem> ExportThenImport(ProfileItem source, string expectedPrefix)
    {
        var uri = FmtHandler.GetShareUri(source);

        await uri.Should().NotBeNull();
        await uri.Should().NotBeEmpty();
        await uri!.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase).Should().BeTrue();

        var resolved = FmtHandler.ResolveConfig(uri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {uri}, msg: {msg}");
        return resolved!;
    }

    private static ProfileItem CreateVmessProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.VMess,
            Remarks = "vmess demo",
            Address = "example.com",
            Port = 443,
            Password = Guid.NewGuid().ToString(),
            Network = nameof(ETransport.raw),
            StreamSecurity = string.Empty,
        };

        item.SetProtocolExtra(new ProtocolExtraItem { AlterId = "0", VmessSecurity = Global.DefaultSecurity, });
        item.SetTransportExtra(new TransportExtraItem { RawHeaderType = Global.None, });

        return item;
    }

    private static ProfileItem CreateVlessProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.VLESS,
            Remarks = "vless demo",
            Address = "vless.example",
            Port = 8443,
            Password = Guid.NewGuid().ToString(),
            Network = nameof(ETransport.raw),
            StreamSecurity = string.Empty,
        };

        item.SetProtocolExtra(new ProtocolExtraItem { VlessEncryption = Global.None, });
        item.SetTransportExtra(new TransportExtraItem { RawHeaderType = Global.None, });

        return item;
    }

    private static ProfileItem CreateShadowsocksProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Shadowsocks,
            Remarks = "ss demo",
            Address = "1.2.3.4",
            Port = 8388,
            Password = "pass123",
            Network = nameof(ETransport.raw),
            StreamSecurity = string.Empty,
        };

        item.SetProtocolExtra(new ProtocolExtraItem { SsMethod = "aes-128-gcm", });
        item.SetTransportExtra(new TransportExtraItem { RawHeaderType = Global.None, });

        return item;
    }

    private static ProfileItem CreateSocksProfile()
    {
        return new ProfileItem
        {
            ConfigType = EConfigType.SOCKS,
            Remarks = "socks demo",
            Address = "127.0.0.1",
            Port = 1080,
            Username = "user",
            Password = "pass",
        };
    }

    private static ProfileItem CreateTrojanProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Trojan,
            Remarks = "trojan demo",
            Address = "trojan.example",
            Port = 443,
            Password = "trojan-pass",
            Network = nameof(ETransport.raw),
            StreamSecurity = Global.StreamSecurity,
            Sni = "sni.trojan.example",
            AllowInsecure = Global.StringTrue,
        };

        item.SetTransportExtra(new TransportExtraItem { RawHeaderType = Global.None, });

        return item;
    }

    private static ProfileItem CreateTuicProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.TUIC,
            Remarks = "tuic demo",
            Address = "tuic.example",
            Port = 8443,
            // A colon separates the two halves of the TUIC user info, so it cannot appear in the
            // uuid; a fixed value also keeps a failure reproducible.
            Username = "01234567-89ab-cdef-0123-456789abcdef",
            Password = "tuic-pass",
            Sni = "sni.tuic.example",
            Alpn = "h3",
            AllowInsecure = Global.StringTrue,
        };

        item.SetProtocolExtra(new ProtocolExtraItem { CongestionControl = "bbr", });

        return item;
    }

    private static ProfileItem CreateAnytlsProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Anytls,
            Remarks = "anytls demo",
            Address = "anytls.example",
            Port = 8443,
            Password = "anytls-pass",
            Network = nameof(ETransport.raw),
            StreamSecurity = Global.StreamSecurity,
            Sni = "sni.anytls.example",
            Alpn = "h2,http/1.1",
            AllowInsecure = Global.StringTrue,
        };

        item.SetTransportExtra(new TransportExtraItem { RawHeaderType = Global.None, });

        return item;
    }

    private static ProfileItem CreateHysteria2Profile()
    {
        // CertSha is deliberately left unset: the importer turns AllowInsecure on by itself when a
        // pinSHA256 is present, which would mask an exporter that stopped emitting insecure=1.
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Hysteria2,
            Remarks = "hysteria2 demo",
            Address = "hy2.example",
            Port = 8443,
            Password = "demo-user:demo-pass",
            Sni = "sni.hy2.example",
            Alpn = "h3",
            EchConfigList = "AAj+DQAEAAAAAA==",
            AllowInsecure = Global.StringTrue,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            SalamanderPass = "salamander-pass",
            Ports = "5000:6000",
        });

        return item;
    }

    private static string CreateWireguardKey(byte value)
    {
        return Convert.ToBase64String(Enumerable.Repeat(value, 32).ToArray());
    }

    private static ProfileItem CreateWireguardProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.WireGuard,
            Remarks = "WireGuard — тест 東京 #1",
            Address = "2001:db8::40",
            Port = 51820,
            Password = CreateWireguardKey(0xFE),
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            WgPublicKey = CreateWireguardKey(0xFD),
            WgPresharedKey = CreateWireguardKey(0xFC),
            WgReserved = "1,2,255",
            WgInterfaceAddress = "10.0.0.2/32,fd00::2/128",
            WgMtu = 1420,
        });

        return item;
    }

    private static ProfileItem CreateNaiveProfile(bool quic)
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Naive,
            Remarks = quic ? "naive quic demo" : "naive https demo",
            Address = "naive.example",
            Port = 443,
            Username = "naive-user",
            Password = "päss:word@/?#&=+ 東京",
            Network = nameof(ETransport.raw),
            StreamSecurity = Global.None,
        };

        item.SetProtocolExtra(new ProtocolExtraItem { NaiveQuic = quic, InsecureConcurrency = 4, });
        item.SetTransportExtra(new TransportExtraItem { RawHeaderType = Global.None, });

        return item;
    }

    private static ProfileItem CreateSnellProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Snell,
            Remarks = "snell demo",
            Address = "snell.example",
            Port = 8443,
            Password = "snell-psk",
            Sni = "sni.snell.example",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            SnellVersion = 6,
            SnellMode = "default",
            SnellReuse = true,
            SnellUserKey = "user-key",
        });

        return item;
    }

    private static ProfileItem CreateMieruProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Mieru,
            Remarks = "mieru demo",
            Address = "mieru.example",
            Port = 8964,
            Username = "mieru-user",
            Password = "mieru-pass",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            MieruProtocol = "TCP",
            MieruPortRange = "8964-8970",
            MieruMultiplexing = "MULTIPLEXING_LOW",
            MieruHandshakeMode = "HANDSHAKE_STANDARD",
        });

        return item;
    }

    private static ProfileItem CreateSudokuProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Sudoku,
            Remarks = "sudoku demo",
            Address = "sudoku.example",
            Port = 8443,
            Password = "sudoku-key",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            SudokuAeadMethod = "aes-128-gcm",
            SudokuTableType = "prefer_ascii",
            SudokuPaddingMin = 10,
            SudokuPaddingMax = 100,
        });

        return item;
    }

    private static ProfileItem CreateTrustTunnelProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.TrustTunnel,
            Remarks = "trusttunnel demo",
            Address = "trusttunnel.example",
            Port = 443,
            Username = "tt-user",
            Password = "tt-pass",
            StreamSecurity = Global.StreamSecurity,
            Sni = "sni.trusttunnel.example",
            AllowInsecure = Global.StringTrue,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            TrustTunnelQuic = true,
            CongestionControl = "bbr",
        });

        return item;
    }

    private static ProfileItem CreateSshProfile()
    {
        return new ProfileItem
        {
            ConfigType = EConfigType.SSH,
            Remarks = "ssh demo",
            Address = "ssh.example",
            Port = 2222,
            Username = "ssh-user",
            Password = "ssh-pass",
        };
    }

    private static ProfileItem CreateShadowQuicProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.ShadowQUIC,
            Remarks = "shadowquic demo",
            Address = "sq.example",
            Port = 443,
            Username = "sq-user",
            Password = "sq-pass",
            Sni = "sni.sq.example",
        };

        item.SetProtocolExtra(new ProtocolExtraItem { CongestionControl = "bbr", });

        return item;
    }

    private static ProfileItem CreateJuicityProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Juicity,
            Remarks = "juicity demo",
            Address = "juicity.example",
            Port = 443,
            Username = "01234567-89ab-cdef-0123-456789abcdef",
            Password = "juicity-pass",
            StreamSecurity = Global.StreamSecurity,
            Sni = "sni.juicity.example",
            Alpn = "h3",
            AllowInsecure = Global.StringTrue,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            CongestionControl = "bbr",
            JuicityPinnedCertSha = "0123456789abcdef",
        });

        return item;
    }

    private static ProfileItem CreateGooseRelayProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.GooseRelay,
            Remarks = "gooserelay demo",
            Address = "216.239.38.120",
            Port = 443,
            Password = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            GooseScriptKeys = "AKfycDemo1,AKfycDemo2",
            GooseSni = "www.google.com,mail.google.com",
        });

        return item;
    }

    private static ProfileItem CreateShadowTlsProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.ShadowTLS,
            Remarks = "shadowtls demo",
            Address = "shadowtls.example",
            Port = 8443,
            Password = "outer-pass",
            StreamSecurity = Global.StreamSecurity,
            Sni = "cdn.example",
            Fingerprint = "chrome",
            AllowInsecure = Global.StringTrue,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            ShadowTlsVersion = 3,
            ShadowTlsInnerMethod = "2022-blake3-aes-128-gcm",
            ShadowTlsInnerPassword = "inner-pass",
        });

        return item;
    }

    private static ProfileItem CreateShadowsocksRProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.ShadowsocksR,
            Remarks = "shadowsocksr demo",
            Address = "ssr.example",
            Port = 8388,
            Password = "ssr-pass",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            SsrMethod = "aes-256-cfb",
            SsrProtocol = "auth_aes128_md5",
            SsrProtocolParam = "12345:abc",
            SsrObfs = "tls1.2_ticket_auth",
            SsrObfsParam = "cdn.example",
        });

        return item;
    }

    private static ProfileItem CreateDnsttProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.DNSTT,
            Remarks = "dnstt demo",
            Address = "t.example.com",
            Port = Global.DnsTunnelPort,
            Password = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            Username = "socks-user",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            DnsResolvers = "8.8.8.8,1.1.1.1",
            DnsSocksPassword = "socks-pass",
            DnsttRecordType = "txt",
            DnsttUtls = "Chrome",
            DnsttMtu = 512,
            DnsttRps = 50,
            DnsttCompat = true,
        });

        return item;
    }

    private static ProfileItem CreateMasterDnsProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.MasterDNS,
            Remarks = "masterdns demo",
            Address = "v.example.com",
            Port = Global.DnsTunnelPort,
            Password = "test-key",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            DnsResolvers = "8.8.8.8,1.1.1.1",
            MasterDnsEncryption = "chacha20",
            MasterDnsMode = "socks5",
            MasterDnsBalancing = "least-loss",
            MasterDnsPacketDuplication = 2,
        });

        return item;
    }

    private static ProfileItem CreateSoarProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Soar,
            Remarks = "soar demo",
            Address = "t.example.com",
            Port = Global.DnsTunnelPort,
            Password = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            DnsResolvers = "8.8.8.8,1.1.1.1",
            SoarTcp = "auto",
        });

        return item;
    }

    private static ProfileItem CreatePsiphonProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Psiphon,
            Remarks = "psiphon demo",
            Address = string.Empty,
            Port = 0,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            PsiphonEgressRegion = "DE",
            PsiphonProtocolMode = "cdn",
            PsiphonSponsorId = "0123456789ABCDEF",
            PsiphonPropagationChannelId = "FEDCBA9876543210",
            PsiphonConfig = "eyJ0ZXN0IjoxfQ==",
        });

        return item;
    }

    private static ProfileItem CreateTorProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Tor,
            Remarks = "tor demo",
            Address = string.Empty,
            Port = 0,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            TorBridges = "obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc iat-mode=0\n192.0.2.2:9001 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            TorTransportPlugin = "obfs4 exec /usr/bin/obfs4proxy",
            TorExitNodes = "{us},{de}",
            TorExecutablePath = "/usr/bin/tor",
        });

        return item;
    }

    private static ProfileItem CreateWarpProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.WARP,
            Remarks = "warp demo",
            Address = "162.159.192.1",
            Port = 2408,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            WarpMode = "masque",
            WarpLicense = "test-license-key",
            WarpMtu = 1280,
            WarpNoiseCount = "40-80",
            WarpNoiseSize = "40-100",
            WarpNoiseDelay = "4-8",
            WarpNoiseMode = "m4",
            WarpScanner = true,
            WarpVhttp = "h3",
        });

        return item;
    }

    private const string TestCaPem = "-----BEGIN CERTIFICATE-----\nMIIBtestCA==\n-----END CERTIFICATE-----";
    private const string TestCertPem = "-----BEGIN CERTIFICATE-----\nMIIBtestCert==\n-----END CERTIFICATE-----";
    private const string TestKeyPem = "-----BEGIN PRIVATE KEY-----\nMIIBtestKey==\n-----END PRIVATE KEY-----";
    private const string TestStaticKey = "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----";

    private static ProfileItem CreateAmneziaWgProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.AmneziaWG,
            Remarks = "awg demo",
            Address = "awg.example.com",
            Port = 51820,
            Password = CreateWireguardKey(0x01),
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            WgPublicKey = CreateWireguardKey(0x02),
            WgPresharedKey = CreateWireguardKey(0x03),
            WgInterfaceAddress = "10.8.0.2/32",
            AwgAllowedIps = "0.0.0.0/0,::/0",
            WgReserved = "1,2,3",
            WgMtu = 1280,
            WgDns = "1.1.1.1",
            AwgKeepalive = 25,
            AwgJc = 4,
            AwgJmin = 40,
            AwgJmax = 70,
            AwgS1 = 15,
            AwgS2 = 18,
            AwgS3 = 20,
            AwgS4 = 22,
            AwgH1 = "100-200",
            AwgH2 = "300",
            AwgH3 = "400-500",
            AwgH4 = "600",
            AwgI1 = "<b 0x1234>",
        });

        return item;
    }

    private static ProfileItem CreateOpenVpnProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.OpenVPN,
            Remarks = "openvpn demo",
            Address = "vpn.example.com",
            Port = 1194,
            Username = "ovpn-user",
            Password = "ovpn-pass",
            Sni = "vpn.example.com",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            OvpnNetwork = "udp",
            OvpnServers = "backup.example.com:1195:tcp",
            OvpnCa = TestCaPem,
            OvpnCert = TestCertPem,
            OvpnKey = TestKeyPem,
            OvpnCipher = "AES-256-GCM",
            OvpnDataCiphers = "AES-256-GCM:AES-128-GCM",
            OvpnAuth = "SHA256",
            OvpnTlsAuthKey = TestStaticKey,
            OvpnKeyDirection = "client",
        });

        return item;
    }

    private static ProfileItem CreateOpenConnectProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.OpenConnect,
            Remarks = "openconnect demo",
            Address = "oc.example.com",
            Port = 8443,
            Username = "oc-user",
            Password = "oc-pass",
            Sni = "oc.example.com",
            AllowInsecure = Global.StringTrue,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            OcFlavor = "gp",
            OcAuthGroup = "staff",
            OcPath = "/ssl-vpn",
            OcCookie = "session-cookie",
            OcCamouflageSecret = "camo-secret",
            OcNoUdp = true,
            OcPin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            OcCa = TestCaPem,
            OcClientCert = TestCertPem,
            OcClientKey = TestKeyPem,
            OcBaseMtu = 1300,
            OcTotpSecret = "JBSWY3DPEHPK3PXP",
        });

        return item;
    }

    private static ProfileItem CreateIkev2Profile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.IKEv2,
            Remarks = "ikev2 demo",
            Address = "ike.example.com",
            Port = 500,
            Username = "ike-user",
            Password = "ike-pass",
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            IkePsk = "ike-psk",
            IkeLocalId = "client.example.com",
            IkeRemoteId = "ike.example.com",
            IkeTransport = "udp_encapsulation",
            IkeCa = TestCaPem,
            IkeClientCert = TestCertPem,
            IkeClientKey = TestKeyPem,
        });

        return item;
    }

    private static ProfileItem CreateSstpProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.SSTP,
            Remarks = "sstp demo",
            Address = "sstp.example.com",
            Port = 443,
            Username = "sstp-user",
            Password = "sstp-pass",
            Sni = "sstp.example.com",
            AllowInsecure = Global.StringTrue,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            SstpAuthMethods = "mschapv2,mschap",
            SstpMppe = true,
            SstpHost = "sstp.example.com",
            SstpPath = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/",
            SstpIdentity = "sstp-user",
            SstpCa = TestCaPem,
            SstpClientCert = TestCertPem,
            SstpClientKey = TestKeyPem,
        });

        return item;
    }

    private static ProfileItem CreateTailscaleProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Tailscale,
            Remarks = "tailscale demo",
            Address = string.Empty,
            Port = 0,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            TsAuthKey = "tskey-auth-test",
            TsControlUrl = "https://headscale.example.com",
            TsHostname = "v2rayn-node",
            TsExitNode = "exit-node-1",
            TsExitNodeAllowLan = true,
            TsAcceptRoutes = true,
            TsEphemeral = true,
            TsAdvertiseRoutes = "192.168.1.0/24",
            TsAdvertiseTags = "tag:proxy",
            TsAdvertiseExitNode = true,
        });

        return item;
    }

    private static ProfileItem CreateBondProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Bond,
            Remarks = "bond demo",
            Address = string.Empty,
            Port = 0,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            BondLegs = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#leg-a\n"
                + "vless://11111111-2222-3333-4444-555555555555@b.example.com:8443?security=tls#leg-b",
            BondDownloadRatios = "30,70",
            BondUploadRatios = "60,40",
            BondCounts = "1,1",
        });

        return item;
    }

    private static ProfileItem CreateCallProfile()
    {
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Call,
            Remarks = "call demo",
            Address = string.Empty,
            Port = 0,
        };

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            CallPlatform = "wbstream",
            CallJoinLink = "https://stream.wb.ru/room/abc123",
            CallMode = "dc",
            CallCookies = "[{\"name\":\"__wb_device_id\",\"value\":\"device-1\"}]",
            CallReadBuffer = 65536,
            CallMaxBufferedAmount = 1048576,
            CallMemoryLimit = 268435456,
            CallCredentialsPath = "call.json",
        });

        return item;
    }
}
