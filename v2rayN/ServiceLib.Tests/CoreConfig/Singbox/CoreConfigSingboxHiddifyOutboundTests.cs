namespace ServiceLib.Tests.CoreConfig.Singbox;

public class CoreConfigSingboxHiddifyOutboundTests : CoreConfigSingboxServiceTestsBase
{
    private static JsonObject GenerateProxyOutbound(ProfileItem node)
    {
        return GenerateAllOutbounds(node)
            .First(o => o["tag"]?.GetValue<string>() == Global.ProxyTag);
    }

    private static List<JsonObject> GenerateAllOutbounds(ProfileItem node)
    {
        var root = GenerateConfigRoot(node);
        return (root["outbounds"] as JsonArray)!
            .OfType<JsonObject>()
            .ToList();
    }

    private static List<JsonObject> GenerateAllEndpoints(ProfileItem node)
    {
        var root = GenerateConfigRoot(node);
        return (root["endpoints"] as JsonArray ?? [])
            .OfType<JsonObject>()
            .ToList();
    }

    private static JsonObject GenerateConfigRoot(ProfileItem node)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();
        if (result.Success != true)
        {
            throw new InvalidOperationException(result.Msg ?? "config generation failed");
        }
        return (JsonNode.Parse(result.Data!.ToString()) as JsonObject)!;
    }

    private static ProfileItem CreateNode(EConfigType configType)
    {
        return new ProfileItem
        {
            IndexId = $"n-{configType}",
            Remarks = configType.ToString(),
            ConfigType = configType,
            CoreType = ECoreType.sing_box,
            Address = "example.com",
            Port = 8443,
            Username = "user",
            Password = "pass",
        };
    }

    [Test]
    public async Task Generate_SnellVersion6_ShouldEmitIntegerVersionAndNoTls()
    {
        var node = CreateNode(EConfigType.Snell);
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            SnellVersion = 6,
            SnellMode = "unshaped",
            SnellReuse = true,
            SnellUserKey = "uk",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("snell");
        await outbound["version"]!.GetValue<int>().Should().BeEqualTo(6);
        await outbound["psk"]!.GetValue<string>().Should().BeEqualTo("pass");
        await outbound["mode"]!.GetValue<string>().Should().BeEqualTo("unshaped");
        await outbound["reuse"]!.GetValue<bool>().Should().BeTrue();
        await outbound["userkey"]!.GetValue<string>().Should().BeEqualTo("uk");
        await (outbound["tls"] == null).Should().BeTrue();
        await (outbound["obfs_mode"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_SnellVersion4_ShouldEmitObfsAndNoMode()
    {
        var node = CreateNode(EConfigType.Snell);
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            SnellVersion = 4,
            SnellObfsMode = "tls",
            SnellObfsHost = "cdn.example",
            SnellMode = "default",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["version"]!.GetValue<int>().Should().BeEqualTo(4);
        await outbound["obfs_mode"]!.GetValue<string>().Should().BeEqualTo("tls");
        await outbound["obfs_host"]!.GetValue<string>().Should().BeEqualTo("cdn.example");
        await (outbound["mode"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_Mieru_ShouldEmitNetworkListAndPortBindings()
    {
        var node = CreateNode(EConfigType.Mieru);
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            MieruProtocol = "TCP",
            MieruPortRange = "8964-8970",
            MieruMultiplexing = "MULTIPLEXING_LOW",
            MieruHandshakeMode = "HANDSHAKE_STANDARD",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("mieru");
        await outbound["username"]!.GetValue<string>().Should().BeEqualTo("user");
        var network = (outbound["network"] as JsonArray)!;
        await network.Count.Should().BeEqualTo(1);
        await network[0]!.GetValue<string>().Should().BeEqualTo("tcp");
        var binding = ((outbound["portBindings"] as JsonArray)![0] as JsonObject)!;
        await binding["protocol"]!.GetValue<string>().Should().BeEqualTo("TCP");
        await binding["portRange"]!.GetValue<string>().Should().BeEqualTo("8964-8970");
        // With a port range the core rejects a separate server_port.
        await (outbound["server_port"] == null).Should().BeTrue();
        await outbound["multiplexing"]!.GetValue<string>().Should().BeEqualTo("MULTIPLEXING_LOW");
        await outbound["handshake_mode"]!.GetValue<string>().Should().BeEqualTo("HANDSHAKE_STANDARD");
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_Sudoku_ShouldEmitKeyAndPadding()
    {
        var node = CreateNode(EConfigType.Sudoku);
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            SudokuAeadMethod = "aes-128-gcm",
            SudokuTableType = "prefer_ascii",
            SudokuPaddingMin = 10,
            SudokuPaddingMax = 100,
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("sudoku");
        await outbound["key"]!.GetValue<string>().Should().BeEqualTo("pass");
        await outbound["aead_method"]!.GetValue<string>().Should().BeEqualTo("aes-128-gcm");
        await outbound["table_type"]!.GetValue<string>().Should().BeEqualTo("prefer_ascii");
        await outbound["padding_min"]!.GetValue<int>().Should().BeEqualTo(10);
        await outbound["padding_max"]!.GetValue<int>().Should().BeEqualTo(100);
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_TrustTunnel_ShouldEmitQuicAndTls()
    {
        var node = CreateNode(EConfigType.TrustTunnel);
        node.StreamSecurity = Global.StreamSecurity;
        node.Sni = "sni.example";
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            TrustTunnelQuic = true,
            CongestionControl = "bbr",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("trusttunnel");
        await outbound["quic"]!.GetValue<bool>().Should().BeTrue();
        await outbound["quic_congestion_control"]!.GetValue<string>().Should().BeEqualTo("bbr");
        var tls = (outbound["tls"] as JsonObject)!;
        await tls["enabled"]!.GetValue<bool>().Should().BeTrue();
        await tls["server_name"]!.GetValue<string>().Should().BeEqualTo("sni.example");
    }

    [Test]
    public async Task Generate_Ssh_ShouldSplitPrivateKeyIntoLines()
    {
        var node = CreateNode(EConfigType.SSH);
        node.Password = string.Empty;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            SshPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
            SshHostKey = "ssh-ed25519 AAAA",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("ssh");
        await outbound["user"]!.GetValue<string>().Should().BeEqualTo("user");
        await (outbound["password"] == null).Should().BeTrue();
        var privateKey = (outbound["private_key"] as JsonArray)!;
        await privateKey.Count.Should().BeEqualTo(3);
        await privateKey[0]!.GetValue<string>().Should().BeEqualTo("-----BEGIN OPENSSH PRIVATE KEY-----");
        var hostKey = (outbound["host_key"] as JsonArray)!;
        await hostKey.Count.Should().BeEqualTo(1);
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_ShadowQuic_ShouldEmitServerNameAndNoTls()
    {
        var node = CreateNode(EConfigType.ShadowQUIC);
        node.Sni = "sni.example";
        node.SetProtocolExtra(new ProtocolExtraItem { CongestionControl = "cubic", });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("shadowquic");
        await outbound["server_name"]!.GetValue<string>().Should().BeEqualTo("sni.example");
        await outbound["congestion_control"]!.GetValue<string>().Should().BeEqualTo("cubic");
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_Juicity_ShouldEmitPinnedCertAndTlsAlpnH3()
    {
        var node = CreateNode(EConfigType.Juicity);
        node.Username = "01234567-89ab-cdef-0123-456789abcdef";
        node.StreamSecurity = Global.StreamSecurity;
        node.Sni = "sni.example";
        node.Alpn = "h3";
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            CongestionControl = "bbr",
            JuicityPinnedCertSha = "abcd",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("juicity");
        await outbound["uuid"]!.GetValue<string>().Should().BeEqualTo(node.Username);
        await outbound["pinned_certchain_sha256"]!.GetValue<string>().Should().BeEqualTo("abcd");
        var tls = (outbound["tls"] as JsonObject)!;
        await tls["enabled"]!.GetValue<bool>().Should().BeTrue();
        var alpn = (tls["alpn"] as JsonArray)!;
        await alpn[0]!.GetValue<string>().Should().BeEqualTo("h3");
    }

    [Test]
    public async Task Generate_GooseRelay_ShouldEmitScriptKeysAndNoServerFields()
    {
        var node = CreateNode(EConfigType.GooseRelay);
        node.Address = "216.239.38.120";
        node.Port = 443;
        node.Password = "tunnelkey";
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            GooseScriptKeys = "id1,id2",
            GooseSni = "www.google.com,mail.google.com",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("gooserelay");
        await outbound["tunnel_key"]!.GetValue<string>().Should().BeEqualTo("tunnelkey");
        await outbound["google_host"]!.GetValue<string>().Should().BeEqualTo("216.239.38.120:443");
        var scriptKeys = (outbound["script_keys"] as JsonArray)!;
        await scriptKeys.Count.Should().BeEqualTo(2);
        await scriptKeys[0]!.GetValue<string>().Should().BeEqualTo("id1");
        await scriptKeys[1]!.GetValue<string>().Should().BeEqualTo("id2");
        var sni = (outbound["sni"] as JsonArray)!;
        await sni[0]!.GetValue<string>().Should().BeEqualTo("www.google.com");
        await (outbound["server"] == null).Should().BeTrue();
        await (outbound["server_port"] == null).Should().BeTrue();
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_GooseRelayEmptyAddress_ShouldOmitGoogleHost()
    {
        var node = CreateNode(EConfigType.GooseRelay);
        node.Address = string.Empty;
        node.Port = 443;
        node.Password = "tunnelkey";
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            GooseScriptKeys = "id1",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("gooserelay");
        await (outbound["google_host"] == null).Should().BeTrue();
        await (outbound["sni"] == null).Should().BeTrue();
        await (outbound["server"] == null).Should().BeTrue();
        await (outbound["server_port"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_ShadowTls_ShouldEmitInnerShadowsocksDetouringThroughShadowTls()
    {
        var node = CreateNode(EConfigType.ShadowTLS);
        node.Password = "outer-pass";
        node.StreamSecurity = Global.StreamSecurity;
        node.Sni = "cdn.example";
        node.Fingerprint = "chrome";
        node.AllowInsecure = Global.StringTrue;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            ShadowTlsVersion = 3,
            ShadowTlsInnerMethod = "2022-blake3-aes-128-gcm",
            ShadowTlsInnerPassword = "inner-pass",
        });

        var outbounds = GenerateAllOutbounds(node);
        var inner = outbounds.First(o => o["tag"]?.GetValue<string>() == Global.ProxyTag);
        var companion = outbounds.First(o => o["type"]?.GetValue<string>() == "shadowtls");

        await inner["type"]!.GetValue<string>().Should().BeEqualTo("shadowsocks");
        await inner["method"]!.GetValue<string>().Should().BeEqualTo("2022-blake3-aes-128-gcm");
        await inner["password"]!.GetValue<string>().Should().BeEqualTo("inner-pass");
        await inner["detour"]!.GetValue<string>().Should().BeEqualTo(companion["tag"]!.GetValue<string>());
        await (inner["tls"] == null).Should().BeTrue();

        await companion["server"]!.GetValue<string>().Should().BeEqualTo("example.com");
        await companion["server_port"]!.GetValue<int>().Should().BeEqualTo(8443);
        await companion["version"]!.GetValue<int>().Should().BeEqualTo(3);
        await companion["password"]!.GetValue<string>().Should().BeEqualTo("outer-pass");
        var tls = (companion["tls"] as JsonObject)!;
        await tls["enabled"]!.GetValue<bool>().Should().BeTrue();
        await tls["server_name"]!.GetValue<string>().Should().BeEqualTo("cdn.example");
        await tls["insecure"]!.GetValue<bool>().Should().BeTrue();
        var utls = (tls["utls"] as JsonObject)!;
        await utls["fingerprint"]!.GetValue<string>().Should().BeEqualTo("chrome");
    }

    [Test]
    public async Task Generate_ShadowsocksR_ShouldEmitProtocolAndObfsFields()
    {
        var node = CreateNode(EConfigType.ShadowsocksR);
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            SsrMethod = "aes-256-cfb",
            SsrProtocol = "auth_aes128_md5",
            SsrProtocolParam = "12345:abc",
            SsrObfs = "tls1.2_ticket_auth",
            SsrObfsParam = "cdn.example",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("shadowsocksr");
        await outbound["method"]!.GetValue<string>().Should().BeEqualTo("aes-256-cfb");
        await outbound["password"]!.GetValue<string>().Should().BeEqualTo("pass");
        await outbound["protocol"]!.GetValue<string>().Should().BeEqualTo("auth_aes128_md5");
        await outbound["protocol_param"]!.GetValue<string>().Should().BeEqualTo("12345:abc");
        await outbound["obfs"]!.GetValue<string>().Should().BeEqualTo("tls1.2_ticket_auth");
        await outbound["obfs_param"]!.GetValue<string>().Should().BeEqualTo("cdn.example");
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_Dnstt_ShouldEmitSocksOutboundDetouringThroughTunnel()
    {
        var node = CreateNode(EConfigType.DNSTT);
        node.Address = "t.example.com";
        node.Port = Global.DnsTunnelPort;
        node.Username = "socks-user";
        node.Password = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            DnsResolvers = "8.8.8.8,1.1.1.1",
            DnsSocksPassword = "socks-pass",
            DnsttRecordType = "txt",
            DnsttUtls = "Chrome",
            DnsttMtu = 512,
            DnsttRps = 50,
            DnsttCompat = true,
        });

        var outbounds = GenerateAllOutbounds(node);
        var main = outbounds.First(o => o["tag"]?.GetValue<string>() == Global.ProxyTag);
        var tunnel = outbounds.First(o => o["type"]?.GetValue<string>() == "dnstt");

        await main["type"]!.GetValue<string>().Should().BeEqualTo("socks");
        await main["server"]!.GetValue<string>().Should().BeEqualTo("127.0.0.1");
        await main["server_port"]!.GetValue<int>().Should().BeEqualTo(1080);
        await main["version"]!.GetValue<string>().Should().BeEqualTo("5");
        await main["username"]!.GetValue<string>().Should().BeEqualTo("socks-user");
        await main["password"]!.GetValue<string>().Should().BeEqualTo("socks-pass");
        await main["detour"]!.GetValue<string>()
            .Should().BeEqualTo(tunnel["tag"]!.GetValue<string>());
        await (main["tls"] == null).Should().BeTrue();

        await tunnel["domain"]!.GetValue<string>().Should().BeEqualTo("t.example.com");
        await tunnel["pubkey"]!.GetValue<string>()
            .Should().BeEqualTo("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        var resolvers = (tunnel["resolvers"] as JsonArray)!;
        await resolvers.Count.Should().BeEqualTo(2);
        await resolvers[0]!.GetValue<string>().Should().BeEqualTo("8.8.8.8");
        await tunnel["record-type"]!.GetValue<string>().Should().BeEqualTo("txt");
        await tunnel["utls"]!.GetValue<string>().Should().BeEqualTo("Chrome");
        await tunnel["mtu"]!.GetValue<int>().Should().BeEqualTo(512);
        await tunnel["rps"]!.GetValue<double>().Should().BeEqualTo(50);
        await tunnel["dnstt-compat"]!.GetValue<bool>().Should().BeTrue();
        await (tunnel["server"] == null).Should().BeTrue();
        await (tunnel["server_port"] == null).Should().BeTrue();
        await (tunnel["smart_pool"] == null).Should().BeTrue();
        await (tunnel["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_MasterDnsSocks5_ShouldEmitSingleTunnelOutbound()
    {
        var node = CreateNode(EConfigType.MasterDNS);
        node.Address = "v.example.com,w.example.com";
        node.Port = Global.DnsTunnelPort;
        node.Password = "test-key";
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            DnsResolvers = "8.8.8.8,1.1.1.1",
            MasterDnsEncryption = "chacha20",
            MasterDnsMode = "socks5",
            MasterDnsBalancing = "least-loss",
            MasterDnsPacketDuplication = 2,
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("masterdns");
        var domains = (outbound["domains"] as JsonArray)!;
        await domains.Count.Should().BeEqualTo(2);
        await domains[0]!.GetValue<string>().Should().BeEqualTo("v.example.com");
        await domains[1]!.GetValue<string>().Should().BeEqualTo("w.example.com");
        var resolvers = (outbound["resolvers"] as JsonArray)!;
        await resolvers.Count.Should().BeEqualTo(2);
        await outbound["encryption"]!.GetValue<string>().Should().BeEqualTo("chacha20");
        await outbound["key"]!.GetValue<string>().Should().BeEqualTo("test-key");
        await outbound["mode"]!.GetValue<string>().Should().BeEqualTo("socks5");
        await outbound["balancing"]!.GetValue<string>().Should().BeEqualTo("least-loss");
        await outbound["packet_duplication"]!.GetValue<int>().Should().BeEqualTo(2);
        await (outbound["server"] == null).Should().BeTrue();
        await (outbound["server_port"] == null).Should().BeTrue();
        await (outbound["detour"] == null).Should().BeTrue();
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_MasterDnsTcp_ShouldEmitSocksOutboundDetouringThroughTunnel()
    {
        var node = CreateNode(EConfigType.MasterDNS);
        node.Address = "v.example.com";
        node.Port = Global.DnsTunnelPort;
        node.Username = "socks-user";
        node.Password = "test-key";
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            DnsResolvers = "8.8.8.8",
            DnsSocksPassword = "socks-pass",
            MasterDnsEncryption = "xor",
            MasterDnsMode = "tcp",
        });

        var outbounds = GenerateAllOutbounds(node);
        var main = outbounds.First(o => o["tag"]?.GetValue<string>() == Global.ProxyTag);
        var tunnel = outbounds.First(o => o["type"]?.GetValue<string>() == "masterdns");

        await main["type"]!.GetValue<string>().Should().BeEqualTo("socks");
        await main["username"]!.GetValue<string>().Should().BeEqualTo("socks-user");
        await main["password"]!.GetValue<string>().Should().BeEqualTo("socks-pass");
        await main["detour"]!.GetValue<string>()
            .Should().BeEqualTo(tunnel["tag"]!.GetValue<string>());
        await tunnel["mode"]!.GetValue<string>().Should().BeEqualTo("tcp");
        await tunnel["key"]!.GetValue<string>().Should().BeEqualTo("test-key");
    }

    [Test]
    public async Task Generate_MasterDnsEncryptionNoneSmartPoolOff_ShouldOmitKeyAndExpandAutoResolvers()
    {
        var node = CreateNode(EConfigType.MasterDNS);
        node.Address = "v.example.com";
        node.Port = Global.DnsTunnelPort;
        node.Password = string.Empty;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            DnsResolvers = "auto",
            DnsSmartPool = false,
            MasterDnsEncryption = "none",
            MasterDnsMode = "socks5",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["encryption"]!.GetValue<string>().Should().BeEqualTo("none");
        await (outbound["key"] == null).Should().BeTrue();
        await outbound["smart_pool"]!.GetValue<bool>().Should().BeFalse();
        var resolvers = (outbound["resolvers"] as JsonArray)!;
        await resolvers.Count.Should().BeEqualTo(3);
        await resolvers[0]!.GetValue<string>().Should().BeEqualTo("8.8.8.8");
    }

    [Test]
    public async Task Generate_Soar_ShouldEmitSingleTunnelOutbound()
    {
        var node = CreateNode(EConfigType.Soar);
        node.Address = "t.example.com";
        node.Port = Global.DnsTunnelPort;
        node.Password = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            DnsResolvers = "8.8.8.8,1.1.1.1",
            SoarTcp = "only",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("soar");
        await outbound["domain"]!.GetValue<string>().Should().BeEqualTo("t.example.com");
        await outbound["public_key"]!.GetValue<string>()
            .Should().BeEqualTo("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
        var resolvers = (outbound["resolvers"] as JsonArray)!;
        await resolvers.Count.Should().BeEqualTo(2);
        await outbound["tcp"]!.GetValue<string>().Should().BeEqualTo("only");
        await (outbound["server"] == null).Should().BeTrue();
        await (outbound["server_port"] == null).Should().BeTrue();
        await (outbound["smart_pool"] == null).Should().BeTrue();
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_Psiphon_ShouldEmitServerlessOutbound()
    {
        var node = CreateNode(EConfigType.Psiphon);
        node.Address = string.Empty;
        node.Port = 0;
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            PsiphonEgressRegion = "DE",
            PsiphonProtocolMode = "cdn",
            PsiphonSponsorId = "0123456789ABCDEF",
            PsiphonPropagationChannelId = "FEDCBA9876543210",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("psiphon");
        await outbound["egress_region"]!.GetValue<string>().Should().BeEqualTo("DE");
        await outbound["protocol_mode"]!.GetValue<string>().Should().BeEqualTo("cdn");
        await outbound["sponsor_id"]!.GetValue<string>().Should().BeEqualTo("0123456789ABCDEF");
        await outbound["propagation_channel_id"]!.GetValue<string>()
            .Should().BeEqualTo("FEDCBA9876543210");
        var dataDirectory = outbound["data_directory"]!.GetValue<string>();
        await dataDirectory.Replace('\\', '/').EndsWith("psiphon/n-Psiphon").Should().BeTrue()
            .Because($"data_directory: {dataDirectory}");
        await (outbound["server"] == null).Should().BeTrue();
        await (outbound["server_port"] == null).Should().BeTrue();
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_Tor_ShouldEmitBridgesAsExtraArgsAndTorrc()
    {
        var node = CreateNode(EConfigType.Tor);
        node.Address = string.Empty;
        node.Port = 0;
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            TorBridges = "obfs4 192.0.2.1:443 AAAA cert=abc iat-mode=0\n192.0.2.2:9001 BBBB",
            TorTransportPlugin = "obfs4 exec /usr/bin/obfs4proxy",
            TorExitNodes = "{us},{de}",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("tor");
        var extraArgs = (outbound["extra_args"] as JsonArray)!
            .Select(a => a!.GetValue<string>()).ToList();
        await extraArgs.Should().BeEquivalentTo(new[]
        {
            "--UseBridges", "1", "--Bridge", "obfs4 192.0.2.1:443 AAAA cert=abc iat-mode=0",
            "--Bridge", "192.0.2.2:9001 BBBB",
        });
        var torrc = outbound["torrc"] as JsonObject;
        await torrc!["ClientTransportPlugin"]!.GetValue<string>()
            .Should().BeEqualTo("obfs4 exec /usr/bin/obfs4proxy");
        await torrc["ExitNodes"]!.GetValue<string>().Should().BeEqualTo("{us},{de}");
        var dataDirectory = outbound["data_directory"]!.GetValue<string>();
        await dataDirectory.Replace('\\', '/').EndsWith("tor/n-Tor").Should().BeTrue()
            .Because($"data_directory: {dataDirectory}");
        await (outbound["server"] == null).Should().BeTrue();
        await (outbound["server_port"] == null).Should().BeTrue();
        await (outbound["tls"] == null).Should().BeTrue();
        await (outbound["executable_path"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_Bond_ShouldEmitInlineLegsWithRatios()
    {
        var node = CreateNode(EConfigType.Bond);
        node.Address = string.Empty;
        node.Port = 0;
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            BondLegs = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#leg-a\n"
                + "vless://11111111-2222-3333-4444-555555555555@b.example.com:8443?security=tls#leg-b",
            BondDownloadRatios = "30,70",
            BondUploadRatios = "60,40",
            BondCounts = "1,1",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("bond");
        await (outbound["server"] == null).Should().BeTrue();
        await (outbound["server_port"] == null).Should().BeTrue();
        await (outbound["tls"] == null).Should().BeTrue();
        var legs = (outbound["outbounds"] as JsonArray)!.OfType<JsonObject>().ToList();
        await legs.Count.Should().BeEqualTo(2);
        await legs[0]["download_ratio"]!.GetValue<int>().Should().BeEqualTo(30);
        await legs[0]["upload_ratio"]!.GetValue<int>().Should().BeEqualTo(60);
        await legs[1]["download_ratio"]!.GetValue<int>().Should().BeEqualTo(70);
        await legs[1]["upload_ratio"]!.GetValue<int>().Should().BeEqualTo(40);
        await legs[0]["count"]!.GetValue<int>().Should().BeEqualTo(1);
        var legA = legs[0]["outbound"] as JsonObject;
        await legA!["type"]!.GetValue<string>().Should().BeEqualTo("vless");
        await legA["server"]!.GetValue<string>().Should().BeEqualTo("a.example.com");
        await legA["server_port"]!.GetValue<int>().Should().BeEqualTo(443);
        var legB = legs[1]["outbound"] as JsonObject;
        await legB!["server"]!.GetValue<string>().Should().BeEqualTo("b.example.com");
        await legB["server_port"]!.GetValue<int>().Should().BeEqualTo(8443);
    }

    [Test]
    public async Task Generate_Bond_ShouldResolveRemarkLegsAndSplitEvenly()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateNode(EConfigType.Bond);
        node.Address = string.Empty;
        node.Port = 0;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            BondLegs = "leg profile\n"
                + "vless://11111111-2222-3333-4444-555555555555@b.example.com:8443?security=tls#leg-b",
        });
        var legProfile = CreateNode(EConfigType.VLESS);
        legProfile.IndexId = "n-leg";
        legProfile.Remarks = "leg profile";
        legProfile.Address = "a.example.com";
        legProfile.Port = 443;
        legProfile.Password = "11111111-2222-3333-4444-555555555555";
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);
        context.AllProxiesMap[legProfile.IndexId] = legProfile;

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var root = JsonNode.Parse(result.Data!.ToString()) as JsonObject;
        var outbound = ((root!["outbounds"] as JsonArray)!)
            .OfType<JsonObject>()
            .First(o => o["tag"]?.GetValue<string>() == Global.ProxyTag);
        var legs = (outbound["outbounds"] as JsonArray)!.OfType<JsonObject>().ToList();
        await legs.Count.Should().BeEqualTo(2);
        await legs[0]["download_ratio"]!.GetValue<int>().Should().BeEqualTo(50);
        await legs[1]["upload_ratio"]!.GetValue<int>().Should().BeEqualTo(50);
        var legA = legs[0]["outbound"] as JsonObject;
        await legA!["server"]!.GetValue<string>().Should().BeEqualTo("a.example.com");
    }

    [Test]
    public async Task Generate_Call_ShouldEmitPlatformJoinLinkAndCookies()
    {
        var node = CreateNode(EConfigType.Call);
        node.Address = string.Empty;
        node.Port = 0;
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            CallPlatform = "wbstream",
            CallJoinLink = "https://stream.wb.ru/room/abc123",
            CallMode = "dc",
            CallCookies = "a=1; b=2",
            CallReadBuffer = 65536,
            CallMaxBufferedAmount = 1048576,
            CallMemoryLimit = 268435456,
            CallCredentialsPath = "call.json",
        });

        var outbound = GenerateProxyOutbound(node);

        await outbound["type"]!.GetValue<string>().Should().BeEqualTo("call");
        await outbound["platform"]!.GetValue<string>().Should().BeEqualTo("wbstream");
        await outbound["join_link"]!.GetValue<string>()
            .Should().BeEqualTo("https://stream.wb.ru/room/abc123");
        await outbound["mode"]!.GetValue<string>().Should().BeEqualTo("dc");
        var cookies = (outbound["cookies"] as JsonArray)!.OfType<JsonObject>().ToList();
        await cookies.Count.Should().BeEqualTo(2);
        await cookies[0]["name"]!.GetValue<string>().Should().BeEqualTo("a");
        await cookies[0]["value"]!.GetValue<string>().Should().BeEqualTo("1");
        await cookies[1]["name"]!.GetValue<string>().Should().BeEqualTo("b");
        await outbound["read_buffer"]!.GetValue<int>().Should().BeEqualTo(65536);
        await outbound["max_buffered_amount"]!.GetValue<int>().Should().BeEqualTo(1048576);
        await outbound["memory_limit"]!.GetValue<long>().Should().BeEqualTo(268435456);
        await outbound["credentials_path"]!.GetValue<string>().Should().BeEqualTo("call.json");
        await (outbound["server"] == null).Should().BeTrue();
        await (outbound["server_port"] == null).Should().BeTrue();
        await (outbound["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_Warp_ShouldEmitEndpointWithNoiseScannerAndLicense()
    {
        var node = CreateNode(EConfigType.WARP);
        node.Address = string.Empty;
        node.Port = 0;
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            WarpMode = "auto",
            WarpLicense = "test-license-key",
            WarpMtu = 1280,
            WarpNoiseCount = "40-80",
            WarpNoiseSize = "40-100",
            WarpNoiseDelay = "4-8",
            WarpNoiseMode = "dns",
            WarpScanner = true,
        });

        var endpoint = GenerateAllEndpoints(node)
            .First(o => o["tag"]?.GetValue<string>() == Global.ProxyTag);

        await endpoint["type"]!.GetValue<string>().Should().BeEqualTo("warp");
        await endpoint["mode"]!.GetValue<string>().Should().BeEqualTo("auto");
        await endpoint["mtu"]!.GetValue<int>().Should().BeEqualTo(1280);
        await endpoint["unique_identifier"]!.GetValue<string>().Should().BeEqualTo("v2rayn-n-WARP");
        await (endpoint["profile"] as JsonObject)!["license"]!.GetValue<string>()
            .Should().BeEqualTo("test-license-key");
        var fakePacket = ((endpoint["noise"] as JsonObject)!["fake_packet"] as JsonObject)!;
        await fakePacket["enabled"]!.GetValue<bool>().Should().BeTrue();
        await fakePacket["count"]!.GetValue<string>().Should().BeEqualTo("40-80");
        await fakePacket["size"]!.GetValue<string>().Should().BeEqualTo("40-100");
        await fakePacket["delay"]!.GetValue<string>().Should().BeEqualTo("4-8");
        await (fakePacket["mode"] == null).Should().BeTrue();
        var scanner = endpoint["scanner"] as JsonObject;
        await scanner!["enabled"]!.GetValue<bool>().Should().BeTrue();
        await scanner["search_noise"]!.GetValue<bool>().Should().BeTrue();
        var presets = (scanner["noise_presets"] as JsonArray)!
            .Select(p => p!.GetValue<string>()).ToList();
        await presets.Should().BeEquivalentTo(new[] { "dns-google" });
        await (endpoint["server"] == null).Should().BeTrue();
        await (endpoint["server_port"] == null).Should().BeTrue();
        await (endpoint["masque"] == null).Should().BeTrue();
        await (endpoint["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_WarpMasqueCustomEndpoint_ShouldEmitServerAndMasqueBlock()
    {
        var node = CreateNode(EConfigType.WARP);
        node.Address = "162.159.192.1";
        node.Port = 2408;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            WarpMode = "masque",
            WarpVhttp = "h3",
        });

        var endpoint = GenerateAllEndpoints(node)
            .First(o => o["tag"]?.GetValue<string>() == Global.ProxyTag);

        await endpoint["type"]!.GetValue<string>().Should().BeEqualTo("warp");
        await endpoint["server"]!.GetValue<string>().Should().BeEqualTo("162.159.192.1");
        await endpoint["server_port"]!.GetValue<int>().Should().BeEqualTo(2408);
        await endpoint["mode"]!.GetValue<string>().Should().BeEqualTo("masque");
        await (endpoint["masque"] as JsonObject)!["vhttp"]!.GetValue<string>()
            .Should().BeEqualTo("h3");
        await (endpoint["noise"] == null).Should().BeTrue();
        await (endpoint["scanner"] == null).Should().BeTrue();
        await (endpoint["profile"] == null).Should().BeTrue();
    }

    private static JsonObject GenerateProxyEndpoint(ProfileItem node)
    {
        return GenerateAllEndpoints(node)
            .First(o => o["tag"]?.GetValue<string>() == Global.ProxyTag);
    }

    [Test]
    public async Task Generate_AmneziaWg_ShouldEmitAwgEndpointWithJunkParams()
    {
        var node = CreateNode(EConfigType.AmneziaWG);
        node.Address = "awg.example.com";
        node.Port = 51820;
        node.Password = Convert.ToBase64String(Enumerable.Repeat((byte)0x01, 32).ToArray());
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            WgPublicKey = Convert.ToBase64String(Enumerable.Repeat((byte)0x02, 32).ToArray()),
            WgPresharedKey = Convert.ToBase64String(Enumerable.Repeat((byte)0x03, 32).ToArray()),
            WgInterfaceAddress = "10.8.0.2/32",
            AwgAllowedIps = "0.0.0.0/0,::/0",
            WgMtu = 1280,
            AwgKeepalive = 25,
            AwgJc = 4,
            AwgJmin = 40,
            AwgJmax = 70,
            AwgS1 = 15,
            AwgS2 = 18,
            AwgH1 = "100-200",
            AwgH2 = "300",
            AwgH3 = "400",
            AwgH4 = "500",
        });

        var endpoint = GenerateProxyEndpoint(node);

        await endpoint["type"]!.GetValue<string>().Should().BeEqualTo("awg");
        await endpoint["private_key"]!.GetValue<string>().Should().BeEqualTo(node.Password);
        await endpoint["mtu"]!.GetValue<int>().Should().BeEqualTo(1280);
        var awg = (endpoint["awg"] as JsonObject)!;
        await awg["jc"]!.GetValue<int>().Should().BeEqualTo(4);
        await awg["jmin"]!.GetValue<int>().Should().BeEqualTo(40);
        await awg["jmax"]!.GetValue<int>().Should().BeEqualTo(70);
        await awg["s1"]!.GetValue<int>().Should().BeEqualTo(15);
        await awg["s2"]!.GetValue<int>().Should().BeEqualTo(18);
        await awg["h1"]!.GetValue<string>().Should().BeEqualTo("100-200");
        var peer = ((endpoint["peers"] as JsonArray)![0] as JsonObject)!;
        await peer["address"]!.GetValue<string>().Should().BeEqualTo("awg.example.com");
        await peer["port"]!.GetValue<int>().Should().BeEqualTo(51820);
        await peer["preshared_key"]!.GetValue<string>()
            .Should().BeEqualTo(node.GetProtocolExtra().WgPresharedKey);
        await (peer["pre_shared_key"] == null).Should().BeTrue();
        await peer["persistent_keepalive_interval"]!.GetValue<int>().Should().BeEqualTo(25);
        await (endpoint["server"] == null).Should().BeTrue();
        await (endpoint["server_port"] == null).Should().BeTrue();
        await (endpoint["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_OpenVpn_ShouldEmitClientEndpointWithTlsBlock()
    {
        var node = CreateNode(EConfigType.OpenVPN);
        node.Address = "vpn.example.com";
        node.Port = 1194;
        node.Sni = "vpn.example.com";
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            OvpnNetwork = "udp",
            OvpnServers = "backup.example.com:1195:tcp",
            OvpnCa = "-----BEGIN CERTIFICATE-----\nMIIBtestCA==\n-----END CERTIFICATE-----",
            OvpnCipher = "AES-256-GCM",
            OvpnDataCiphers = "AES-256-GCM:AES-128-GCM",
            OvpnAuth = "SHA256",
            OvpnTlsAuthKey = "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----",
            OvpnKeyDirection = "client",
        });

        var endpoint = GenerateProxyEndpoint(node);

        await endpoint["type"]!.GetValue<string>().Should().BeEqualTo("openvpn-client");
        await endpoint["network"]!.GetValue<string>().Should().BeEqualTo("udp");
        await endpoint["username"]!.GetValue<string>().Should().BeEqualTo("user");
        await endpoint["data_ciphers_fallback"]!.GetValue<string>().Should().BeEqualTo("AES-256-GCM");
        await (endpoint["cipher"] == null).Should().BeTrue();
        await endpoint["auth"]!.GetValue<string>().Should().BeEqualTo("SHA256");
        var servers = (endpoint["servers"] as JsonArray)!;
        await servers.Count.Should().BeEqualTo(2);
        await (endpoint["server"] == null).Should().BeTrue();
        var tls = (endpoint["tls"] as JsonObject)!;
        await (tls["enabled"] == null).Should().BeTrue();
        await tls["server_name"]!.GetValue<string>().Should().BeEqualTo("vpn.example.com");
        await ((tls["certificate"] as JsonArray)!.Count > 0).Should().BeTrue();
        var wrap = (tls["control_wrap"] as JsonObject)!;
        await wrap["type"]!.GetValue<string>().Should().BeEqualTo("tls_auth");
        await wrap["direction"]!.GetValue<string>().Should().BeEqualTo("client");
    }

    [Test]
    public async Task Generate_OpenConnect_ShouldEmitAuthorityServerWithoutPort()
    {
        var node = CreateNode(EConfigType.OpenConnect);
        node.Address = "oc.example.com";
        node.Port = 8443;
        node.Sni = "oc.example.com";
        node.AllowInsecure = Global.StringTrue;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            OcFlavor = "gp",
            OcAuthGroup = "staff",
            OcPath = "/ssl-vpn",
            OcNoUdp = true,
            OcBaseMtu = 1300,
            OcTotpSecret = "JBSWY3DPEHPK3PXP",
        });

        var endpoint = GenerateProxyEndpoint(node);

        await endpoint["type"]!.GetValue<string>().Should().BeEqualTo("openconnect");
        await endpoint["server"]!.GetValue<string>().Should().BeEqualTo("oc.example.com:8443/ssl-vpn");
        await (endpoint["server_port"] == null).Should().BeTrue();
        await endpoint["flavor"]!.GetValue<string>().Should().BeEqualTo("gp");
        await endpoint["auth_group"]!.GetValue<string>().Should().BeEqualTo("staff");
        await endpoint["no_udp"]!.GetValue<bool>().Should().BeTrue();
        await endpoint["base_mtu"]!.GetValue<int>().Should().BeEqualTo(1300);
        var token = (endpoint["token"] as JsonObject)!;
        await token["mode"]!.GetValue<string>().Should().BeEqualTo("totp");
        var tls = (endpoint["tls"] as JsonObject)!;
        await (tls["enabled"] == null).Should().BeTrue();
        await tls["insecure"]!.GetValue<bool>().Should().BeTrue();
        await tls["server_name"]!.GetValue<string>().Should().BeEqualTo("oc.example.com");
    }

    [Test]
    public async Task Generate_Ikev2_ShouldEmitClientEndpoint()
    {
        var node = CreateNode(EConfigType.IKEv2);
        node.Address = "ike.example.com";
        node.Port = 500;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            IkePsk = "ike-psk",
            IkeLocalId = "client.example.com",
            IkeRemoteId = "ike.example.com",
            IkeTransport = "udp_encapsulation",
            IkeCa = "-----BEGIN CERTIFICATE-----\nMIIBtestCA==\n-----END CERTIFICATE-----",
        });

        var endpoint = GenerateProxyEndpoint(node);

        await endpoint["type"]!.GetValue<string>().Should().BeEqualTo("ikev2-client");
        await endpoint["server"]!.GetValue<string>().Should().BeEqualTo("ike.example.com");
        await endpoint["server_port"]!.GetValue<int>().Should().BeEqualTo(500);
        await endpoint["transport"]!.GetValue<string>().Should().BeEqualTo("udp_encapsulation");
        await endpoint["pre_shared_key"]!.GetValue<string>().Should().BeEqualTo("ike-psk");
        await endpoint["local_id"]!.GetValue<string>().Should().BeEqualTo("client.example.com");
        await endpoint["remote_id"]!.GetValue<string>().Should().BeEqualTo("ike.example.com");
        await ((endpoint["certificate"] as JsonArray)!.Count > 0).Should().BeTrue();
        await (endpoint["tls"] == null).Should().BeTrue();
    }

    [Test]
    public async Task Generate_Sstp_ShouldEmitClientEndpointWithTls()
    {
        var node = CreateNode(EConfigType.SSTP);
        node.Address = "sstp.example.com";
        node.Port = 443;
        node.Sni = "sstp.example.com";
        node.AllowInsecure = Global.StringTrue;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            SstpAuthMethods = "mschapv2,mschap",
            SstpMppe = true,
            SstpHost = "sstp.example.com",
            SstpIdentity = "sstp-user",
        });

        var endpoint = GenerateProxyEndpoint(node);

        await endpoint["type"]!.GetValue<string>().Should().BeEqualTo("sstp-client");
        await endpoint["server"]!.GetValue<string>().Should().BeEqualTo("sstp.example.com");
        await endpoint["server_port"]!.GetValue<int>().Should().BeEqualTo(443);
        var methods = (endpoint["auth_methods"] as JsonArray)!
            .Select(m => m!.GetValue<string>()).ToList();
        await methods.Should().BeEquivalentTo(new[] { "mschapv2", "mschap" });
        await endpoint["mppe"]!.GetValue<bool>().Should().BeTrue();
        await endpoint["host"]!.GetValue<string>().Should().BeEqualTo("sstp.example.com");
        var tls = (endpoint["tls"] as JsonObject)!;
        await tls["enabled"]!.GetValue<bool>().Should().BeTrue();
        await tls["insecure"]!.GetValue<bool>().Should().BeTrue();
        await tls["server_name"]!.GetValue<string>().Should().BeEqualTo("sstp.example.com");
    }

    [Test]
    public async Task Generate_Tailscale_ShouldEmitServerlessEndpointWithStateDirectory()
    {
        var node = CreateNode(EConfigType.Tailscale);
        node.Address = string.Empty;
        node.Port = 0;
        node.StreamSecurity = Global.StreamSecurity;
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            TsAuthKey = "tskey-auth-test",
            TsControlUrl = "https://headscale.example.com",
            TsHostname = "v2rayn-node",
            TsExitNode = "exit-node-1",
            TsExitNodeAllowLan = true,
            TsAcceptRoutes = true,
            TsEphemeral = true,
        });

        var endpoint = GenerateProxyEndpoint(node);

        await endpoint["type"]!.GetValue<string>().Should().BeEqualTo("tailscale");
        await endpoint["auth_key"]!.GetValue<string>().Should().BeEqualTo("tskey-auth-test");
        await endpoint["control_url"]!.GetValue<string>().Should().BeEqualTo("https://headscale.example.com");
        await endpoint["hostname"]!.GetValue<string>().Should().BeEqualTo("v2rayn-node");
        await endpoint["exit_node"]!.GetValue<string>().Should().BeEqualTo("exit-node-1");
        await endpoint["exit_node_allow_lan_access"]!.GetValue<bool>().Should().BeTrue();
        await endpoint["accept_routes"]!.GetValue<bool>().Should().BeTrue();
        await endpoint["ephemeral"]!.GetValue<bool>().Should().BeTrue();
        var stateDirectory = endpoint["state_directory"]!.GetValue<string>();
        await stateDirectory.Contains("tailscale").Should().BeTrue()
            .Because($"state_directory: {stateDirectory}");
        await (endpoint["server"] == null).Should().BeTrue();
        await (endpoint["server_port"] == null).Should().BeTrue();
        await (endpoint["tls"] == null).Should().BeTrue();
    }

    [Test]
    [Arguments(EConfigType.Snell)]
    [Arguments(EConfigType.Mieru)]
    [Arguments(EConfigType.GooseRelay)]
    [Arguments(EConfigType.ShadowTLS)]
    [Arguments(EConfigType.ShadowsocksR)]
    [Arguments(EConfigType.DNSTT)]
    [Arguments(EConfigType.MasterDNS)]
    [Arguments(EConfigType.Soar)]
    [Arguments(EConfigType.Psiphon)]
    [Arguments(EConfigType.Tor)]
    [Arguments(EConfigType.WARP)]
    [Arguments(EConfigType.AmneziaWG)]
    [Arguments(EConfigType.OpenVPN)]
    [Arguments(EConfigType.OpenConnect)]
    [Arguments(EConfigType.IKEv2)]
    [Arguments(EConfigType.SSTP)]
    [Arguments(EConfigType.Tailscale)]
    [Arguments(EConfigType.Bond)]
    [Arguments(EConfigType.Call)]
    public async Task GenerateSpeedtestConfig_ShouldIncludeOutboundAndAllowTest(EConfigType configType)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateNode(configType);
        if (Global.ServerlessConfigType.Contains(configType))
        {
            // Serverless profiles have no server address or port; the
            // speed test must still include them.
            node.Address = string.Empty;
            node.Port = 0;
        }
        node.SetProtocolExtra(new ProtocolExtraItem
        {
            SnellVersion = 6,
            SnellMode = "default",
            MieruProtocol = "TCP",
            GooseScriptKeys = "id1",
            ShadowTlsVersion = 3,
            ShadowTlsInnerMethod = "2022-blake3-aes-128-gcm",
            ShadowTlsInnerPassword = "inner-pass",
            SsrMethod = "aes-256-cfb",
            SsrProtocol = "origin",
            SsrObfs = "plain",
            DnsResolvers = "8.8.8.8",
            MasterDnsEncryption = "xor",
            MasterDnsMode = "socks5",
            WgPublicKey = Convert.ToBase64String(Enumerable.Repeat((byte)0x02, 32).ToArray()),
            WgInterfaceAddress = "10.8.0.2/32",
            AwgJc = 4,
            AwgJmin = 40,
            AwgJmax = 70,
            OcFlavor = "anyconnect",
            IkeTransport = "udp",
            SstpAuthMethods = "mschapv2",
            TsAuthKey = "tskey-auth-test",
            BondLegs = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#leg-a\n"
                + "vless://11111111-2222-3333-4444-555555555555@b.example.com:8443?security=tls#leg-b",
            CallPlatform = "vk",
            CallJoinLink = "https://vk.ru/call/join/abc123",
        });
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);
        var testItem = new ServerTestItem
        {
            IndexId = node.IndexId,
            Address = node.Address,
            Port = node.Port,
            ConfigType = node.ConfigType,
            Profile = node,
            CoreType = ECoreType.sing_box,
        };

        var result = new CoreConfigSingboxService(context).GenerateClientSpeedtestConfig([testItem]);

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        await testItem.AllowTest.Should().BeTrue();
        var root = JsonNode.Parse(result.Data!.ToString()) as JsonObject;
        // WARP generates an endpoint, the rest outbounds.
        var outbound = ((root!["outbounds"] as JsonArray) ?? [])
            .Concat((root["endpoints"] as JsonArray) ?? [])
            .OfType<JsonObject>()
            .FirstOrDefault(o => o["type"]?.GetValue<string>() == Global.ProtocolTypes[configType]);
        await outbound.Should().NotBeNull();
    }
}
