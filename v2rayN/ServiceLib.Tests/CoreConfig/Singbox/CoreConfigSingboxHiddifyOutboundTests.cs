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
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();
        if (result.Success != true)
        {
            throw new InvalidOperationException(result.Msg ?? "config generation failed");
        }
        var root = JsonNode.Parse(result.Data!.ToString()) as JsonObject;
        return (root!["outbounds"] as JsonArray)!
            .OfType<JsonObject>()
            .ToList();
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
    [Arguments(EConfigType.Snell)]
    [Arguments(EConfigType.Mieru)]
    [Arguments(EConfigType.GooseRelay)]
    [Arguments(EConfigType.ShadowTLS)]
    [Arguments(EConfigType.ShadowsocksR)]
    [Arguments(EConfigType.DNSTT)]
    [Arguments(EConfigType.MasterDNS)]
    [Arguments(EConfigType.Soar)]
    public async Task GenerateSpeedtestConfig_ShouldIncludeOutboundAndAllowTest(EConfigType configType)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CreateNode(configType);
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
        var outbound = (root!["outbounds"] as JsonArray)!
            .OfType<JsonObject>()
            .FirstOrDefault(o => o["type"]?.GetValue<string>() == Global.ProtocolTypes[configType]);
        await outbound.Should().NotBeNull();
    }
}
