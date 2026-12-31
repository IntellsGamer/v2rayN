namespace ServiceLib.Tests.Fmt;

public class HiddifyFmtTests
{
    [Test]
    public async Task ResolveConfig_SnellWithoutVersion_ShouldDefaultToVersion4()
    {
        var resolved = FmtHandler.ResolveConfig("snell://psk@snell.example:8443#demo", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.Snell);
        await resolved.Password.Should().BeEqualTo("psk");
        await resolved.GetProtocolExtra().SnellVersion.Should().BeEqualTo(4);
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    [Arguments("snell://psk@snell.example:8443?version=4&obfs=http&obfs-host=cdn.example&reuse=1")]
    [Arguments("snell://psk@snell.example:8443?version=4&obfs_mode=http&obfs_host=cdn.example&reuse=true")]
    public async Task ResolveConfig_SnellVersion4_ShouldReadObfsSpellings(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        var extra = resolved!.GetProtocolExtra();
        await extra.SnellVersion.Should().BeEqualTo(4);
        await extra.SnellObfsMode.Should().BeEqualTo("http");
        await extra.SnellObfsHost.Should().BeEqualTo("cdn.example");
        await extra.SnellReuse.Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_SnellVersion6_ShouldReadModeAndUserKey()
    {
        var resolved = FmtHandler.ResolveConfig(
            "snell://psk@snell.example:8443?version=6&mode=unshaped&userkey=uk&sni=sni.example#demo", out _);

        await resolved.Should().NotBeNull();
        var extra = resolved!.GetProtocolExtra();
        await extra.SnellVersion.Should().BeEqualTo(6);
        await extra.SnellMode.Should().BeEqualTo("unshaped");
        await extra.SnellUserKey.Should().BeEqualTo("uk");
        await resolved.Sni.Should().BeEqualTo("sni.example");
        await resolved.Remarks.Should().BeEqualTo("demo");
    }

    [Test]
    [Arguments("mierus://user:pass@mieru.example:8964?protocol=TCP&multiplexing=MULTIPLEXING_LOW&handshake-mode=HANDSHAKE_STANDARD&port-range=8964-8970#demo")]
    [Arguments("mieru://user:pass@mieru.example:8964?protocol=TCP&multiplexing=MULTIPLEXING_LOW&handshake-mode=HANDSHAKE_STANDARD&port-range=8964-8970#demo")]
    [Arguments("mierus://user:pass@mieru.example?port=8964&protocol=TCP&multiplexing=MULTIPLEXING_LOW&handshake-mode=HANDSHAKE_STANDARD&port-range=8964-8970#demo")]
    public async Task ResolveConfig_Mieru_ShouldAcceptBothSchemes(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.Mieru);
        await resolved.Port.Should().BeEqualTo(8964);
        await resolved.Username.Should().BeEqualTo("user");
        await resolved.Password.Should().BeEqualTo("pass");
        var extra = resolved.GetProtocolExtra();
        await extra.MieruProtocol.Should().BeEqualTo("TCP");
        await extra.MieruPortRange.Should().BeEqualTo("8964-8970");
        await extra.MieruMultiplexing.Should().BeEqualTo("MULTIPLEXING_LOW");
        await extra.MieruHandshakeMode.Should().BeEqualTo("HANDSHAKE_STANDARD");
    }

    [Test]
    [Arguments("sq://user:pass@sq.example:443?sni=sni.example&congestion-control=bbr#demo")]
    [Arguments("shadowquic://user:pass@sq.example:443?sni=sni.example&congestion-control=bbr#demo")]
    public async Task ResolveConfig_ShadowQuic_ShouldAcceptBothSchemes(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.ShadowQUIC);
        await resolved.Sni.Should().BeEqualTo("sni.example");
        await resolved.GetProtocolExtra().CongestionControl.Should().BeEqualTo("bbr");
    }

    [Test]
    public async Task ResolveConfig_SshWithoutPort_ShouldDefaultTo22()
    {
        var resolved = FmtHandler.ResolveConfig("ssh://user@ssh.example#demo", out _);

        await resolved.Should().NotBeNull();
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.SSH);
        await resolved.Port.Should().BeEqualTo(22);
        await resolved.Username.Should().BeEqualTo("user");
        await resolved.Password.Should().BeEqualTo(string.Empty);
    }

    [Test]
    public async Task ResolveConfig_EncodedColonInPassword_ShouldSurvive()
    {
        var resolved = FmtHandler.ResolveConfig(
            "trusttunnel://user:p%3Aa%40ss@tt.example:443?sni=sni.example&quic=1&congestion-control=cubic&insecure=1#demo",
            out _);

        await resolved.Should().NotBeNull();
        await resolved!.Username.Should().BeEqualTo("user");
        await resolved.Password.Should().BeEqualTo("p:a@ss");
        await resolved.StreamSecurity.Should().BeEqualTo(Global.StreamSecurity);
        await resolved.GetAllowInsecure().Should().BeTrue();
        await resolved.GetProtocolExtra().TrustTunnelQuic.Should().BeTrue();
        await resolved.GetProtocolExtra().CongestionControl.Should().BeEqualTo("cubic");
    }

    [Test]
    public async Task ResolveConfig_Juicity_ShouldDefaultAlpnToH3()
    {
        var resolved = FmtHandler.ResolveConfig(
            "juicity://01234567-89ab-cdef-0123-456789abcdef:pass@juicity.example:443?sni=sni.example&allow-insecure=1&pinned-certchain-sha256=abcd#demo",
            out _);

        await resolved.Should().NotBeNull();
        await resolved!.Alpn.Should().BeEqualTo("h3");
        await resolved.StreamSecurity.Should().BeEqualTo(Global.StreamSecurity);
        await resolved.GetAllowInsecure().Should().BeTrue();
        await resolved.GetProtocolExtra().JuicityPinnedCertSha.Should().BeEqualTo("abcd");
    }

    [Test]
    public async Task ResolveConfig_GooseRelay_ShouldReadFullLink()
    {
        var resolved = FmtHandler.ResolveConfig(
            "gooserelay://tunnelkey@216.239.38.120:443?script=id1,id2&sni=www.google.com,mail.google.com#demo",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.GooseRelay);
        await resolved.Address.Should().BeEqualTo("216.239.38.120");
        await resolved.Port.Should().BeEqualTo(443);
        await resolved.Password.Should().BeEqualTo("tunnelkey");
        await resolved.Remarks.Should().BeEqualTo("demo");
        var extra = resolved.GetProtocolExtra();
        await extra.GooseScriptKeys.Should().BeEqualTo("id1,id2");
        await extra.GooseSni.Should().BeEqualTo("www.google.com,mail.google.com");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_GooseRelayEmptyHost_ShouldDefaultPortAndStayValid()
    {
        var resolved = FmtHandler.ResolveConfig(
            "gooserelay://tunnelkey@?script=id1#demo", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.Address.Should().BeEqualTo(string.Empty);
        await resolved.Port.Should().BeEqualTo(443);
        await resolved.Password.Should().BeEqualTo("tunnelkey");
        await resolved.GetProtocolExtra().GooseScriptKeys.Should().BeEqualTo("id1");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_GooseRelayScriptUrl_ShouldExtractDeploymentId()
    {
        var resolved = FmtHandler.ResolveConfig(
            "gooserelay://tunnelkey@?script=https%3A%2F%2Fscript.google.com%2Fmacros%2Fs%2FAKfycXYZ%2Fexec,id2",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.GetProtocolExtra().GooseScriptKeys.Should().BeEqualTo("AKfycXYZ,id2");
    }

    [Test]
    [Arguments("gooserelay://@?script_keys=id1&key=tunnelkey&google_host=216.239.38.120")]
    [Arguments("gooserelay://@?script=id1&tunnel_key=tunnelkey&google_host=216.239.38.120:8443")]
    public async Task ResolveConfig_GooseRelay_ShouldAcceptQueryAliases(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.Password.Should().BeEqualTo("tunnelkey");
        await resolved.Address.Should().BeEqualTo("216.239.38.120");
        await resolved.GetProtocolExtra().GooseScriptKeys.Should().BeEqualTo("id1");
    }

    [Test]
    public async Task GooseRelayShareUri_ShouldRoundTripWithAndWithoutHost()
    {
        foreach (var address in new[] { "216.239.38.120", string.Empty })
        {
            var source = new ProfileItem
            {
                ConfigType = EConfigType.GooseRelay,
                Remarks = "goose demo",
                Address = address,
                Port = 443,
                Password = "tunnelkey",
            };
            source.SetProtocolExtra(new ProtocolExtraItem
            {
                GooseScriptKeys = "id1,id2",
                GooseSni = "www.google.com",
            });

            var uri = FmtHandler.GetShareUri(source);
            var resolved = FmtHandler.ResolveConfig(uri!, out var msg);

            await resolved.Should().NotBeNull().Because($"uri: {uri}, msg: {msg}");
            await resolved!.Address.Should().BeEqualTo(address);
            await resolved.Port.Should().BeEqualTo(443);
            await resolved.Password.Should().BeEqualTo("tunnelkey");
            await resolved.Remarks.Should().BeEqualTo("goose demo");
            await resolved.GetProtocolExtra().GooseScriptKeys.Should().BeEqualTo("id1,id2");
            await resolved.GetProtocolExtra().GooseSni.Should().BeEqualTo("www.google.com");
        }
    }

    [Test]
    public async Task ResolveConfig_ShadowTls_ShouldReadBothLayers()
    {
        var resolved = FmtHandler.ResolveConfig(
            "shadowtls://outer-pass@st.example:8443?version=3&sni=cdn.example&fp=chrome&allow-insecure=1&inner-method=2022-blake3-aes-256-gcm&inner-password=inner-pass#demo",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.ShadowTLS);
        await resolved.Address.Should().BeEqualTo("st.example");
        await resolved.Port.Should().BeEqualTo(8443);
        await resolved.Password.Should().BeEqualTo("outer-pass");
        await resolved.Sni.Should().BeEqualTo("cdn.example");
        await resolved.Fingerprint.Should().BeEqualTo("chrome");
        await resolved.StreamSecurity.Should().BeEqualTo(Global.StreamSecurity);
        await resolved.GetAllowInsecure().Should().BeTrue();
        var extra = resolved.GetProtocolExtra();
        await extra.ShadowTlsVersion.Should().BeEqualTo(3);
        await extra.ShadowTlsInnerMethod.Should().BeEqualTo("2022-blake3-aes-256-gcm");
        await extra.ShadowTlsInnerPassword.Should().BeEqualTo("inner-pass");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_ShadowTlsWithoutVersionOrInnerMethod_ShouldDefault()
    {
        var resolved = FmtHandler.ResolveConfig(
            "shadowtls://outer-pass@st.example?inner-password=inner-pass#demo", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.Port.Should().BeEqualTo(443);
        var extra = resolved.GetProtocolExtra();
        await extra.ShadowTlsVersion.Should().BeEqualTo(3);
        await extra.ShadowTlsInnerMethod.Should().BeEqualTo(Global.ShadowTlsDefaultInnerMethod);
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    [Arguments("shadowtls://outer-pass@st.example:8443?version=3&method=aes-128-gcm&ss-password=inner-pass")]
    [Arguments("shadowtls://outer-pass@st.example:8443?version=3&inner=ss%3A%2F%2FYWVzLTEyOC1nY206aW5uZXItcGFzcw%40inner.example%3A8388")]
    public async Task ResolveConfig_ShadowTls_ShouldAcceptInnerAliases(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        var extra = resolved!.GetProtocolExtra();
        await extra.ShadowTlsInnerMethod.Should().BeEqualTo("aes-128-gcm");
        await extra.ShadowTlsInnerPassword.Should().BeEqualTo("inner-pass");
    }

    [Test]
    public async Task ShadowTlsShareUri_ShouldRoundTrip()
    {
        var source = new ProfileItem
        {
            ConfigType = EConfigType.ShadowTLS,
            Remarks = "shadowtls demo",
            Address = "st.example",
            Port = 8443,
            Password = "outer:pass",
            Sni = "cdn.example",
            Fingerprint = "chrome",
            StreamSecurity = Global.StreamSecurity,
            AllowInsecure = Global.StringTrue,
        };
        source.SetProtocolExtra(new ProtocolExtraItem
        {
            ShadowTlsVersion = 3,
            ShadowTlsInnerMethod = "2022-blake3-aes-128-gcm",
            ShadowTlsInnerPassword = "inner-pass",
        });

        var uri = FmtHandler.GetShareUri(source);
        var resolved = FmtHandler.ResolveConfig(uri!, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {uri}, msg: {msg}");
        await resolved!.Address.Should().BeEqualTo("st.example");
        await resolved.Port.Should().BeEqualTo(8443);
        await resolved.Password.Should().BeEqualTo("outer:pass");
        await resolved.Remarks.Should().BeEqualTo("shadowtls demo");
        await resolved.Sni.Should().BeEqualTo("cdn.example");
        await resolved.Fingerprint.Should().BeEqualTo("chrome");
        await resolved.GetAllowInsecure().Should().BeTrue();
        var extra = resolved.GetProtocolExtra();
        await extra.ShadowTlsVersion.Should().BeEqualTo(3);
        await extra.ShadowTlsInnerMethod.Should().BeEqualTo("2022-blake3-aes-128-gcm");
        await extra.ShadowTlsInnerPassword.Should().BeEqualTo("inner-pass");
    }

    [Test]
    public async Task ResolveConfig_ShadowsocksR_ShouldReadStandardLink()
    {
        // ssr.example:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:
        // base64url(ssr-pass)/?obfsparam=base64url(cdn.example)
        // &protoparam=base64url(12345:abc)&remarks=base64url(ssr demo)
        // &group=base64url(group1), the whole payload base64url-encoded.
        var resolved = FmtHandler.ResolveConfig(
            "ssr://c3NyLmV4YW1wbGU6ODM4ODphdXRoX2FlczEyOF9tZDU6YWVzLTI1Ni1jZmI6dGxzMS4yX3RpY2tldF9hdXRoOmMzTnlMWEJoYzNNLz9vYmZzcGFyYW09WTJSdUxtVjRZVzF3YkdVJnByb3RvcGFyYW09TVRJek5EVTZZV0pqJnJlbWFya3M9YzNOeUlHUmxiVzgmZ3JvdXA9WjNKdmRYQXg",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.ShadowsocksR);
        await resolved.Address.Should().BeEqualTo("ssr.example");
        await resolved.Port.Should().BeEqualTo(8388);
        await resolved.Password.Should().BeEqualTo("ssr-pass");
        await resolved.Remarks.Should().BeEqualTo("ssr demo");
        var extra = resolved.GetProtocolExtra();
        await extra.SsrMethod.Should().BeEqualTo("aes-256-cfb");
        await extra.SsrProtocol.Should().BeEqualTo("auth_aes128_md5");
        await extra.SsrProtocolParam.Should().BeEqualTo("12345:abc");
        await extra.SsrObfs.Should().BeEqualTo("tls1.2_ticket_auth");
        await extra.SsrObfsParam.Should().BeEqualTo("cdn.example");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ShadowsocksRShareUri_ShouldRoundTrip()
    {
        var source = new ProfileItem
        {
            ConfigType = EConfigType.ShadowsocksR,
            Remarks = "ssr demo",
            Address = "ssr.example",
            Port = 8388,
            Password = "ssr-pass",
        };
        source.SetProtocolExtra(new ProtocolExtraItem
        {
            SsrMethod = "aes-256-cfb",
            SsrProtocol = "auth_aes128_md5",
            SsrProtocolParam = "12345:abc",
            SsrObfs = "tls1.2_ticket_auth",
            SsrObfsParam = "cdn.example",
        });

        var uri = FmtHandler.GetShareUri(source);
        await uri!.StartsWith("ssr://").Should().BeTrue();
        var resolved = FmtHandler.ResolveConfig(uri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {uri}, msg: {msg}");
        await resolved!.Address.Should().BeEqualTo("ssr.example");
        await resolved.Port.Should().BeEqualTo(8388);
        await resolved.Password.Should().BeEqualTo("ssr-pass");
        await resolved.Remarks.Should().BeEqualTo("ssr demo");
        var extra = resolved.GetProtocolExtra();
        await extra.SsrMethod.Should().BeEqualTo("aes-256-cfb");
        await extra.SsrProtocol.Should().BeEqualTo("auth_aes128_md5");
        await extra.SsrProtocolParam.Should().BeEqualTo("12345:abc");
        await extra.SsrObfs.Should().BeEqualTo("tls1.2_ticket_auth");
        await extra.SsrObfsParam.Should().BeEqualTo("cdn.example");
    }

    [Test]
    [Arguments("dnstt://t.example.com?pubkey=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&resolver=8.8.8.8,1.1.1.1&record-type=txt&utls=Chrome&mtu=512&rps=50&dnstt-compat=1&socks-user=socks-user&socks-password=socks-pass#dnstt demo")]
    [Arguments("dnstt://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef@t.example.com?resolvers=8.8.8.8,1.1.1.1&record_type=txt&utls=Chrome&mtu=512&rps=50&compat=1&user=socks-user&socks_password=socks-pass#dnstt demo")]
    public async Task ResolveConfig_Dnstt_ShouldReadLinkForms(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.DNSTT);
        await resolved.Address.Should().BeEqualTo("t.example.com");
        await resolved.Port.Should().BeEqualTo(Global.DnsTunnelPort);
        await resolved.Password.Should()
            .BeEqualTo("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        await resolved.Username.Should().BeEqualTo("socks-user");
        await resolved.Remarks.Should().BeEqualTo("dnstt demo");
        var extra = resolved.GetProtocolExtra();
        await extra.DnsResolvers.Should().BeEqualTo("8.8.8.8,1.1.1.1");
        await extra.DnsSocksPassword.Should().BeEqualTo("socks-pass");
        await extra.DnsttRecordType.Should().BeEqualTo("txt");
        await extra.DnsttUtls.Should().BeEqualTo("Chrome");
        await extra.DnsttMtu.Should().BeEqualTo(512);
        await extra.DnsttRps.Should().BeEqualTo(50);
        await extra.DnsttCompat.Should().BeTrue();
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_DnsttWithoutResolvers_ShouldDefaultToAutoDiscovery()
    {
        var resolved = FmtHandler.ResolveConfig(
            "dnstt://t.example.com?pubkey=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.GetProtocolExtra().DnsResolvers.Should().BeEqualTo("auto");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    [Arguments("masterdns://v.example.com?key=test-key&resolvers=8.8.8.8,1.1.1.1&encryption=chacha20&mode=socks5&balancing=least-loss&packet_duplication=2#masterdns demo")]
    [Arguments("masterdns://test-key@v.example.com?resolvers=8.8.8.8,1.1.1.1&encryption=2&balancing=3&packet_duplication=2#masterdns demo")]
    public async Task ResolveConfig_MasterDns_ShouldReadLinkForms(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.MasterDNS);
        await resolved.Address.Should().BeEqualTo("v.example.com");
        await resolved.Port.Should().BeEqualTo(Global.DnsTunnelPort);
        await resolved.Password.Should().BeEqualTo("test-key");
        await resolved.Remarks.Should().BeEqualTo("masterdns demo");
        var extra = resolved.GetProtocolExtra();
        await extra.DnsResolvers.Should().BeEqualTo("8.8.8.8,1.1.1.1");
        await extra.MasterDnsEncryption.Should().BeEqualTo("chacha20");
        await extra.MasterDnsBalancing.Should().BeEqualTo("least-loss");
        await extra.MasterDnsPacketDuplication.Should().BeEqualTo(2);
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_MasterDnsMultipleDomains_ShouldKeepAll()
    {
        var resolved = FmtHandler.ResolveConfig(
            "masterdns://v.example.com?domains=v.example.com,w.example.com&key=test-key&resolvers=8.8.8.8",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.Address.Should().BeEqualTo("v.example.com,w.example.com");

        var uri = FmtHandler.GetShareUri(resolved);
        var roundTripped = FmtHandler.ResolveConfig(uri!, out msg);
        await roundTripped.Should().NotBeNull().Because($"uri: {uri}, msg: {msg}");
        await roundTripped!.Address.Should().BeEqualTo("v.example.com,w.example.com");
    }

    [Test]
    public async Task ResolveConfig_MasterDnsBase64ClientJson_ShouldReadProfile()
    {
        // {"DOMAINS":["v.example.com","w.example.com"],"ENCRYPTION_KEY":"test-key",
        // "DATA_ENCRYPTION_METHOD":5,"PROTOCOL_TYPE":1,
        // "RESOLVER_BALANCING_STRATEGY":3,"PACKET_DUPLICATION":2,
        // "RESOLVERS":["8.8.8.8","1.1.1.1"]}
        var resolved = FmtHandler.ResolveConfig(
            "masterdns://eyJET01BSU5TIjogWyJ2LmV4YW1wbGUuY29tIiwgIncuZXhhbXBsZS5jb20iXSwgIkVOQ1JZUFRJT05fS0VZIjogInRlc3Qta2V5IiwgIkRBVEFfRU5DUllQVElPTl9NRVRIT0QiOiA1LCAiUFJPVE9DT0xfVFlQRSI6IDEsICJSRVNPTFZFUl9CQUxBTkNJTkdfU1RSQVRFR1kiOiAzLCAiUEFDS0VUX0RVUExJQ0FUSU9OIjogMiwgIlJFU09MVkVSUyI6IFsiOC44LjguOCIsICIxLjEuMS4xIl19#masterdns demo",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.MasterDNS);
        await resolved.Address.Should().BeEqualTo("v.example.com,w.example.com");
        await resolved.Password.Should().BeEqualTo("test-key");
        await resolved.Remarks.Should().BeEqualTo("masterdns demo");
        var extra = resolved.GetProtocolExtra();
        await extra.DnsResolvers.Should().BeEqualTo("8.8.8.8,1.1.1.1");
        await extra.MasterDnsEncryption.Should().BeEqualTo("aes-256-gcm");
        await extra.MasterDnsBalancing.Should().BeEqualTo("least-loss");
        await extra.MasterDnsPacketDuplication.Should().BeEqualTo(2);
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_MasterDnsEncryptionNone_ShouldNotNeedKey()
    {
        var resolved = FmtHandler.ResolveConfig(
            "masterdns://v.example.com?resolvers=8.8.8.8&encryption=none", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.IsValid().Should().BeTrue();
    }

    [Test]
    [Arguments("soar://t.example.com?pk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&resolvers=8.8.8.8,1.1.1.1&tcp=auto#soar demo")]
    [Arguments("soar://AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8@t.example.com?resolvers=8.8.8.8,1.1.1.1&tcp=auto#soar demo")]
    public async Task ResolveConfig_Soar_ShouldReadLinkForms(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.Soar);
        await resolved.Address.Should().BeEqualTo("t.example.com");
        await resolved.Port.Should().BeEqualTo(Global.DnsTunnelPort);
        await resolved.Password.Should().BeEqualTo("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
        await resolved.Remarks.Should().BeEqualTo("soar demo");
        var extra = resolved.GetProtocolExtra();
        await extra.DnsResolvers.Should().BeEqualTo("8.8.8.8,1.1.1.1");
        await extra.SoarTcp.Should().BeEqualTo("auto");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    [Arguments("soar://t.example.com?pk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "auto")]
    [Arguments("soar://t.example.com?pk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&resolvers=8.8.8.8&country=ir", "8.8.8.8,auto")]
    public async Task ResolveConfig_SoarDiscovery_ShouldAddAutoResolver(string shareUri, string resolvers)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.GetProtocolExtra().DnsResolvers.Should().BeEqualTo(resolvers);
    }

    [Test]
    public async Task ResolveConfig_SoarWhiteDnsBase64Json_ShouldReadProfile()
    {
        // {"schema":"whitedns.profile","name":"soar demo","domain":"t.example.com",
        // "public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        // "resolvers":["8.8.8.8"],"soarSettings":{"tcp":"only"}}
        var resolved = FmtHandler.ResolveConfig(
            "soar://eyJzY2hlbWEiOiAid2hpdGVkbnMucHJvZmlsZSIsICJuYW1lIjogInNvYXIgZGVtbyIsICJkb21haW4iOiAidC5leGFtcGxlLmNvbSIsICJwdWJsaWNfa2V5IjogIkFBRUNBd1FGQmdjSUNRb0xEQTBPRHhBUkVoTVVGUllYR0JrYUd4d2RIaDgiLCAicmVzb2x2ZXJzIjogWyI4LjguOC44Il0sICJzb2FyU2V0dGluZ3MiOiB7InRjcCI6ICJvbmx5In19",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.Soar);
        await resolved.Address.Should().BeEqualTo("t.example.com");
        await resolved.Password.Should().BeEqualTo("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
        await resolved.Remarks.Should().BeEqualTo("soar demo");
        var extra = resolved.GetProtocolExtra();
        await extra.DnsResolvers.Should().BeEqualTo("8.8.8.8");
        await extra.SoarTcp.Should().BeEqualTo("only");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    [Arguments("dnst://t.example.com/dnstt/socks?pubkey=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&user=socks-user&password=socks-pass#dnst demo")]
    [Arguments("dnst://t.example.com/vaydns/socks?pubkey=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&record-type=txt&dnstt-compat=true&user=socks-user&password=socks-pass#dnst demo")]
    public async Task ResolveConfig_DnstDnsttSocks_ShouldImportAsDnstt(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.DNSTT);
        await resolved.Address.Should().BeEqualTo("t.example.com");
        await resolved.Password.Should()
            .BeEqualTo("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        await resolved.Username.Should().BeEqualTo("socks-user");
        await resolved.GetProtocolExtra().DnsSocksPassword.Should().BeEqualTo("socks-pass");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    [Arguments("dnst://v.example.com/masterdns/socks?mkey=test-key&encryption=5#dnst demo", "socks5")]
    [Arguments("dnst://v.example.com/masterdns/custom?mkey=test-key&encryption=5&user=socks-user&password=socks-pass#dnst demo", "tcp")]
    public async Task ResolveConfig_DnstMasterDns_ShouldImportAsMasterDns(string shareUri, string mode)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.MasterDNS);
        await resolved.Address.Should().BeEqualTo("v.example.com");
        await resolved.Password.Should().BeEqualTo("test-key");
        var extra = resolved.GetProtocolExtra();
        await extra.MasterDnsEncryption.Should().BeEqualTo("aes-256-gcm");
        await extra.MasterDnsMode.Should().BeEqualTo(mode);
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    [Arguments("dnst://t.example.com/dnstt/ssh?pubkey=0123456789abcdef&user=root")]
    [Arguments("dnst://t.example.com/slipstream/socks?pubkey=0123456789abcdef")]
    [Arguments("dnst://t.example.com/dnstt/shadowsocks?pubkey=0123456789abcdef&method=aes-256-gcm&password=pass")]
    public async Task ResolveConfig_DnstUnsupportedBackendOrTransport_ShouldReturnNull(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out _);

        await resolved.Should().BeNull().Because($"uri: {shareUri}");
    }

    [Test]
    public async Task ResolveConfig_DnstBase64Json_ShouldReadProfile()
    {
        // {"tag":"dnst demo","transport":{"type":"dnstt","domain":"t.example.com",
        // "pubkey":"0123...cdef","resolvers":["8.8.8.8"]},
        // "backend":{"type":"socks","username":"socks-user","password":"socks-pass"}}
        var resolved = FmtHandler.ResolveConfig(
            "dnst://eyJ0YWciOiAiZG5zdCBkZW1vIiwgInRyYW5zcG9ydCI6IHsidHlwZSI6ICJkbnN0dCIsICJkb21haW4iOiAidC5leGFtcGxlLmNvbSIsICJwdWJrZXkiOiAiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsICJyZXNvbHZlcnMiOiBbIjguOC44LjgiXX0sICJiYWNrZW5kIjogeyJ0eXBlIjogInNvY2tzIiwgInVzZXJuYW1lIjogInNvY2tzLXVzZXIiLCAicGFzc3dvcmQiOiAic29ja3MtcGFzcyJ9fQ==",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.DNSTT);
        await resolved.Address.Should().BeEqualTo("t.example.com");
        await resolved.Username.Should().BeEqualTo("socks-user");
        await resolved.Remarks.Should().BeEqualTo("dnst demo");
        var extra = resolved.GetProtocolExtra();
        await extra.DnsResolvers.Should().BeEqualTo("8.8.8.8");
        await extra.DnsSocksPassword.Should().BeEqualTo("socks-pass");
    }

    [Test]
    public async Task ResolveConfig_PsiphonAuto_ShouldBeServerless()
    {
        var resolved = FmtHandler.ResolveConfig("psiphon://auto#Psiphon", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.Psiphon);
        await resolved.Address.Should().BeEqualTo(string.Empty);
        await resolved.Port.Should().BeEqualTo(0);
        await resolved.Remarks.Should().BeEqualTo("Psiphon");
        await resolved.IsValid().Should().BeTrue();
        await resolved.GetProtocolExtra().PsiphonEgressRegion.Should().BeNull();
    }

    [Test]
    [Arguments("psiphon://DE?protocol_mode=cdn#demo", "DE", "cdn")]
    [Arguments("psiphon://de?protocol=inproxy#demo", "DE", "inproxy")]
    [Arguments("psiphon://auto?egress_region=US#demo", "US", null)]
    [Arguments("psiphon://?region=fr#demo", "FR", null)]
    public async Task ResolveConfig_Psiphon_ShouldReadRegionAndMode(string shareUri, string region, string? mode)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        var extra = resolved!.GetProtocolExtra();
        await extra.PsiphonEgressRegion.Should().BeEqualTo(region);
        await extra.PsiphonProtocolMode.Should().BeEqualTo(mode);
    }

    [Test]
    [Arguments("psiphon://DE?protocol_mode=bogus#demo")]
    [Arguments("psiphon://DEU#demo")]
    public async Task ResolveConfig_PsiphonInvalidValues_ShouldDropThem(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        var extra = resolved!.GetProtocolExtra();
        await extra.PsiphonProtocolMode.Should().BeNull();
        if (shareUri.Contains("DEU"))
        {
            await extra.PsiphonEgressRegion.Should().BeNull();
        }
    }

    [Test]
    public async Task ResolveConfig_TorBare_ShouldBeServerless()
    {
        var resolved = FmtHandler.ResolveConfig("tor://#Tor", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.Tor);
        await resolved.Address.Should().BeEqualTo(string.Empty);
        await resolved.Port.Should().BeEqualTo(0);
        await resolved.Remarks.Should().BeEqualTo("Tor");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_Tor_ShouldReadBridgesAndOptions()
    {
        var resolved = FmtHandler.ResolveConfig(
            "tor://?bridges=obfs4%20192.0.2.1%3A443%20AAAA%20cert%3Dabc,192.0.2.2%3A9001%20BBBB"
            + "&transport_plugin=obfs4%20exec%20%2Fusr%2Fbin%2Fobfs4proxy&exit_nodes=%7Bus%7D#demo",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        var extra = resolved!.GetProtocolExtra();
        await extra.TorBridges.Should().BeEqualTo("obfs4 192.0.2.1:443 AAAA cert=abc\n192.0.2.2:9001 BBBB");
        await extra.TorTransportPlugin.Should().BeEqualTo("obfs4 exec /usr/bin/obfs4proxy");
        await extra.TorExitNodes.Should().BeEqualTo("{us}");
    }

    [Test]
    public async Task ResolveConfig_WarpAuto_ShouldBeServerless()
    {
        var resolved = FmtHandler.ResolveConfig("warp://auto#WARP", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.WARP);
        await resolved.Address.Should().BeEqualTo(string.Empty);
        await resolved.Port.Should().BeEqualTo(0);
        await resolved.Remarks.Should().BeEqualTo("WARP");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_Warp_ShouldReadLicenseEndpointAndNoise()
    {
        var resolved = FmtHandler.ResolveConfig(
            "warp://test-license@162.159.192.1:2408?ifp=40-80&ifps=40-100&ifpd=4-8&ifpm=m4&mode=wg&mtu=1280&scanner=1#demo",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.Address.Should().BeEqualTo("162.159.192.1");
        await resolved.Port.Should().BeEqualTo(2408);
        var extra = resolved.GetProtocolExtra();
        await extra.WarpLicense.Should().BeEqualTo("test-license");
        await extra.WarpMode.Should().BeEqualTo("wg");
        await extra.WarpMtu.Should().BeEqualTo(1280);
        await extra.WarpNoiseCount.Should().BeEqualTo("40-80");
        await extra.WarpNoiseSize.Should().BeEqualTo("40-100");
        await extra.WarpNoiseDelay.Should().BeEqualTo("4-8");
        await extra.WarpNoiseMode.Should().BeEqualTo("m4");
        await extra.WarpScanner.Should().BeTrue();
    }

    [Test]
    [Arguments("warp://auto4?ifpm=quic#demo", "auto4", "quic")]
    [Arguments("warp://auto6?ifpm=m3#demo", "auto6", "m4")]
    [Arguments("warp://auto?ifpm=dns-cloudflare#demo", "", "dns-cloudflare")]
    public async Task ResolveConfig_WarpAutoFamilyAndNoiseModes(string shareUri, string address, string noiseMode)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        await resolved!.Address.Should().BeEqualTo(address);
        await resolved.Port.Should().BeEqualTo(0);
        await resolved.GetProtocolExtra().WarpNoiseMode.Should().BeEqualTo(noiseMode);
    }

    [Test]
    public async Task ResolveConfig_WarpIpv6Endpoint_ShouldReadHostAndPort()
    {
        var resolved = FmtHandler.ResolveConfig("warp://[2606:4700:d0::a29f:c001]:2408#demo", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.Address.Should().BeEqualTo("2606:4700:d0::a29f:c001");
        await resolved.Port.Should().BeEqualTo(2408);
    }

    [Test]
    public async Task ResolveConfig_WarpDetourChain_ShouldImportOuterOnly()
    {
        var resolved = FmtHandler.ResolveConfig(
            "warp://auto?ifp=40-80#outer&&detour=warp://auto#inner", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.WARP);
        await resolved.Remarks.Should().BeEqualTo("outer");
        await resolved.GetProtocolExtra().WarpNoiseCount.Should().BeEqualTo("40-80");
    }

    [Test]
    [Arguments("warp://auto?ifpm=bogus#demo")]
    [Arguments("warp://auto?ifp=abc#demo")]
    [Arguments("warp://auto?mode=bogus#demo")]
    public async Task ResolveConfig_WarpInvalidValues_ShouldDropThem(string shareUri)
    {
        var resolved = FmtHandler.ResolveConfig(shareUri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {shareUri}, msg: {msg}");
        var extra = resolved!.GetProtocolExtra();
        await extra.WarpNoiseMode.Should().BeNull();
        await extra.WarpNoiseCount.Should().BeNull();
        await extra.WarpMode.Should().BeNull();
    }
}
