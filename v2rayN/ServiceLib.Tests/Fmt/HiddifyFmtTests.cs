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
}
