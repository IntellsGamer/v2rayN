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
}
