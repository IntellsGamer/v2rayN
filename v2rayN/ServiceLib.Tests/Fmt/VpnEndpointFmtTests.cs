namespace ServiceLib.Tests.Fmt;

public class VpnEndpointFmtTests
{
    private static string Key(byte value) => Convert.ToBase64String(Enumerable.Repeat(value, 32).ToArray());

    private static string Base64Url(string text)
    {
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(text))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    [Test]
    public async Task ResolveConfig_AmneziaWgBase64Conf_ShouldParseJunkParams()
    {
        var conf = $"""
            [Interface]
            PrivateKey = {Key(0x01)}
            Address = 10.8.0.2/32
            DNS = 1.1.1.1
            MTU = 1280
            Jc = 4
            Jmin = 40
            Jmax = 70
            S1 = 15
            S2 = 18
            H1 = 100-200
            H2 = 300
            H3 = 400
            H4 = 500

            [Peer]
            PublicKey = {Key(0x02)}
            PresharedKey = {Key(0x03)}
            Endpoint = awg.example.com:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 25
            """;

        var resolved = FmtHandler.ResolveConfig($"amneziawg://{Base64Url(conf)}#awg%20demo", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.AmneziaWG);
        await resolved.Address.Should().BeEqualTo("awg.example.com");
        await resolved.Port.Should().BeEqualTo(51820);
        await resolved.Password.Should().BeEqualTo(Key(0x01));
        var extra = resolved.GetProtocolExtra();
        await extra.WgPublicKey.Should().BeEqualTo(Key(0x02));
        await extra.WgPresharedKey.Should().BeEqualTo(Key(0x03));
        await extra.WgInterfaceAddress.Should().BeEqualTo("10.8.0.2/32");
        await extra.AwgJc.Should().BeEqualTo(4);
        await extra.AwgJmin.Should().BeEqualTo(40);
        await extra.AwgJmax.Should().BeEqualTo(70);
        await extra.AwgS1.Should().BeEqualTo(15);
        await extra.AwgS2.Should().BeEqualTo(18);
        await extra.AwgH1.Should().BeEqualTo("100-200");
        await extra.AwgKeepalive.Should().BeEqualTo(25);
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_AmneziaWgConfText_ShouldBeDetected()
    {
        var conf = $"""
            [Interface]
            PrivateKey = {Key(0x01)}
            Address = 10.8.0.2/32
            Jc = 4

            [Peer]
            PublicKey = {Key(0x02)}
            Endpoint = awg.example.com:51820
            AllowedIPs = 0.0.0.0/0
            """;

        await AmneziaWgFmt.HasAmneziaValues(conf).Should().BeTrue();
        var items = AmneziaWgFmt.ResolveConfig(conf);

        await items.Should().NotBeNull();
        await items!.Count.Should().BeEqualTo(1);
        await items[0].ConfigType.Should().BeEqualTo(EConfigType.AmneziaWG);
        await items[0].GetProtocolExtra().AwgJc.Should().BeEqualTo(4);
    }

    [Test]
    public async Task ResolveConfig_OpenVpnBase64Profile_ShouldParseDirectives()
    {
        var profile = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            remote backup.example.com 1195 tcp
            auth-user-pass
            cipher AES-256-GCM
            data-ciphers AES-256-GCM:AES-128-GCM
            auth SHA256
            key-direction 1
            remote-cert-tls server
            tun-mtu 1400
            <auth-user-pass>
            ovpn-user
            ovpn-pass
            </auth-user-pass>
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIBtestCA==
            -----END CERTIFICATE-----
            </ca>
            <tls-auth>
            -----BEGIN OpenVPN Static key V1-----
            0123456789abcdef
            -----END OpenVPN Static key V1-----
            </tls-auth>
            """;

        var resolved = FmtHandler.ResolveConfig($"ovpn://{Base64Url(profile)}#openvpn%20demo", out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.OpenVPN);
        await resolved.Address.Should().BeEqualTo("vpn.example.com");
        await resolved.Port.Should().BeEqualTo(1194);
        await resolved.Username.Should().BeEqualTo("ovpn-user");
        await resolved.Password.Should().BeEqualTo("ovpn-pass");
        var extra = resolved.GetProtocolExtra();
        await extra.OvpnNetwork.Should().BeEqualTo("udp");
        await (extra.OvpnServers ?? string.Empty).Contains("backup.example.com").Should().BeTrue();
        await extra.OvpnCipher.Should().BeEqualTo("AES-256-GCM");
        await extra.OvpnDataCiphers.Should().BeEqualTo("AES-256-GCM:AES-128-GCM");
        await extra.OvpnAuth.Should().BeEqualTo("SHA256");
        await extra.OvpnKeyDirection.Should().BeEqualTo("client");
        await (extra.OvpnCa ?? string.Empty).Contains("MIIBtestCA==").Should().BeTrue();
        await (extra.OvpnTlsAuthKey ?? string.Empty).Contains("0123456789abcdef").Should().BeTrue();
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_OpenConnectRay2singForm_ShouldParse()
    {
        var resolved = FmtHandler.ResolveConfig(
            "openconnect://user:pass@oc.example.com:8443/ssl-vpn?flavor=anyconnect&group=staff&sni=oc.example.com&insecure=1&no_udp=1&bmtu=1300#oc%20demo",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.OpenConnect);
        await resolved.Address.Should().BeEqualTo("oc.example.com");
        await resolved.Port.Should().BeEqualTo(8443);
        await resolved.Username.Should().BeEqualTo("user");
        await resolved.GetAllowInsecure().Should().BeTrue();
        var extra = resolved.GetProtocolExtra();
        await extra.OcFlavor.Should().BeEqualTo("anyconnect");
        await extra.OcAuthGroup.Should().BeEqualTo("staff");
        await extra.OcPath.Should().BeEqualTo("/ssl-vpn");
        await extra.OcNoUdp.Should().BeTrue();
        await extra.OcBaseMtu.Should().BeEqualTo(1300);
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_Ikev2DesignedForm_ShouldParse()
    {
        var resolved = FmtHandler.ResolveConfig(
            "ikev2://user:pass@ike.example.com:500?psk=secret&local_id=client.example.com&remote_id=ike.example.com&transport=udp#ike%20demo",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.IKEv2);
        await resolved.Address.Should().BeEqualTo("ike.example.com");
        await resolved.Port.Should().BeEqualTo(500);
        var extra = resolved.GetProtocolExtra();
        await extra.IkePsk.Should().BeEqualTo("secret");
        await extra.IkeLocalId.Should().BeEqualTo("client.example.com");
        await extra.IkeRemoteId.Should().BeEqualTo("ike.example.com");
        await extra.IkeTransport.Should().BeEqualTo("udp");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_SstpRay2singForm_ShouldParse()
    {
        var resolved = FmtHandler.ResolveConfig(
            "sstp://user:pass@sstp.example.com:443?sni=sstp.example.com&insecure=1&auth=mschapv2,mschap&mppe=1&host=sstp.example.com#sstp%20demo",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.SSTP);
        await resolved.Address.Should().BeEqualTo("sstp.example.com");
        await resolved.Port.Should().BeEqualTo(443);
        await resolved.GetAllowInsecure().Should().BeTrue();
        var extra = resolved.GetProtocolExtra();
        await extra.SstpAuthMethods.Should().BeEqualTo("mschapv2,mschap");
        await extra.SstpMppe.Should().BeTrue();
        await extra.SstpHost.Should().BeEqualTo("sstp.example.com");
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task ResolveConfig_TailscaleDesignedForm_ShouldParseServerless()
    {
        var resolved = FmtHandler.ResolveConfig(
            "tailscale://tskey-auth-test@?control_url=https%3A%2F%2Fheadscale.example.com&hostname=node-1&exit_node=exit-1&accept_routes=1&ephemeral=1#ts%20demo",
            out var msg);

        await resolved.Should().NotBeNull().Because($"msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.Tailscale);
        await resolved.Address.Should().BeEqualTo(string.Empty);
        await resolved.Port.Should().BeEqualTo(0);
        var extra = resolved.GetProtocolExtra();
        await extra.TsAuthKey.Should().BeEqualTo("tskey-auth-test");
        await extra.TsControlUrl.Should().BeEqualTo("https://headscale.example.com");
        await extra.TsHostname.Should().BeEqualTo("node-1");
        await extra.TsExitNode.Should().BeEqualTo("exit-1");
        await extra.TsAcceptRoutes.Should().BeTrue();
        await extra.TsEphemeral.Should().BeTrue();
        await resolved.IsValid().Should().BeTrue();
    }

    [Test]
    public async Task VpnEndpointTypes_ShouldBeSingboxOnlyAndSpeedTestable()
    {
        var types = new[]
        {
            EConfigType.AmneziaWG, EConfigType.OpenVPN, EConfigType.OpenConnect,
            EConfigType.IKEv2, EConfigType.SSTP, EConfigType.Tailscale,
        };

        foreach (var type in types)
        {
            await Global.SingboxSupportConfigType.Contains(type).Should().BeTrue();
            await Global.SingboxOnlyConfigType.Contains(type).Should().BeTrue();
            await Global.VpnEndpointConfigType.Contains(type).Should().BeTrue();
        }

        // Tailscale has no server address or port, so speed tests reach it
        // through the serverless set like Psiphon, Tor and WARP.
        await Global.ServerlessConfigType.Contains(EConfigType.Tailscale).Should().BeTrue();
    }
}
