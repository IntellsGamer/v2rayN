namespace ServiceLib.Handler.Fmt;

/// <summary>
/// OpenConnect share links, in the form the Hiddify core's link
/// parser reads:
/// openconnect://user:pass@server:port/path?flavor=anyconnect&amp;group=name
/// &amp;sni=name&amp;insecure=1&amp;pin=pin-sha256:…&amp;no_udp=1&amp;secret=…&amp;bmtu=1300#name
/// The port is 443 when left out. This client adds cookie (a session
/// cookie from an earlier login), ca/cert/key (base64url PEM) and
/// totp (a TOTP secret) parameters. Interactive SSO/browser login
/// cannot run inside a profile; a cookie obtained elsewhere is the
/// way to carry such a session.
/// </summary>
public class OpenConnectFmt : EndpointFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;
        var item = ResolveUserPassLink(str, EConfigType.OpenConnect, 443, out var url, out var query);
        if (item == null || url == null)
        {
            return null;
        }
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            OcFlavor = NormalizeFlavor(FirstQueryValue(query, "flavor", "protocol")),
            OcAuthGroup = FirstQueryValue(query, "group", "auth_group").NullIfEmpty(),
            OcCookie = GetQueryDecoded(query, "cookie").NullIfEmpty(),
            OcCamouflageSecret = FirstQueryValue(query, "secret", "camouflage_secret").NullIfEmpty(),
            OcPath = PathOf(url).NullIfEmpty(),
            OcNoUdp = GetQueryBool(query, "no_udp") == true ? true : null,
            OcPin = GetQueryDecoded(query, "pin").NullIfEmpty(),
            OcCa = DecodeMaterial(GetQueryDecoded(query, "ca")),
            OcClientCert = DecodeMaterial(GetQueryDecoded(query, "cert")),
            OcClientKey = DecodeMaterial(GetQueryDecoded(query, "key")),
            OcBaseMtu = QueryInt(query, "bmtu", "base_mtu"),
            OcTotpSecret = FirstQueryValue(query, "totp", "token_secret").NullIfEmpty(),
        });
        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var extra = item.GetProtocolExtra();
        var dicQuery = new Dictionary<string, string>();
        AddQuery(dicQuery, "flavor", NormalizeFlavor(extra.OcFlavor));
        AddQuery(dicQuery, "group", extra.OcAuthGroup);
        AddTlsQuery(dicQuery, item);
        AddQuery(dicQuery, "pin", extra.OcPin);
        AddBoolQuery(dicQuery, "no_udp", extra.OcNoUdp);
        AddQuery(dicQuery, "secret", extra.OcCamouflageSecret);
        if (extra.OcBaseMtu > 0)
        {
            dicQuery["bmtu"] = extra.OcBaseMtu.Value.ToString();
        }
        AddQuery(dicQuery, "cookie", extra.OcCookie);
        AddMaterialQuery(dicQuery, "ca", extra.OcCa);
        AddMaterialQuery(dicQuery, "cert", extra.OcClientCert);
        AddMaterialQuery(dicQuery, "key", extra.OcClientKey);
        AddQuery(dicQuery, "totp", extra.OcTotpSecret);
        return BuildUserPassUri(EConfigType.OpenConnect, item, EncodePath(extra.OcPath), dicQuery);
    }

    public static string? NormalizeFlavor(string? value)
    {
        var flavor = value?.TrimEx().ToLowerInvariant();
        if (flavor == "ocserv")
        {
            flavor = "anyconnect";
        }
        return flavor.IsNotEmpty() && Global.OpenConnectFlavors.Contains(flavor) ? flavor : null;
    }
}

/// <summary>
/// IKEv2 share links. There is no standard form, so this client
/// reads and writes:
/// ikev2://user:pass@server:500?psk=…&amp;local_id=…&amp;remote_id=…
/// &amp;transport=udp&amp;ca=&lt;base64url PEM&gt;&amp;cert=…&amp;key=…#name
/// The port is 500 when left out. Username/password are the EAP
/// credentials; a pre-shared key or a client certificate can stand
/// in for them. Certificate enrollment (SCEP/EST) is not part of a
/// profile: the certificate and key must already exist.
/// </summary>
public class Ikev2Fmt : EndpointFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;
        var item = ResolveUserPassLink(str, EConfigType.IKEv2, 500, out _, out var query);
        if (item == null)
        {
            return null;
        }
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            IkePsk = FirstQueryValue(query, "psk", "pre_shared_key").NullIfEmpty(),
            IkeLocalId = GetQueryDecoded(query, "local_id").NullIfEmpty(),
            IkeRemoteId = GetQueryDecoded(query, "remote_id").NullIfEmpty(),
            IkeCa = DecodeMaterial(GetQueryDecoded(query, "ca")),
            IkeClientCert = DecodeMaterial(GetQueryDecoded(query, "cert")),
            IkeClientKey = DecodeMaterial(GetQueryDecoded(query, "key")),
            IkeTransport = NormalizeTransport(GetQueryDecoded(query, "transport")),
        });
        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var extra = item.GetProtocolExtra();
        var dicQuery = new Dictionary<string, string>();
        AddQuery(dicQuery, "psk", extra.IkePsk);
        AddQuery(dicQuery, "local_id", extra.IkeLocalId);
        AddQuery(dicQuery, "remote_id", extra.IkeRemoteId);
        AddQuery(dicQuery, "transport", NormalizeTransport(extra.IkeTransport));
        AddMaterialQuery(dicQuery, "ca", extra.IkeCa);
        AddMaterialQuery(dicQuery, "cert", extra.IkeClientCert);
        AddMaterialQuery(dicQuery, "key", extra.IkeClientKey);
        return BuildUserPassUri(EConfigType.IKEv2, item, string.Empty, dicQuery);
    }

    public static string? NormalizeTransport(string? value)
    {
        var transport = value?.TrimEx().ToLowerInvariant();
        return transport.IsNotEmpty() && Global.Ikev2Transports.Contains(transport)
            ? transport : null;
    }
}

/// <summary>
/// SSTP share links, in the form the Hiddify core's link parser
/// reads:
/// sstp://user:pass@server:port?sni=name&amp;insecure=1&amp;auth=mschapv2,mschap
/// &amp;mppe=1&amp;host=name&amp;identity=name#name
/// The port is 443 when left out. This client adds a path and
/// ca/cert/key (base64url PEM) parameters; the certificates serve
/// EAP-TLS authentication.
/// </summary>
public class SstpFmt : EndpointFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;
        var item = ResolveUserPassLink(str, EConfigType.SSTP, 443, out var url, out var query);
        if (item == null || url == null)
        {
            return null;
        }
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            SstpAuthMethods = NormalizeAuthMethods(FirstQueryValue(query, "auth", "auth_methods")),
            SstpMppe = GetQueryBool(query, "mppe") == true ? true : null,
            SstpHost = GetQueryDecoded(query, "host").NullIfEmpty(),
            SstpPath = PathOf(url).NullIfEmpty(),
            SstpIdentity = GetQueryDecoded(query, "identity").NullIfEmpty(),
            SstpCa = DecodeMaterial(GetQueryDecoded(query, "ca")),
            SstpClientCert = DecodeMaterial(GetQueryDecoded(query, "cert")),
            SstpClientKey = DecodeMaterial(GetQueryDecoded(query, "key")),
        });
        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var extra = item.GetProtocolExtra();
        var dicQuery = new Dictionary<string, string>();
        AddTlsQuery(dicQuery, item);
        AddQuery(dicQuery, "auth", NormalizeAuthMethods(extra.SstpAuthMethods));
        AddBoolQuery(dicQuery, "mppe", extra.SstpMppe);
        AddQuery(dicQuery, "host", extra.SstpHost);
        AddQuery(dicQuery, "identity", extra.SstpIdentity);
        AddMaterialQuery(dicQuery, "ca", extra.SstpCa);
        AddMaterialQuery(dicQuery, "cert", extra.SstpClientCert);
        AddMaterialQuery(dicQuery, "key", extra.SstpClientKey);
        return BuildUserPassUri(EConfigType.SSTP, item, EncodePath(extra.SstpPath), dicQuery);
    }

    public static string? NormalizeAuthMethods(string? value)
    {
        if (value.IsNullOrEmpty())
        {
            return null;
        }
        var methods = value.Split(',')
            .Select(method => method.TrimEx().ToLowerInvariant())
            .Where(method => Global.SstpAuthMethods.Contains(method))
            .Distinct()
            .ToList();
        return methods.Count > 0 ? string.Join(",", methods) : null;
    }
}

/// <summary>
/// Tailscale share links. There is no standard form, so this client
/// reads and writes:
/// tailscale://&lt;auth-key&gt;@?control_url=https://…&amp;hostname=name
/// &amp;exit_node=name&amp;accept_routes=1&amp;ephemeral=1#name
/// The auth key may also ride in an auth_key parameter, and the
/// hostname as the link host. Without an auth key the core can only
/// reuse a login state it already has; the interactive browser
/// login is not part of a profile. The state directory is generated
/// per profile at config time and never stored in the profile.
/// </summary>
public class TailscaleFmt : EndpointFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;
        var url = ServerlessFmt.TryUriAllowEmptyHost(str);
        if (url == null)
        {
            return null;
        }
        var query = Utils.ParseQueryString(url.Query);
        var host = ServerlessFmt.HostOf(url);
        var item = new ProfileItem
        {
            ConfigType = EConfigType.Tailscale,
            Address = string.Empty,
            Port = 0,
            Remarks = ServerlessFmt.RemarksOf(url),
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            TsAuthKey = Utils.UrlDecode(url.UserInfo).NullIfEmpty()
                ?? GetQueryDecoded(query, "auth_key").NullIfEmpty(),
            TsControlUrl = GetQueryDecoded(query, "control_url").NullIfEmpty(),
            TsHostname = GetQueryDecoded(query, "hostname").NullIfEmpty() ?? host.NullIfEmpty(),
            TsExitNode = GetQueryDecoded(query, "exit_node").NullIfEmpty(),
            TsExitNodeAllowLan = GetQueryBool(query, "exit_node_allow_lan") == true ? true : null,
            TsAcceptRoutes = GetQueryBool(query, "accept_routes") == true ? true : null,
            TsEphemeral = GetQueryBool(query, "ephemeral") == true ? true : null,
            TsAdvertiseRoutes = GetQueryDecoded(query, "advertise_routes").NullIfEmpty(),
            TsAdvertiseTags = GetQueryDecoded(query, "advertise_tags").NullIfEmpty(),
            TsAdvertiseExitNode = GetQueryBool(query, "advertise_exit_node") == true ? true : null,
        });
        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var extra = item.GetProtocolExtra();
        var dicQuery = new Dictionary<string, string>();
        AddQuery(dicQuery, "control_url", extra.TsControlUrl);
        AddQuery(dicQuery, "hostname", extra.TsHostname);
        AddQuery(dicQuery, "exit_node", extra.TsExitNode);
        AddBoolQuery(dicQuery, "exit_node_allow_lan", extra.TsExitNodeAllowLan);
        AddBoolQuery(dicQuery, "accept_routes", extra.TsAcceptRoutes);
        AddBoolQuery(dicQuery, "ephemeral", extra.TsEphemeral);
        AddQuery(dicQuery, "advertise_routes", extra.TsAdvertiseRoutes);
        AddQuery(dicQuery, "advertise_tags", extra.TsAdvertiseTags);
        AddBoolQuery(dicQuery, "advertise_exit_node", extra.TsAdvertiseExitNode);
        var authority = extra.TsAuthKey.IsNotEmpty()
            ? $"{Utils.UrlEncode(extra.TsAuthKey)}@"
            : string.Empty;
        return ServerlessFmt.BuildUri(EConfigType.Tailscale, authority, dicQuery, item);
    }
}
