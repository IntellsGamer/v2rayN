namespace ServiceLib.Handler.Fmt;

/// <summary>
/// AmneziaWG share links. The form this client writes mirrors its
/// WireGuard link, with the obfuscation values added:
/// awg://&lt;private-key&gt;@host:port?publickey=…&amp;presharedkey=…&amp;address=10.8.0.2/32
/// &amp;allowedips=0.0.0.0/0,::/0&amp;mtu=1280&amp;jc=4&amp;jmin=40&amp;jmax=70&amp;s1=15&amp;s2=18
/// &amp;h1=…&amp;h2=…&amp;h3=…&amp;h4=…#name
/// On import the snake_case spellings other clients write
/// (private_key, public_key, local_address, preshared_key) are read
/// too, as is a whole wg-quick style .conf carried base64-encoded in
/// an amneziawg:// (or awg://) link, and the same .conf text pasted
/// directly when it carries AmneziaWG values.
/// </summary>
public class AmneziaWgFmt : EndpointFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var payload = LinkPayload(str);
        if (payload.IsNotEmpty())
        {
            var conf = Utils.Base64Decode(payload);
            if (conf.Contains("[Interface]", StringComparison.OrdinalIgnoreCase))
            {
                var fromConf = ResolveConfig(conf);
                if (fromConf is { Count: > 0 })
                {
                    var name = FragmentOf(str);
                    if (name.IsNotEmpty())
                    {
                        fromConf[0].Remarks = name;
                    }
                    return fromConf[0];
                }
                return null;
            }
        }

        var url = Utils.TryUri(str);
        if (url == null || url.IdnHost.IsNullOrEmpty())
        {
            return null;
        }
        var query = Utils.ParseQueryString(url.Query);
        var item = new ProfileItem
        {
            ConfigType = EConfigType.AmneziaWG,
            Address = url.IdnHost,
            Port = url.Port > 0 ? url.Port : 51820,
            Remarks = url.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Password = Utils.UrlDecode(url.UserInfo),
        };
        if (item.Password.IsNullOrEmpty())
        {
            item.Password = FirstQueryValue(query, "privatekey", "private_key");
        }
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            WgPublicKey = FirstQueryValue(query, "publickey", "public_key").NullIfEmpty(),
            WgPresharedKey = FirstQueryValue(query, "presharedkey", "preshared_key").NullIfEmpty(),
            WgReserved = GetQueryDecoded(query, "reserved").NullIfEmpty(),
            WgInterfaceAddress = FirstQueryValue(query, "address", "local_address", "ip").NullIfEmpty(),
            WgMtu = QueryInt(query, "mtu"),
            WgDns = GetQueryDecoded(query, "dns").NullIfEmpty(),
            AwgJc = QueryInt(query, "jc"),
            AwgJmin = QueryInt(query, "jmin"),
            AwgJmax = QueryInt(query, "jmax"),
            AwgS1 = QueryInt(query, "s1"),
            AwgS2 = QueryInt(query, "s2"),
            AwgS3 = QueryInt(query, "s3"),
            AwgS4 = QueryInt(query, "s4"),
            AwgH1 = GetQueryDecoded(query, "h1").NullIfEmpty(),
            AwgH2 = GetQueryDecoded(query, "h2").NullIfEmpty(),
            AwgH3 = GetQueryDecoded(query, "h3").NullIfEmpty(),
            AwgH4 = GetQueryDecoded(query, "h4").NullIfEmpty(),
            AwgI1 = GetQueryDecoded(query, "i1").NullIfEmpty(),
            AwgI2 = GetQueryDecoded(query, "i2").NullIfEmpty(),
            AwgI3 = GetQueryDecoded(query, "i3").NullIfEmpty(),
            AwgI4 = GetQueryDecoded(query, "i4").NullIfEmpty(),
            AwgI5 = GetQueryDecoded(query, "i5").NullIfEmpty(),
            AwgAllowedIps = FirstQueryValue(query, "allowedips", "allowed_ips").NullIfEmpty(),
            AwgKeepalive = QueryInt(query, "keepalive", "persistentkeepalive"),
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
        AddQuery(dicQuery, "publickey", extra.WgPublicKey);
        AddQuery(dicQuery, "presharedkey", extra.WgPresharedKey);
        AddQuery(dicQuery, "address", extra.WgInterfaceAddress);
        AddQuery(dicQuery, "allowedips", extra.AwgAllowedIps);
        AddQuery(dicQuery, "reserved", extra.WgReserved);
        if (extra.WgMtu > 0)
        {
            dicQuery["mtu"] = extra.WgMtu.Value.ToString();
        }
        AddQuery(dicQuery, "dns", extra.WgDns);
        if (extra.AwgKeepalive > 0)
        {
            dicQuery["keepalive"] = extra.AwgKeepalive.Value.ToString();
        }
        AddIntQuery(dicQuery, "jc", extra.AwgJc);
        AddIntQuery(dicQuery, "jmin", extra.AwgJmin);
        AddIntQuery(dicQuery, "jmax", extra.AwgJmax);
        AddIntQuery(dicQuery, "s1", extra.AwgS1);
        AddIntQuery(dicQuery, "s2", extra.AwgS2);
        AddIntQuery(dicQuery, "s3", extra.AwgS3);
        AddIntQuery(dicQuery, "s4", extra.AwgS4);
        AddQuery(dicQuery, "h1", extra.AwgH1);
        AddQuery(dicQuery, "h2", extra.AwgH2);
        AddQuery(dicQuery, "h3", extra.AwgH3);
        AddQuery(dicQuery, "h4", extra.AwgH4);
        AddQuery(dicQuery, "i1", extra.AwgI1);
        AddQuery(dicQuery, "i2", extra.AwgI2);
        AddQuery(dicQuery, "i3", extra.AwgI3);
        AddQuery(dicQuery, "i4", extra.AwgI4);
        AddQuery(dicQuery, "i5", extra.AwgI5);
        var authority = $"{Utils.UrlEncode(item.Password ?? string.Empty)}@{GetIpv6(item.Address)}:{item.Port}";
        return ServerlessFmt.BuildUri(EConfigType.AmneziaWG, authority, dicQuery, item);
    }

    /// <summary>
    /// A wg-quick style .conf with AmneziaWG values in [Interface]
    /// (Jc, Jmin, Jmax, S1-S4, H1-H4, I1-I5), one profile per peer.
    /// </summary>
    public static List<ProfileItem>? ResolveConfig(string strData)
    {
        var interfaceDic = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var peerDicList = new List<Dictionary<string, string>>();
        var currentDicRef = interfaceDic;
        foreach (var rawLine in strData.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.IsNullOrEmpty() || line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }
            if (line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase))
            {
                currentDicRef = interfaceDic;
                continue;
            }
            if (line.Equals("[Peer]", StringComparison.OrdinalIgnoreCase))
            {
                var peerDic = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                peerDicList.Add(peerDic);
                currentDicRef = peerDic;
                continue;
            }
            if (line.StartsWith('['))
            {
                continue;
            }
            var idx = line.IndexOf('=');
            if (idx <= 0)
            {
                continue;
            }
            var key = line[..idx].Trim();
            var value = line[(idx + 1)..].Trim();
            if (key is "Address" or "DNS"
                && currentDicRef.TryGetValue(key, out var previous) && previous.IsNotEmpty())
            {
                value = $"{previous}, {value}";
            }
            currentDicRef[key] = value;
        }

        if (!interfaceDic.TryGetValue("PrivateKey", out var privateKey) || privateKey.IsNullOrEmpty())
        {
            return null;
        }

        string? Get(string key) =>
            interfaceDic.TryGetValue(key, out var value) ? value.NullIfEmpty() : null;
        int? GetInt(string key) =>
            int.TryParse(Get(key), out var number) && number > 0 ? number : null;

        var resultList = new List<ProfileItem>();
        foreach (var peerDic in peerDicList)
        {
            if (!peerDic.TryGetValue("Endpoint", out var endpoint) || endpoint.IsNullOrEmpty()
                || !TryParseEndpoint(endpoint, out var peerAddress, out var peerPort))
            {
                continue;
            }
            string? PeerGet(string key) =>
                peerDic.TryGetValue(key, out var value) ? value.NullIfEmpty() : null;

            var item = new ProfileItem
            {
                Remarks = $"{nameof(EConfigType.AmneziaWG)} Peer {resultList.Count + 1}",
                ConfigType = EConfigType.AmneziaWG,
                Address = peerAddress,
                Port = peerPort,
                Password = privateKey,
            };
            item.SetProtocolExtra(new ProtocolExtraItem
            {
                WgPublicKey = PeerGet("PublicKey"),
                WgPresharedKey = PeerGet("PresharedKey"),
                WgInterfaceAddress = Get("Address"),
                WgReserved = PeerGet("Reserved"),
                WgMtu = GetInt("MTU"),
                WgDns = Get("DNS"),
                AwgJc = GetInt("Jc"),
                AwgJmin = GetInt("Jmin"),
                AwgJmax = GetInt("Jmax"),
                AwgS1 = GetInt("S1"),
                AwgS2 = GetInt("S2"),
                AwgS3 = GetInt("S3"),
                AwgS4 = GetInt("S4"),
                AwgH1 = Get("H1"),
                AwgH2 = Get("H2"),
                AwgH3 = Get("H3"),
                AwgH4 = Get("H4"),
                AwgI1 = Get("I1"),
                AwgI2 = Get("I2"),
                AwgI3 = Get("I3"),
                AwgI4 = Get("I4"),
                AwgI5 = Get("I5"),
                AwgAllowedIps = PeerGet("AllowedIPs"),
                AwgKeepalive = int.TryParse(PeerGet("PersistentKeepalive"), out var keepalive)
                    && keepalive > 0 ? keepalive : null,
            });
            resultList.Add(item);
        }
        return resultList;
    }

    /// <summary>
    /// Whether a pasted .conf carries AmneziaWG values, so it imports
    /// as AmneziaWG instead of plain WireGuard.
    /// </summary>
    public static bool HasAmneziaValues(string strData)
    {
        foreach (var rawLine in strData.Split('\n'))
        {
            var line = rawLine.Trim();
            var idx = line.IndexOf('=');
            if (idx <= 0)
            {
                continue;
            }
            var key = line[..idx].Trim();
            if (key.Equals("Jc", StringComparison.OrdinalIgnoreCase)
                || key.Equals("Jmin", StringComparison.OrdinalIgnoreCase)
                || key.Equals("Jmax", StringComparison.OrdinalIgnoreCase)
                || key.Equals("S1", StringComparison.OrdinalIgnoreCase)
                || key.Equals("S2", StringComparison.OrdinalIgnoreCase)
                || key.Equals("H1", StringComparison.OrdinalIgnoreCase)
                || key.Equals("I1", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static void AddIntQuery(Dictionary<string, string> dicQuery, string key, int? value)
    {
        if (value > 0)
        {
            dicQuery[key] = value.Value.ToString();
        }
    }

    private static string LinkPayload(string str)
    {
        var schemeEnd = str.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return string.Empty;
        }
        var rest = str[(schemeEnd + 3)..];
        var hash = rest.IndexOf('#');
        if (hash >= 0)
        {
            rest = rest[..hash];
        }
        // A URL-form link has an authority and query; a config-file
        // link is one base64 block with neither '@' nor '?'.
        return rest.Contains('@') || rest.Contains('?') ? string.Empty : rest.Trim();
    }

    private static string FragmentOf(string str)
    {
        var hash = str.IndexOf('#');
        return hash >= 0 ? Utils.UrlDecode(str[(hash + 1)..]) : string.Empty;
    }

    private static bool TryParseEndpoint(string endpoint, out string address, out int port)
    {
        address = string.Empty;
        port = 51820;
        var trimmed = endpoint.Trim();
        if (trimmed.StartsWith('['))
        {
            var close = trimmed.IndexOf(']');
            if (close <= 1)
            {
                return false;
            }
            address = trimmed[1..close];
            var rest = trimmed[(close + 1)..];
            if (rest.StartsWith(':') && int.TryParse(rest[1..], out var ipv6Port)
                && ipv6Port is > 0 and <= 65535)
            {
                port = ipv6Port;
            }
            return address.IsNotEmpty();
        }
        var split = trimmed.LastIndexOf(':');
        if (split > 0 && int.TryParse(trimmed[(split + 1)..], out var parsed)
            && parsed is > 0 and <= 65535)
        {
            address = trimmed[..split];
            port = parsed;
            return address.IsNotEmpty();
        }
        address = trimmed;
        return address.IsNotEmpty();
    }
}
