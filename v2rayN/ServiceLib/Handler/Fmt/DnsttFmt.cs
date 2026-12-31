namespace ServiceLib.Handler.Fmt;

/// <summary>
/// DNSTT share links:
/// dnstt://t.example.com?pubkey=&lt;hex&gt;&amp;resolver=8.8.8.8,1.1.1.1#name
/// The host is the tunnel domain, pubkey the server Noise public key in
/// hex, and resolver (also read as resolvers) the comma-joined resolver
/// list; "auto" or a missing list turns on resolver discovery. The key may
/// also sit in the userinfo (dnstt://&lt;pubkey&gt;@t.example.com?...).
/// Optional parameters: record-type, utls, mtu, rps, dnstt-compat=1,
/// smart_pool=0 and socks-user/socks-password for the SOCKS service the
/// server forwards to. The dnst:// form of the dnst URL spec is read by
/// <see cref="DnstFmt" />.
/// </summary>
public class DnsttFmt : DnsTunnelFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var parsedUrl = Utils.TryUri(str);
        if (parsedUrl == null)
        {
            return null;
        }

        var query = Utils.ParseQueryString(parsedUrl.Query);
        ProfileItem item = new()
        {
            ConfigType = EConfigType.DNSTT,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = FirstQueryValue(query, "domain").NullIfEmpty() ?? parsedUrl.IdnHost,
            Port = Global.DnsTunnelPort,
            Username = FirstQueryValue(query, "socks-user", "socks_user", "user"),
            // The server public key; the userinfo form carries it there.
            Password = FirstQueryValue(query, "pubkey", "pk", "public_key", "public-key")
                .NullIfEmpty() ?? Utils.UrlDecode(parsedUrl.UserInfo),
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            DnsResolvers = NormalizeList(FirstQueryValue(query, "resolver", "resolvers")) ?? "auto",
            DnsSmartPool = SmartPoolFromQuery(query),
            DnsSocksPassword = FirstQueryValue(query, "socks-password", "socks_password").NullIfEmpty(),
            DnsttRecordType = FirstQueryValue(query, "record-type", "record_type").NullIfEmpty()
                ?.ToLowerInvariant(),
            DnsttUtls = GetQueryValue(query, "utls").NullIfEmpty(),
            DnsttMtu = int.TryParse(GetQueryValue(query, "mtu"), out var mtu) && mtu > 0 ? mtu : null,
            DnsttRps = double.TryParse(GetQueryValue(query, "rps"),
                System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out var rps) && rps > 0 ? rps : null,
            DnsttCompat = GetQueryBool(query, "dnstt-compat", "dnstt_compat", "compat") == true
                ? true : null,
        });

        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var protocolExtra = item.GetProtocolExtra();
        var dicQuery = new Dictionary<string, string>();
        AddQuery(dicQuery, "pubkey", item.Password);
        AddListQuery(dicQuery, "resolver", protocolExtra.DnsResolvers);
        AddQuery(dicQuery, "record-type", protocolExtra.DnsttRecordType);
        AddQuery(dicQuery, "utls", protocolExtra.DnsttUtls);
        if (protocolExtra.DnsttMtu > 0)
        {
            dicQuery["mtu"] = protocolExtra.DnsttMtu.Value.ToString();
        }
        if (protocolExtra.DnsttRps > 0)
        {
            dicQuery["rps"] = protocolExtra.DnsttRps.Value.ToString(
                System.Globalization.CultureInfo.InvariantCulture);
        }
        if (protocolExtra.DnsttCompat == true)
        {
            dicQuery["dnstt-compat"] = "1";
        }
        AddSmartPoolQuery(dicQuery, protocolExtra.DnsSmartPool);
        AddQuery(dicQuery, "socks-user", item.Username);
        AddQuery(dicQuery, "socks-password", protocolExtra.DnsSocksPassword);

        return BuildUri(EConfigType.DNSTT, item.Address, dicQuery, item);
    }
}
