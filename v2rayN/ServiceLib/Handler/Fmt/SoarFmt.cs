namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Soar share links:
/// soar://t.example.com?pk=&lt;public key&gt;&amp;resolvers=8.8.8.8,1.1.1.1#name
/// The host is the tunnel zone and pk the server Ed25519 public key
/// (base64url in the link; the core also reads standard base64 and hex).
/// The key may also sit in the userinfo (soar://&lt;key&gt;@t.example.com?...).
/// A missing resolver list, or "auto", turns on resolver discovery;
/// country= in a link asks for discovery too. Optional parameters: tcp
/// (auto/on/only/off) and smart_pool=0. The WhiteDNS profile form,
/// soar://&lt;base64url JSON&gt; with domain, public_key, resolvers and
/// soarSettings, is read on import.
/// </summary>
public class SoarFmt : DnsTunnelFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        if (TryResolveBase64Json(str, Global.ProtocolShares[EConfigType.Soar],
                out var jsonRemarks) is { } json)
        {
            return ResolveJson(json, jsonRemarks);
        }

        var parsedUrl = Utils.TryUri(str);
        if (parsedUrl == null)
        {
            return null;
        }

        var query = Utils.ParseQueryString(parsedUrl.Query);
        var resolvers = NormalizeList(FirstQueryValue(query, "resolvers", "resolver"));
        if (resolvers == null
            || GetQueryBool(query, "discovery") == true
            || GetQueryValue(query, "country").IsNotEmpty())
        {
            resolvers = resolvers == null || resolvers == "auto"
                ? "auto"
                : NormalizeList(resolvers + ",auto");
        }
        ProfileItem item = new()
        {
            ConfigType = EConfigType.Soar,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = FirstQueryValue(query, "domain").NullIfEmpty() ?? parsedUrl.IdnHost,
            Port = Global.DnsTunnelPort,
            Password = FirstQueryValue(query, "pk", "public_key", "public-key", "pubkey")
                .NullIfEmpty() ?? Utils.UrlDecode(parsedUrl.UserInfo),
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            DnsResolvers = resolvers,
            DnsSmartPool = SmartPoolFromQuery(query),
            SoarTcp = GetQueryValue(query, "tcp").NullIfEmpty()?.ToLowerInvariant(),
        });

        return item;
    }

    private static ProfileItem ResolveJson(JsonObject json, string remarks)
    {
        var resolvers = JsonList(json, "resolvers", "resolver");
        var discovery = JsonValue(json, "discovery");
        var country = JsonValue(json, "country");
        if (resolvers == null || discovery is "true" or "1" || country.IsNotEmpty())
        {
            resolvers = resolvers == null || resolvers == "auto"
                ? "auto"
                : NormalizeList(resolvers + ",auto");
        }
        var tcp = JsonValue(json, "tcp", "transport").ToLowerInvariant();
        ProfileItem item = new()
        {
            ConfigType = EConfigType.Soar,
            Remarks = remarks.NullIfEmpty()
                ?? JsonValue(json, "name", "remarks", "tag"),
            Address = JsonValue(json, "domain", "zone"),
            Port = Global.DnsTunnelPort,
            Password = JsonValue(json, "public_key", "publicKey", "pk", "pubkey"),
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            DnsResolvers = resolvers,
            SoarTcp = Global.SoarTcpModes.Contains(tcp) ? tcp : null,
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
        // The key is written in base64url, the form links carry; a key the
        // user pasted in standard base64 is converted, which the core
        // reads the same.
        AddQuery(dicQuery, "pk", item.Password?.Replace('+', '-').Replace('/', '_'));
        AddListQuery(dicQuery, "resolvers", protocolExtra.DnsResolvers);
        AddQuery(dicQuery, "tcp", protocolExtra.SoarTcp);
        AddSmartPoolQuery(dicQuery, protocolExtra.DnsSmartPool);

        return BuildUri(EConfigType.Soar, item.Address, dicQuery, item);
    }
}
