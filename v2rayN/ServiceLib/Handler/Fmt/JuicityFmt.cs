namespace ServiceLib.Handler.Fmt;

public class JuicityFmt : BaseFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var parsedUrl = Utils.TryUri(str);
        if (parsedUrl == null)
        {
            return null;
        }

        ProfileItem item = new()
        {
            ConfigType = EConfigType.Juicity,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = parsedUrl.IdnHost,
            Port = parsedUrl.Port,
            StreamSecurity = Global.StreamSecurity,
        };
        // The username is the UUID.
        ParseUserInfo(parsedUrl, item);

        var query = Utils.ParseQueryString(parsedUrl.Query);
        item.Sni = GetQueryValue(query, "sni");
        var alpn = GetQueryValue(query, "alpn");
        item.Alpn = alpn.IsNotEmpty() ? alpn : "h3";
        if (GetQueryBool(query, "allow-insecure", "allow_insecure", "insecure") == true)
        {
            item.AllowInsecure = Global.StringTrue;
        }
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            CongestionControl = FirstQueryValue(query, "congestion-control", "congestion_control").NullIfEmpty(),
            JuicityPinnedCertSha = FirstQueryValue(query, "pinned-certchain-sha256", "pinned_certchain_sha256").NullIfEmpty(),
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
        AddQuery(dicQuery, "sni", item.Sni);
        // h3 is the default on import, so only a different ALPN is written out.
        if (item.Alpn.IsNotEmpty() && item.Alpn != "h3")
        {
            AddQuery(dicQuery, "alpn", item.Alpn);
        }
        AddQuery(dicQuery, "congestion-control", protocolExtra.CongestionControl);
        if (item.GetAllowInsecure())
        {
            dicQuery.Add("allow-insecure", "1");
        }
        AddQuery(dicQuery, "pinned-certchain-sha256", protocolExtra.JuicityPinnedCertSha);

        return ToUriEncodedUserInfo(EConfigType.Juicity, item.Address, item.Port,
            BuildUserInfo(item), dicQuery, GetRemark(item));
    }
}
