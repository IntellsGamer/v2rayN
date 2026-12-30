namespace ServiceLib.Handler.Fmt;

public class ShadowQuicFmt : BaseFmt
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
            ConfigType = EConfigType.ShadowQUIC,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = parsedUrl.IdnHost,
            Port = parsedUrl.Port,
        };
        ParseUserInfo(parsedUrl, item);

        var query = Utils.ParseQueryString(parsedUrl.Query);
        // The SNI becomes the outbound server_name; there is no TLS object.
        item.Sni = GetQueryValue(query, "sni");
        item.Alpn = GetQueryValue(query, "alpn");
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            CongestionControl = FirstQueryValue(query, "congestion-control", "congestion_control").NullIfEmpty(),
        });

        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var dicQuery = new Dictionary<string, string>();
        AddQuery(dicQuery, "sni", item.Sni);
        AddQuery(dicQuery, "alpn", item.Alpn);
        AddQuery(dicQuery, "congestion-control", item.GetProtocolExtra().CongestionControl);

        return ToUriEncodedUserInfo(EConfigType.ShadowQUIC, item.Address, item.Port,
            BuildUserInfo(item), dicQuery, GetRemark(item));
    }
}
