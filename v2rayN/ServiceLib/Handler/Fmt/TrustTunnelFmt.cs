namespace ServiceLib.Handler.Fmt;

public class TrustTunnelFmt : BaseFmt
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
            ConfigType = EConfigType.TrustTunnel,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = parsedUrl.IdnHost,
            Port = parsedUrl.Port,
            StreamSecurity = Global.StreamSecurity,
        };
        ParseUserInfo(parsedUrl, item);

        var query = Utils.ParseQueryString(parsedUrl.Query);
        item.Sni = GetQueryValue(query, "sni");
        item.Alpn = GetQueryValue(query, "alpn");
        if (GetQueryBool(query, "insecure", "allow-insecure", "allow_insecure") == true)
        {
            item.AllowInsecure = Global.StringTrue;
        }
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            TrustTunnelQuic = GetQueryBool(query, "quic"),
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
        var protocolExtra = item.GetProtocolExtra();
        var dicQuery = new Dictionary<string, string>();
        AddQuery(dicQuery, "sni", item.Sni);
        AddQuery(dicQuery, "alpn", item.Alpn);
        if (protocolExtra.TrustTunnelQuic != null)
        {
            dicQuery.Add("quic", protocolExtra.TrustTunnelQuic == true ? "1" : "0");
        }
        AddQuery(dicQuery, "congestion-control", protocolExtra.CongestionControl);
        if (item.GetAllowInsecure())
        {
            dicQuery.Add("insecure", "1");
        }

        return ToUriEncodedUserInfo(EConfigType.TrustTunnel, item.Address, item.Port,
            BuildUserInfo(item), dicQuery, GetRemark(item));
    }
}
