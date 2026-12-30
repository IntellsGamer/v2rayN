namespace ServiceLib.Handler.Fmt;

public class MieruFmt : BaseFmt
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
            ConfigType = EConfigType.Mieru,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = parsedUrl.IdnHost,
            Port = parsedUrl.Port,
        };
        ParseUserInfo(parsedUrl, item);

        var query = Utils.ParseQueryString(parsedUrl.Query);
        // Standard mierus links carry the port in the query and may omit it
        // from the authority; the query value wins when both are present.
        if (int.TryParse(GetQueryValue(query, "port"), out var queryPort) && queryPort > 0)
        {
            item.Port = queryPort;
        }
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            MieruProtocol = GetQueryValue(query, "protocol").NullIfEmpty(),
            MieruPortRange = FirstQueryValue(query, "port-range", "port_range", "portRange").NullIfEmpty(),
            MieruMultiplexing = GetQueryValue(query, "multiplexing").NullIfEmpty(),
            MieruHandshakeMode = FirstQueryValue(query, "handshake-mode", "handshake_mode").NullIfEmpty(),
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
        var dicQuery = new Dictionary<string, string>
        {
            { "port", item.Port.ToString() },
        };
        AddQuery(dicQuery, "protocol", protocolExtra.MieruProtocol);
        AddQuery(dicQuery, "multiplexing", protocolExtra.MieruMultiplexing);
        AddQuery(dicQuery, "handshake-mode", protocolExtra.MieruHandshakeMode);
        AddQuery(dicQuery, "port-range", protocolExtra.MieruPortRange);

        return ToUriEncodedUserInfo(EConfigType.Mieru, item.Address, item.Port,
            BuildUserInfo(item), dicQuery, GetRemark(item));
    }
}
