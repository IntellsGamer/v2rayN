namespace ServiceLib.Handler.Fmt;

public class SnellFmt : BaseFmt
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
            ConfigType = EConfigType.Snell,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = parsedUrl.IdnHost,
            Port = parsedUrl.Port,
            // The pre-shared key is the whole userinfo.
            Password = Utils.UrlDecode(parsedUrl.UserInfo),
        };

        var query = Utils.ParseQueryString(parsedUrl.Query);
        item.Sni = GetQueryValue(query, "sni");
        // Links without a version use the classic protocol version 4;
        // version 6 links carry version=6 explicitly. An unsupported
        // version is kept as-is so adding the profile fails validation
        // instead of silently changing the protocol version.
        var version = int.TryParse(GetQueryValue(query, "version"), out var parsedVersion)
            ? parsedVersion
            : 4;
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            SnellVersion = version,
            SnellObfsMode = FirstQueryValue(query, "obfs", "obfs_mode").NullIfEmpty(),
            SnellObfsHost = FirstQueryValue(query, "obfs-host", "obfs_host").NullIfEmpty(),
            SnellUserKey = FirstQueryValue(query, "userkey", "user-key").NullIfEmpty(),
            SnellReuse = GetQueryBool(query, "reuse"),
            SnellMode = GetQueryValue(query, "mode").NullIfEmpty(),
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
            { "version", (protocolExtra.SnellVersion ?? 4).ToString() },
        };
        AddQuery(dicQuery, "obfs", protocolExtra.SnellObfsMode);
        AddQuery(dicQuery, "obfs-host", protocolExtra.SnellObfsHost);
        AddQuery(dicQuery, "userkey", protocolExtra.SnellUserKey);
        if (protocolExtra.SnellReuse != null)
        {
            dicQuery.Add("reuse", protocolExtra.SnellReuse == true ? "1" : "0");
        }
        AddQuery(dicQuery, "mode", protocolExtra.SnellMode);
        AddQuery(dicQuery, "sni", item.Sni);

        return ToUriEncodedUserInfo(EConfigType.Snell, item.Address, item.Port,
            Utils.UrlEncode(item.Password), dicQuery, GetRemark(item));
    }
}
