namespace ServiceLib.Handler.Fmt;

/// <summary>
/// ShadowTLS share links. There is no standard link format for ShadowTLS, so
/// this client reads and writes:
/// shadowtls://&lt;shadowtls-password&gt;@host:port?version=3&amp;sni=example.com
///     &amp;inner-method=2022-blake3-aes-128-gcm&amp;inner-password=&lt;inner-password&gt;#name
/// The inner parameters describe the Shadowsocks outbound that runs over the
/// ShadowTLS connection; both layers are required for a working profile.
/// On import, method/ss-method and ss-password are accepted as aliases for
/// the inner parameters, and an inner=&lt;ss:// link&gt; parameter is read for
/// the inner method and password.
/// </summary>
public class ShadowTlsFmt : BaseFmt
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
            ConfigType = EConfigType.ShadowTLS,
            Remarks = parsedUrl.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Address = parsedUrl.IdnHost,
            Port = parsedUrl.Port > 0 ? parsedUrl.Port : 443,
            StreamSecurity = Global.StreamSecurity,
            // The ShadowTLS password is the whole userinfo.
            Password = Utils.UrlDecode(parsedUrl.UserInfo),
        };

        var query = Utils.ParseQueryString(parsedUrl.Query);
        item.Sni = GetQueryValue(query, "sni");
        item.Fingerprint = FirstQueryValue(query, "fp", "fingerprint");
        if (GetQueryBool(query, "allow-insecure", "allow_insecure", "insecure") == true)
        {
            item.AllowInsecure = Global.StringTrue;
        }
        // Links without a version use version 3, the current protocol
        // version. An unsupported version is kept as-is so adding the
        // profile fails validation instead of silently changing it.
        var version = int.TryParse(GetQueryValue(query, "version"), out var parsedVersion)
            ? parsedVersion
            : 3;

        var innerMethod = FirstQueryValue(query, "inner-method", "inner_method", "ss-method", "method");
        var innerPassword = FirstQueryValue(query, "inner-password", "inner_password", "ss-password", "ss_password");
        var innerLink = GetQueryValue(query, "inner");
        if (innerLink.IsNotEmpty()
            && ShadowsocksFmt.Resolve(innerLink, out _) is { } innerItem)
        {
            if (innerMethod.IsNullOrEmpty())
            {
                innerMethod = innerItem.GetProtocolExtra().SsMethod ?? string.Empty;
            }
            if (innerPassword.IsNullOrEmpty())
            {
                innerPassword = innerItem.Password;
            }
        }

        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            ShadowTlsVersion = version,
            ShadowTlsInnerMethod = innerMethod.NullIfEmpty() ?? Global.ShadowTlsDefaultInnerMethod,
            ShadowTlsInnerPassword = innerPassword.NullIfEmpty(),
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
            { "version", (protocolExtra.ShadowTlsVersion ?? 3).ToString() },
        };
        AddQuery(dicQuery, "sni", item.Sni);
        AddQuery(dicQuery, "fp", item.Fingerprint);
        if (item.GetAllowInsecure())
        {
            dicQuery.Add("allow-insecure", "1");
        }
        AddQuery(dicQuery, "inner-method",
            protocolExtra.ShadowTlsInnerMethod.NullIfEmpty() ?? Global.ShadowTlsDefaultInnerMethod);
        AddQuery(dicQuery, "inner-password", protocolExtra.ShadowTlsInnerPassword);

        return ToUriEncodedUserInfo(EConfigType.ShadowTLS, item.Address, item.Port,
            Utils.UrlEncode(item.Password), dicQuery, GetRemark(item));
    }
}
