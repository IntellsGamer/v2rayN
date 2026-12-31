namespace ServiceLib.Handler.Fmt;

/// <summary>
/// ShadowsocksR share links, in the standard form:
/// ssr://base64url(host:port:protocol:method:obfs:base64url(password)
///     /?obfsparam=base64url&amp;protoparam=base64url&amp;remarks=base64url&amp;group=base64url)
/// The group parameter is read but not stored; the profile model has no
/// field for it.
/// </summary>
public class ShadowsocksRFmt : BaseFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var payload = str[Global.ProtocolShares[EConfigType.ShadowsocksR].Length..].TrimEx();
        var fragment = string.Empty;
        var fragmentIndex = payload.IndexOf('#');
        if (fragmentIndex >= 0)
        {
            fragment = Utils.UrlDecode(payload[(fragmentIndex + 1)..]);
            payload = payload[..fragmentIndex];
        }

        var decoded = Utils.Base64Decode(payload);
        if (!decoded.Contains(':'))
        {
            // Not base64: accept the plain payload shape as well.
            decoded = Utils.UrlDecode(payload);
        }
        if (!decoded.Contains(':'))
        {
            return null;
        }

        var queryIndex = decoded.IndexOf("/?", StringComparison.Ordinal);
        var mainPart = queryIndex >= 0 ? decoded[..queryIndex] : decoded.TrimEnd('/');
        var queryPart = queryIndex >= 0 ? decoded[(queryIndex + 2)..] : string.Empty;

        // Split from the right so an IPv6 host keeps its colons:
        // host:port:protocol:method:obfs:base64url(password)
        var fields = mainPart.Split(':');
        if (fields.Length < 6)
        {
            return null;
        }
        var passwordField = fields[^1];
        var obfs = fields[^2];
        var method = fields[^3];
        var protocol = fields[^4];
        if (!int.TryParse(fields[^5], out var port) || port <= 0)
        {
            return null;
        }
        var address = string.Join(":", fields[..^5]).Trim('[', ']');
        if (address.IsNullOrEmpty() || method.IsNullOrEmpty())
        {
            return null;
        }

        var query = Utils.ParseQueryString("?" + queryPart);
        var remarks = DecodeParam(GetQueryValue(query, "remarks"));
        ProfileItem item = new()
        {
            ConfigType = EConfigType.ShadowsocksR,
            Remarks = remarks.IsNotEmpty() ? remarks : fragment,
            Address = address,
            Port = port,
            Password = DecodeParam(passwordField),
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            SsrMethod = method,
            SsrProtocol = protocol.NullIfEmpty() ?? "origin",
            SsrProtocolParam = DecodeParam(GetQueryValue(query, "protoparam")).NullIfEmpty(),
            SsrObfs = obfs.NullIfEmpty() ?? "plain",
            SsrObfsParam = DecodeParam(GetQueryValue(query, "obfsparam")).NullIfEmpty(),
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
        var address = Utils.IsIpv6(item.Address) ? $"[{item.Address}]" : item.Address;
        var mainPart = string.Join(":",
            address,
            item.Port.ToString(),
            protocolExtra.SsrProtocol.NullIfEmpty() ?? "origin",
            protocolExtra.SsrMethod ?? string.Empty,
            protocolExtra.SsrObfs.NullIfEmpty() ?? "plain",
            EncodeParam(item.Password));

        var dicQuery = new Dictionary<string, string>();
        if (protocolExtra.SsrObfsParam.IsNotEmpty())
        {
            dicQuery["obfsparam"] = EncodeParam(protocolExtra.SsrObfsParam);
        }
        if (protocolExtra.SsrProtocolParam.IsNotEmpty())
        {
            dicQuery["protoparam"] = EncodeParam(protocolExtra.SsrProtocolParam);
        }
        if (item.Remarks.IsNotEmpty())
        {
            dicQuery["remarks"] = EncodeParam(item.Remarks);
        }
        var query = dicQuery.Count > 0
            ? "/?" + string.Join("&", dicQuery.Select(x => x.Key + "=" + x.Value).ToArray())
            : string.Empty;

        return Global.ProtocolShares[EConfigType.ShadowsocksR] + EncodeParam(mainPart + query);
    }

    private static string EncodeParam(string? value)
    {
        return Utils.Base64Encode(value ?? string.Empty, true)
            .Replace('+', '-').Replace('/', '_');
    }

    private static string DecodeParam(string? value)
    {
        return value.IsNullOrEmpty() ? string.Empty : Utils.Base64Decode(value);
    }
}
