namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Tor share links. The embedded Tor client needs no server, so the
/// plain form is just tor://#name. Optional parameters:
/// bridges (comma-joined bridge lines, each percent-encoded),
/// transport_plugin (a ClientTransportPlugin torrc value, needed by
/// obfs4 bridges), exit_nodes (an ExitNodes torrc value such as
/// {us},{de}) and executable_path (an external tor binary instead of
/// the embedded one).
/// </summary>
public class TorFmt : ServerlessFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var parsedUrl = TryUriAllowEmptyHost(str);
        if (parsedUrl == null)
        {
            return null;
        }

        var query = Utils.ParseQueryString(parsedUrl.Query);
        ProfileItem item = new()
        {
            ConfigType = EConfigType.Tor,
            Remarks = RemarksOf(parsedUrl),
            Address = string.Empty,
            Port = 0,
        };
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            TorBridges = NormalizeBridges(
                FirstQueryValue(query, "bridges", "bridge")),
            TorTransportPlugin = FirstQueryValue(query, "transport_plugin", "client_transport_plugin")
                .NullIfEmpty(),
            TorExitNodes = FirstQueryValue(query, "exit_nodes", "exitnodes").NullIfEmpty(),
            TorExecutablePath = GetQueryValue(query, "executable_path").NullIfEmpty(),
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
        // Bridge lines are stored newline-joined; in a link they are a
        // comma-joined list of percent-encoded lines.
        AddListQuery(dicQuery, "bridges",
            NormalizeBridges(protocolExtra.TorBridges)?.Replace("\n", ","));
        AddQuery(dicQuery, "transport_plugin", protocolExtra.TorTransportPlugin);
        AddQuery(dicQuery, "exit_nodes", protocolExtra.TorExitNodes);
        AddQuery(dicQuery, "executable_path", protocolExtra.TorExecutablePath);

        return BuildUri(EConfigType.Tor, string.Empty, dicQuery, item);
    }

    /// <summary>
    /// Bridge lines as stored in a profile: one per line, trimmed,
    /// empties dropped. A comma-joined link value is split the same
    /// way; bridge lines themselves contain spaces but no commas.
    /// </summary>
    internal static string? NormalizeBridges(string? value)
    {
        if (value.IsNullOrEmpty())
        {
            return null;
        }
        var lines = value.Split(['\n', '\r', ','])
            .Select(line => line.TrimEx())
            .Where(line => line.IsNotEmpty())
            .ToList();
        return lines.Count > 0 ? string.Join("\n", lines) : null;
    }
}
