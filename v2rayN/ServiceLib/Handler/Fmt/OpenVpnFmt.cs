namespace ServiceLib.Handler.Fmt;

/// <summary>
/// OpenVPN share links. The form other clients write, and this one
/// exports, carries the whole .ovpn profile base64-encoded:
/// ovpn://&lt;base64 of the .ovpn file&gt;#name
/// A username/password pair may follow as query parameters when the
/// profile has none inline. On import a plain authority form is also
/// read: ovpn://user:pass@host:port?proto=udp&amp;ca=&lt;base64url PEM&gt;…
///
/// The .ovpn parser reads the directives a client profile needs:
/// remote (all of them), proto, port, auth-user-pass (inline or with
/// the credentials on the following lines of an inline block), the
/// inline &lt;ca&gt;/&lt;cert&gt;/&lt;key&gt;/&lt;tls-auth&gt;/&lt;tls-crypt&gt;/
/// &lt;tls-crypt-v2&gt; blocks, cipher, data-ciphers, auth, key-direction,
/// remote-cert-tls, verify-x509-name and tun-mtu. Directives with no
/// counterpart in the core endpoint (scripts, routes, DNS options,
/// compression, proxy settings, file paths for ca/cert/key) are not
/// carried into the profile.
/// </summary>
public class OpenVpnFmt : EndpointFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        var schemeEnd = str.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return null;
        }
        var rest = str[(schemeEnd + 3)..];
        var name = string.Empty;
        var hash = rest.IndexOf('#');
        if (hash >= 0)
        {
            name = Utils.UrlDecode(rest[(hash + 1)..]);
            rest = rest[..hash];
        }
        var queryText = string.Empty;
        var question = rest.IndexOf('?');
        if (question >= 0)
        {
            queryText = rest[question..];
            rest = rest[..question];
        }

        if (!rest.Contains('@'))
        {
            var profile = Utils.Base64Decode(Utils.UrlDecode(rest.Trim()));
            if (profile.IsNullOrEmpty())
            {
                return null;
            }
            var query = Utils.ParseQueryString(queryText);
            var item = ParseProfile(profile, name,
                GetQueryDecoded(query, "username", GetQueryDecoded(query, "user")),
                GetQueryDecoded(query, "password", GetQueryDecoded(query, "pass")));
            return item;
        }

        var resolved = ResolveUserPassLink(str, EConfigType.OpenVPN, 1194, out _, out var linkQuery);
        if (resolved == null)
        {
            return null;
        }
        resolved.SetProtocolExtra(resolved.GetProtocolExtra() with
        {
            OvpnNetwork = NormalizeNetwork(FirstQueryValue(linkQuery, "proto", "network")),
            OvpnServers = GetQueryDecoded(linkQuery, "servers").NullIfEmpty(),
            OvpnCa = DecodeMaterial(GetQueryDecoded(linkQuery, "ca")),
            OvpnCert = DecodeMaterial(GetQueryDecoded(linkQuery, "cert")),
            OvpnKey = DecodeMaterial(GetQueryDecoded(linkQuery, "key")),
            OvpnCipher = GetQueryDecoded(linkQuery, "cipher").NullIfEmpty(),
            OvpnDataCiphers = FirstQueryValue(linkQuery, "data_ciphers", "data-ciphers").NullIfEmpty(),
            OvpnAuth = GetQueryDecoded(linkQuery, "auth").NullIfEmpty(),
            OvpnTlsAuthKey = DecodeMaterial(FirstQueryValue(linkQuery, "tls_auth", "tls-auth")),
            OvpnTlsCryptKey = DecodeMaterial(FirstQueryValue(linkQuery, "tls_crypt", "tls-crypt")),
            OvpnTlsCryptV2Key = DecodeMaterial(FirstQueryValue(linkQuery, "tls_crypt_v2", "tls-crypt-v2")),
            OvpnKeyDirection = FirstQueryValue(linkQuery, "key_direction", "key-direction").NullIfEmpty(),
            OvpnRemoteCertTls = FirstQueryValue(linkQuery, "remote_cert_tls", "remote-cert-tls").NullIfEmpty(),
            OvpnMtu = QueryInt(linkQuery, "mtu"),
        });
        return resolved;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var profile = BuildProfile(item);
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(profile))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        return $"{Global.ProtocolShares[EConfigType.OpenVPN]}{encoded}{GetRemark(item)}";
    }

    /// <summary>
    /// The .ovpn text a profile exports as. Credentials ride in an
    /// inline auth-user-pass block so the link is self-contained.
    /// </summary>
    public static string BuildProfile(ProfileItem item)
    {
        var extra = item.GetProtocolExtra();
        var lines = new List<string>
        {
            "client",
            "dev tun",
            $"proto {NormalizeNetwork(extra.OvpnNetwork) ?? "udp"}",
            $"remote {item.Address} {item.Port}",
        };
        foreach (var server in SplitServers(extra.OvpnServers))
        {
            lines.Add(server.Proto.IsNotEmpty()
                ? $"remote {server.Host} {server.Port} {server.Proto}"
                : $"remote {server.Host} {server.Port}");
        }
        lines.Add("resolv-retry infinite");
        lines.Add("nobind");
        lines.Add("persist-key");
        lines.Add("persist-tun");
        if (item.Username.IsNotEmpty() || item.Password.IsNotEmpty())
        {
            lines.Add("<auth-user-pass>");
            lines.Add(item.Username ?? string.Empty);
            lines.Add(item.Password ?? string.Empty);
            lines.Add("</auth-user-pass>");
        }
        if (extra.OvpnCipher.IsNotEmpty())
        {
            lines.Add($"cipher {extra.OvpnCipher}");
        }
        if (extra.OvpnDataCiphers.IsNotEmpty())
        {
            lines.Add($"data-ciphers {extra.OvpnDataCiphers}");
        }
        if (extra.OvpnAuth.IsNotEmpty())
        {
            lines.Add($"auth {extra.OvpnAuth}");
        }
        if (extra.OvpnRemoteCertTls.IsNotEmpty())
        {
            lines.Add($"remote-cert-tls {extra.OvpnRemoteCertTls}");
        }
        if (item.Sni.IsNotEmpty())
        {
            lines.Add($"verify-x509-name {item.Sni} name");
        }
        if (extra.OvpnMtu > 0)
        {
            lines.Add($"tun-mtu {extra.OvpnMtu}");
        }
        if (extra.OvpnKeyDirection.IsNotEmpty() && extra.OvpnTlsAuthKey.IsNotEmpty())
        {
            lines.Add($"key-direction {extra.OvpnKeyDirection}");
        }
        AddBlock(lines, "ca", extra.OvpnCa);
        AddBlock(lines, "cert", extra.OvpnCert);
        AddBlock(lines, "key", extra.OvpnKey);
        AddBlock(lines, "tls-auth", extra.OvpnTlsAuthKey);
        AddBlock(lines, "tls-crypt", extra.OvpnTlsCryptKey);
        AddBlock(lines, "tls-crypt-v2", extra.OvpnTlsCryptV2Key);
        return string.Join("\n", lines) + "\n";
    }

    /// <summary>
    /// Read a .ovpn profile text into a profile. The username and
    /// password arguments are used when the profile carries none.
    /// </summary>
    public static ProfileItem? ParseProfile(string profile, string name = "",
        string username = "", string password = "")
    {
        if (profile.IsNullOrEmpty())
        {
            return null;
        }
        var remotes = new List<(string Host, int Port, string Proto)>();
        var blocks = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? proto = null;
        string? cipher = null;
        string? dataCiphers = null;
        string? auth = null;
        string? keyDirection = null;
        string? remoteCertTls = null;
        string? verifyName = null;
        int? mtu = null;
        var defaultPort = 1194;

        var lines = profile.Replace("\r\n", "\n").Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.IsNullOrEmpty() || line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }
            if (line.StartsWith('<') && line.EndsWith('>') && !line.StartsWith("</", StringComparison.Ordinal))
            {
                var tag = line[1..^1].Trim();
                var body = new List<string>();
                for (i++; i < lines.Length; i++)
                {
                    if (lines[i].Trim().Equals($"</{tag}>", StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                    body.Add(lines[i]);
                }
                blocks[tag] = string.Join("\n", body).Trim();
                continue;
            }

            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0)
            {
                continue;
            }
            var directive = parts[0].ToLowerInvariant();
            var args = parts.Skip(1).ToArray();
            switch (directive)
            {
                case "remote" when args.Length >= 1:
                    remotes.Add((args[0],
                        args.Length >= 2 && int.TryParse(args[1], out var remotePort) ? remotePort : 0,
                        args.Length >= 3 ? NormalizeNetwork(args[2]) ?? string.Empty : string.Empty));
                    break;
                case "proto" when args.Length >= 1:
                    proto = NormalizeNetwork(args[0]);
                    break;
                case "port" when args.Length >= 1 && int.TryParse(args[0], out var portValue):
                    defaultPort = portValue;
                    break;
                case "cipher" when args.Length >= 1:
                    cipher = args[0];
                    break;
                case "data-ciphers" when args.Length >= 1:
                    dataCiphers = args[0];
                    break;
                case "auth" when args.Length >= 1:
                    auth = args[0];
                    break;
                case "key-direction" when args.Length >= 1:
                    keyDirection = NormalizeKeyDirection(args[0]);
                    break;
                case "remote-cert-tls" when args.Length >= 1:
                    remoteCertTls = args[0].ToLowerInvariant();
                    break;
                case "verify-x509-name" when args.Length >= 1:
                    verifyName = args[0].Trim('\'', '"');
                    break;
                case "tun-mtu" when args.Length >= 1 && int.TryParse(args[0], out var mtuValue):
                    mtu = mtuValue > 0 ? mtuValue : null;
                    break;
            }
        }

        if (remotes.Count == 0)
        {
            return null;
        }
        var first = remotes[0];
        var item = new ProfileItem
        {
            ConfigType = EConfigType.OpenVPN,
            Address = first.Host,
            Port = first.Port > 0 ? first.Port : defaultPort,
            Remarks = name.IsNotEmpty() ? name : first.Host,
            Sni = verifyName ?? string.Empty,
            Username = username ?? string.Empty,
            Password = password ?? string.Empty,
        };
        if (blocks.TryGetValue("auth-user-pass", out var credentials))
        {
            var credentialLines = credentials.Split('\n');
            if (credentialLines.Length >= 1 && credentialLines[0].Trim().IsNotEmpty())
            {
                item.Username = credentialLines[0].Trim();
            }
            if (credentialLines.Length >= 2 && credentialLines[1].Trim().IsNotEmpty())
            {
                item.Password = credentialLines[1].Trim();
            }
        }
        string? Block(string tag) => blocks.TryGetValue(tag, out var value) ? value.NullIfEmpty() : null;
        var extraServers = remotes.Skip(1)
            .Select(remote => remote.Proto.IsNotEmpty()
                ? $"{remote.Host}:{remote.Port}:{remote.Proto}"
                : $"{remote.Host}:{(remote.Port > 0 ? remote.Port : defaultPort)}")
            .ToList();
        item.SetProtocolExtra(new ProtocolExtraItem
        {
            OvpnNetwork = first.Proto.IsNotEmpty() ? first.Proto : proto,
            OvpnServers = extraServers.Count > 0 ? string.Join(",", extraServers) : null,
            OvpnCa = Block("ca"),
            OvpnCert = Block("cert"),
            OvpnKey = Block("key"),
            OvpnCipher = cipher,
            OvpnDataCiphers = dataCiphers,
            OvpnAuth = auth,
            OvpnTlsAuthKey = Block("tls-auth"),
            OvpnTlsCryptKey = Block("tls-crypt"),
            OvpnTlsCryptV2Key = Block("tls-crypt-v2"),
            OvpnKeyDirection = keyDirection,
            OvpnRemoteCertTls = remoteCertTls,
            OvpnMtu = mtu,
        });
        return item;
    }

    public static string? NormalizeNetwork(string? value)
    {
        var network = value?.TrimEx().ToLowerInvariant();
        return network.IsNotEmpty() && Global.OpenVpnNetworks.Contains(network) ? network : null;
    }

    /// <summary>
    /// A .ovpn key-direction (0/1) as the core names it: 0 is the
    /// server direction, 1 the client direction.
    /// </summary>
    public static string? NormalizeKeyDirection(string? value)
    {
        return value?.TrimEx().ToLowerInvariant() switch
        {
            "0" or "server" => "server",
            "1" or "client" => "client",
            _ => null,
        };
    }

    public static List<(string Host, int Port, string Proto)> SplitServers(string? servers)
    {
        var result = new List<(string, int, string)>();
        if (servers.IsNullOrEmpty())
        {
            return result;
        }
        foreach (var entry in servers.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = entry.Trim().Split(':');
            if (parts.Length >= 2 && int.TryParse(parts[^1], out var port) && port > 0)
            {
                result.Add((string.Join(":", parts[..^1]), port, string.Empty));
            }
            else if (parts.Length >= 3 && int.TryParse(parts[^2], out var portWithProto) && portWithProto > 0)
            {
                result.Add((string.Join(":", parts[..^2]), portWithProto,
                    NormalizeNetwork(parts[^1]) ?? string.Empty));
            }
        }
        return result;
    }

    private static void AddBlock(List<string> lines, string tag, string? body)
    {
        if (body.IsNullOrEmpty())
        {
            return;
        }
        lines.Add($"<{tag}>");
        lines.Add(body.Trim());
        lines.Add($"</{tag}>");
    }
}
