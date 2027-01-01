namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigSingboxService
{
    private void GenOutbounds()
    {
        var proxyOutbounds = BuildAllProxyOutbounds();
        var outboundList = new List<BaseServer4Sbox>(proxyOutbounds);
        if (context.IsTunEnabled && _config.TunModeItem.EnableBridge)
        {
            var tunBridgeOutbound = new Outbound4Sbox
            {
                type = "bridge",
                tag = Global.SingboxBridgeTag,
            };
            outboundList.Add(tunBridgeOutbound);
        }
        FillRangeProxy(outboundList, _coreConfig, true);
    }

    private List<BaseServer4Sbox> BuildAllProxyOutbounds(string baseTagName = Global.ProxyTag, bool withSelector = true)
    {
        var proxyOutboundList = new List<BaseServer4Sbox>();
        if (!_node.ConfigType.IsGroupType())
        {
            proxyOutboundList.AddRange(BuildProxyOutbounds(baseTagName));
        }
        else
        {
            proxyOutboundList.AddRange(BuildGroupProxyOutbounds(baseTagName));
        }
        if (withSelector)
        {
            var proxyTags = proxyOutboundList.Where(n => n.tag.StartsWith(baseTagName)).Select(n => n.tag).ToList();
            if (proxyTags.Count > 1)
            {
                proxyOutboundList.InsertRange(0, BuildSelectorOutbounds(proxyTags, baseTagName));
            }
        }
        return proxyOutboundList;
    }

    private BaseServer4Sbox BuildProxyOutbound(string baseTagName = Global.ProxyTag)
    {
        var outbound = BuildProxyServer();
        outbound.tag = baseTagName;
        if (_node.ConfigType == EConfigType.Outbound)
        {
            context.CustomOutboundMap[outbound] = _node.IndexId;
        }
        return outbound;
    }

    /// <summary>
    /// All outbounds one profile expands to. Most profiles are a single
    /// outbound; a ShadowTLS profile is two: the inner Shadowsocks
    /// outbound under the profile tag, detouring through a companion
    /// ShadowTLS outbound. A DNSTT profile, and a MasterDNS profile in
    /// tcp mode, are two as well: the tunnel server forwards every
    /// connection to one fixed service, so a SOCKS outbound under the
    /// profile tag detours through the companion tunnel outbound and
    /// names each destination. The companion tag carries a prefix instead
    /// of a suffix so selector and chain tag matching, which key on tags
    /// starting with the profile tag, never pick the companion up as a
    /// selectable proxy of its own.
    /// </summary>
    private List<BaseServer4Sbox> BuildProxyOutbounds(string baseTagName = Global.ProxyTag)
    {
        var outbound = BuildProxyOutbound(baseTagName);
        if (_node.ConfigType == EConfigType.DNSTT
            || (_node.ConfigType == EConfigType.MasterDNS
                && _node.GetProtocolExtra().MasterDnsMode == "tcp"))
        {
            var tunnelTag = $"{Global.ProtocolTypes[_node.ConfigType]}-{baseTagName}";
            outbound.detour = tunnelTag;
            var tunnel = new Outbound4Sbox
            {
                type = Global.ProtocolTypes[_node.ConfigType],
                tag = tunnelTag,
            };
            FillDnsTunnelOutbound(tunnel);
            return [outbound, tunnel];
        }
        if (_node.ConfigType != EConfigType.ShadowTLS)
        {
            return [outbound];
        }

        var companionTag = $"shadowtls-{baseTagName}";
        outbound.detour = companionTag;

        var protocolExtra = _node.GetProtocolExtra();
        var companion = new Outbound4Sbox
        {
            type = Global.ProtocolTypes[EConfigType.ShadowTLS],
            tag = companionTag,
            server = _node.Address,
            server_port = _node.Port,
            version = JsonValue.Create(protocolExtra.ShadowTlsVersion ?? 3),
            password = _node.Password,
        };
        // The core requires a TLS object on the ShadowTLS outbound; the
        // profile TLS fields describe this handshake, not the inner
        // Shadowsocks outbound.
        FillOutboundTls(companion, force: true);
        if (companion.tls == null)
        {
            companion.tls = new Tls4Sbox
            {
                enabled = true,
                server_name = _node.Sni.NullIfEmpty(),
                insecure = _node.GetAllowInsecure(),
            };
        }
        return [outbound, companion];
    }

    private List<BaseServer4Sbox> BuildGroupProxyOutbounds(string baseTagName = Global.ProxyTag)
    {
        var proxyOutboundList = new List<BaseServer4Sbox>();
        switch (_node.ConfigType)
        {
            case EConfigType.PolicyGroup:
                proxyOutboundList = BuildOutboundsList(baseTagName);
                break;

            case EConfigType.ProxyChain:
                proxyOutboundList = BuildChainOutboundsList(baseTagName);
                break;
        }
        return proxyOutboundList;
    }

    private BaseServer4Sbox BuildProxyServer()
    {
        try
        {
            var txtOutbound = EmbedUtils.GetEmbedText(Global.SingboxSampleOutbound);
            if (_node.ConfigType == EConfigType.Outbound)
            {
                if (_node.GetProtocolExtra().IsSingboxEndpoint == true)
                {
                    var endpoint = JsonUtils.Deserialize<Endpoints4Sbox>(txtOutbound);
                    return endpoint;
                }
                else
                {
                    var outbound = JsonUtils.Deserialize<Outbound4Sbox>(txtOutbound);
                    return outbound;
                }
            }

            if (_node.ConfigType is EConfigType.WireGuard or EConfigType.MASQUE or EConfigType.WARP
                or EConfigType.AmneziaWG or EConfigType.OpenVPN or EConfigType.OpenConnect
                or EConfigType.IKEv2 or EConfigType.SSTP or EConfigType.Tailscale)
            {
                var endpoint = JsonUtils.Deserialize<Endpoints4Sbox>(txtOutbound);
                FillEndpoint(endpoint);
                return endpoint;
            }
            else
            {
                var outbound = JsonUtils.Deserialize<Outbound4Sbox>(txtOutbound);
                FillOutbound(outbound);
                return outbound;
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
        throw new InvalidOperationException();
    }

    private void FillOutbound(Outbound4Sbox outbound)
    {
        try
        {
            var protocolExtra = _node.GetProtocolExtra();
            var transportExtra = _node.GetTransportExtra();
            var network = _node.GetNetwork();
            outbound.server = _node.Address;
            outbound.server_port = _node.Port;
            outbound.type = Global.ProtocolTypes[_node.ConfigType];

            switch (_node.ConfigType)
            {
                case EConfigType.VMess:
                    {
                        outbound.uuid = _node.Password;
                        outbound.alter_id = int.TryParse(protocolExtra.AlterId, out var result) ? result : 0;
                        if (Global.VmessSecurities.Contains(protocolExtra.VmessSecurity))
                        {
                            outbound.security = protocolExtra.VmessSecurity;
                        }
                        else
                        {
                            outbound.security = Global.DefaultSecurity;
                        }

                        FillOutboundMux(outbound);
                        FillOutboundTransport(outbound);
                        break;
                    }
                case EConfigType.Shadowsocks:
                    {
                        outbound.method = AppManager.Instance.GetShadowsocksSecurities(_node).Contains(protocolExtra.SsMethod)
                            ? protocolExtra.SsMethod : Global.None;
                        outbound.password = _node.Password;
                        outbound.udp_over_tcp = protocolExtra.Uot == true ? true : null;

                        if (network == nameof(ETransport.raw) && transportExtra.RawHeaderType == Global.RawHeaderHttp)
                        {
                            outbound.plugin = "obfs-local";
                            outbound.plugin_opts = $"obfs=http;obfs-host={transportExtra.Host};";
                        }
                        else
                        {
                            var pluginArgs = string.Empty;
                            if (network == nameof(ETransport.ws))
                            {
                                pluginArgs += "mode=websocket;";
                                pluginArgs += $"host={transportExtra.Host};";
                                // https://github.com/shadowsocks/v2ray-plugin/blob/e9af1cdd2549d528deb20a4ab8d61c5fbe51f306/args.go#L172
                                // Equal signs and commas [and backslashes] must be escaped with a backslash.
                                var path = (transportExtra.Path ?? string.Empty).Replace("\\", "\\\\").Replace("=", "\\=").Replace(",", "\\,");
                                pluginArgs += $"path={path};";
                            }
                            if (_node.StreamSecurity == Global.StreamSecurity)
                            {
                                pluginArgs += "tls;";
                                var certs = CertPemManager.ParsePemChain(_node.Cert);
                                if (certs.Count > 0)
                                {
                                    var cert = certs.First();
                                    const string beginMarker = "-----BEGIN CERTIFICATE-----\n";
                                    const string endMarker = "\n-----END CERTIFICATE-----";

                                    var base64Content = cert.Replace(beginMarker, "").Replace(endMarker, "").Trim();

                                    base64Content = base64Content.Replace("=", "\\=");

                                    pluginArgs += $"certRaw={base64Content};";
                                }
                            }
                            if (pluginArgs.Length > 0)
                            {
                                outbound.plugin = "v2ray-plugin";
                                pluginArgs += "mux=0;";
                                // pluginStr remove last ';'
                                pluginArgs = pluginArgs[..^1];
                                outbound.plugin_opts = pluginArgs;
                            }
                        }

                        FillOutboundMux(outbound);
                        break;
                    }
                case EConfigType.SOCKS:
                    {
                        outbound.version = JsonValue.Create("5");
                        if (_node.Username.IsNotEmpty()
                            && _node.Password.IsNotEmpty())
                        {
                            outbound.username = _node.Username;
                            outbound.password = _node.Password;
                        }
                        break;
                    }
                case EConfigType.HTTP:
                    {
                        if (_node.Username.IsNotEmpty()
                            && _node.Password.IsNotEmpty())
                        {
                            outbound.username = _node.Username;
                            outbound.password = _node.Password;
                        }
                        break;
                    }
                case EConfigType.VLESS:
                    {
                        outbound.uuid = _node.Password;

                        outbound.packet_encoding = "xudp";

                        if (protocolExtra.Flow is "xtls-rprx-vision" or "xtls-rprx-vision-udp443")
                        {
                            outbound.flow = "xtls-rprx-vision";
                        }
                        else if (!protocolExtra.Flow.IsNullOrEmpty())
                        {
                            outbound.flow = protocolExtra.Flow;
                        }

                        FillOutboundMux(outbound);
                        FillOutboundTransport(outbound);
                        break;
                    }
                case EConfigType.Trojan:
                    {
                        outbound.password = _node.Password;

                        FillOutboundMux(outbound);
                        FillOutboundTransport(outbound);
                        break;
                    }
                case EConfigType.Hysteria2:
                    {
                        outbound.password = _node.Password;

                        if (!protocolExtra.SalamanderPass.IsNullOrEmpty())
                        {
                            var isGecko = !protocolExtra.GeckoMinPacketSize.IsNullOrEmpty() || !protocolExtra.GeckoMaxPacketSize.IsNullOrEmpty();
                            var obfs = new JsonObject
                            {
                                ["type"] = isGecko ? "gecko" : "salamander",
                                ["password"] = protocolExtra.SalamanderPass.TrimEx(),
                            };
                            if (isGecko)
                            {
                                obfs["min_packet_size"] = protocolExtra.GeckoMinPacketSize.ToInt();
                                obfs["max_packet_size"] = protocolExtra.GeckoMaxPacketSize.ToInt();
                            }
                            outbound.obfs = obfs;
                        }
                        int? upMbps = protocolExtra?.UpMbps is { } su and >= 0
                            ? su
                            : _config.HysteriaItem.UpMbps;
                        int? downMbps = protocolExtra?.DownMbps is { } sd and >= 0
                            ? sd
                            : _config.HysteriaItem.DownMbps;
                        outbound.up_mbps = upMbps > 0 ? upMbps : null;
                        outbound.down_mbps = downMbps > 0 ? downMbps : null;
                        var ports = protocolExtra?.Ports?.IsNullOrEmpty() == false ? protocolExtra.Ports : null;
                        if ((!ports.IsNullOrEmpty()) && (ports.Contains(':') || ports.Contains('-') || ports.Contains(',')))
                        {
                            outbound.server_port = null;
                            outbound.server_ports = ports.Split(',')
                                .Select(p => p.Trim())
                                .Where(p => p.IsNotEmpty())
                                .Select(p =>
                                {
                                    var port = p.Replace('-', ':');
                                    return port.Contains(':') ? port : $"{port}:{port}";
                                })
                                .ToList();
                            outbound.hop_interval = _config.HysteriaItem.HopInterval >= 5
                                ? $"{_config.HysteriaItem.HopInterval}s"
                                : $"{Global.Hysteria2DefaultHopInt}s";
                            if (int.TryParse(protocolExtra.HopInterval, out var hiResult))
                            {
                                outbound.hop_interval = hiResult >= 5 ? $"{hiResult}s" : outbound.hop_interval;
                            }
                            else if (protocolExtra.HopInterval?.Contains('-') ?? false)
                            {
                                var parts = protocolExtra.HopInterval.Split('-');
                                if (parts.Length == 2 && int.TryParse(parts[0], out var hiL) &&
                                    int.TryParse(parts[1], out var hiH) && hiL >= 5 && hiH >= hiL)
                                {
                                    outbound.hop_interval = $"{hiL}s";
                                    outbound.hop_interval_max = $"{hiH}s";
                                }
                            }
                        }

                        if (HyRealm.TryParse(protocolExtra.Hy2RealmUrl, out var realm)
                            && realm is not null)
                        {
                            var realm4Sbox = new HyRealm4Sbox()
                            {
                                server_url = realm.ToServerUrl(),
                                token = realm.Token,
                                realm_id = realm.RealmName,
                                stun_servers = realm.StunList?.Count > 0 ? realm.StunList : null,
                            };
                            outbound.realm = realm4Sbox;
                            outbound.server = null;
                            outbound.server_port = null;
                            outbound.server_ports = null;
                        }

                        break;
                    }
                case EConfigType.TUIC:
                    {
                        outbound.uuid = _node.Username;
                        outbound.password = _node.Password;
                        outbound.congestion_control = protocolExtra.CongestionControl;
                        break;
                    }
                case EConfigType.Anytls:
                    {
                        outbound.password = _node.Password;
                        break;
                    }
                case EConfigType.Naive:
                    {
                        outbound.username = _node.Username;
                        outbound.password = _node.Password;
                        if (protocolExtra.NaiveQuic == true)
                        {
                            outbound.quic = true;
                            outbound.quic_congestion_control = protocolExtra.CongestionControl.NullIfEmpty();
                        }
                        if (protocolExtra.InsecureConcurrency > 0)
                        {
                            outbound.insecure_concurrency = protocolExtra.InsecureConcurrency;
                        }
                        outbound.udp_over_tcp = protocolExtra.Uot == true ? true : null;
                        break;
                    }
                case EConfigType.Snell:
                    {
                        var snellVersion = protocolExtra.SnellVersion ?? 4;
                        outbound.version = JsonValue.Create(snellVersion);
                        outbound.psk = _node.Password;
                        outbound.userkey = protocolExtra.SnellUserKey.NullIfEmpty();
                        outbound.reuse = protocolExtra.SnellReuse;
                        if (snellVersion == 4)
                        {
                            var obfsMode = protocolExtra.SnellObfsMode.NullIfEmpty();
                            if (obfsMode != null && obfsMode != Global.None)
                            {
                                outbound.obfs_mode = obfsMode;
                                outbound.obfs_host = protocolExtra.SnellObfsHost.NullIfEmpty()
                                    ?? _node.Sni.NullIfEmpty();
                            }
                        }
                        else if (snellVersion == 6)
                        {
                            outbound.mode = protocolExtra.SnellMode.NullIfEmpty();
                        }
                        break;
                    }
                case EConfigType.Mieru:
                    {
                        outbound.username = _node.Username;
                        outbound.password = _node.Password;
                        var mieruProtocol = protocolExtra.MieruProtocol.NullIfEmpty();
                        if (mieruProtocol != null)
                        {
                            outbound.network = new JsonArray(JsonValue.Create(mieruProtocol.ToLowerInvariant()));
                        }
                        // The core requires exactly one port binding: with a
                        // port range it must be the only port definition (no
                        // server_port), otherwise the binding port must equal
                        // server_port.
                        if (!protocolExtra.MieruPortRange.IsNullOrEmpty())
                        {
                            outbound.server_port = null;
                            outbound.portBindings =
                            [
                                new MieruPortBinding4Sbox
                                {
                                    protocol = mieruProtocol ?? "TCP",
                                    portRange = protocolExtra.MieruPortRange.TrimEx(),
                                }
                            ];
                        }
                        else
                        {
                            outbound.portBindings =
                            [
                                new MieruPortBinding4Sbox
                                {
                                    protocol = mieruProtocol ?? "TCP",
                                    port = _node.Port,
                                }
                            ];
                        }
                        outbound.multiplexing = protocolExtra.MieruMultiplexing.NullIfEmpty();
                        outbound.handshake_mode = protocolExtra.MieruHandshakeMode.NullIfEmpty();
                        break;
                    }
                case EConfigType.Sudoku:
                    {
                        outbound.key = _node.Password;
                        outbound.aead_method = protocolExtra.SudokuAeadMethod.NullIfEmpty();
                        outbound.table_type = protocolExtra.SudokuTableType.NullIfEmpty();
                        outbound.padding_min = protocolExtra.SudokuPaddingMin;
                        outbound.padding_max = protocolExtra.SudokuPaddingMax;
                        break;
                    }
                case EConfigType.TrustTunnel:
                    {
                        outbound.username = _node.Username;
                        outbound.password = _node.Password;
                        outbound.quic = protocolExtra.TrustTunnelQuic;
                        outbound.quic_congestion_control = protocolExtra.CongestionControl.NullIfEmpty();
                        break;
                    }
                case EConfigType.SSH:
                    {
                        outbound.user = _node.Username;
                        outbound.password = _node.Password.NullIfEmpty();
                        if (!protocolExtra.SshPrivateKey.IsNullOrEmpty())
                        {
                            outbound.private_key = protocolExtra.SshPrivateKey
                                .Replace("\r\n", "\n")
                                .Split('\n')
                                .Select(line => line.TrimEnd('\r'))
                                .SkipWhile(line => line.IsNullOrEmpty())
                                .Reverse()
                                .SkipWhile(line => line.IsNullOrEmpty())
                                .Reverse()
                                .ToList();
                        }
                        if (!protocolExtra.SshHostKey.IsNullOrEmpty())
                        {
                            outbound.host_key = [protocolExtra.SshHostKey.TrimEx()];
                        }
                        break;
                    }
                case EConfigType.ShadowQUIC:
                    {
                        outbound.username = _node.Username;
                        outbound.password = _node.Password;
                        outbound.server_name = _node.Sni.NullIfEmpty();
                        outbound.alpn = _node.GetAlpn();
                        outbound.congestion_control = protocolExtra.CongestionControl.NullIfEmpty();
                        break;
                    }
                case EConfigType.Juicity:
                    {
                        outbound.uuid = _node.Username;
                        outbound.password = _node.Password;
                        outbound.congestion_control = protocolExtra.CongestionControl.NullIfEmpty();
                        outbound.pinned_certchain_sha256 = protocolExtra.JuicityPinnedCertSha.NullIfEmpty();
                        break;
                    }
                case EConfigType.GooseRelay:
                    {
                        // The gooserelay outbound has no server fields; the
                        // optional Google front address goes in google_host.
                        outbound.server = null;
                        outbound.server_port = null;
                        outbound.script_keys = GooseList(protocolExtra.GooseScriptKeys);
                        outbound.tunnel_key = _node.Password;
                        // google_host is a host:port dial address.
                        outbound.google_host = _node.Address.IsNotEmpty()
                            ? $"{(Utils.IsIpv6(_node.Address) ? $"[{_node.Address}]" : _node.Address)}:{(_node.Port > 0 ? _node.Port : 443)}"
                            : null;
                        outbound.sni = GooseList(protocolExtra.GooseSni);
                        break;
                    }
                case EConfigType.ShadowTLS:
                    {
                        // The outbound under the profile tag is the inner
                        // Shadowsocks outbound; BuildProxyOutbounds adds
                        // the companion ShadowTLS outbound and points this
                        // outbound's detour at it. The server fields stay
                        // on the profile address, which the detour dials
                        // in its place.
                        outbound.type = Global.ProtocolTypes[EConfigType.Shadowsocks];
                        var innerMethod = protocolExtra.ShadowTlsInnerMethod.NullIfEmpty()
                            ?? Global.ShadowTlsDefaultInnerMethod;
                        outbound.method = Global.SsSecuritiesInSingbox.Contains(innerMethod)
                            ? innerMethod : Global.ShadowTlsDefaultInnerMethod;
                        outbound.password = protocolExtra.ShadowTlsInnerPassword;
                        break;
                    }
                case EConfigType.DNSTT:
                case EConfigType.MasterDNS when protocolExtra.MasterDnsMode == "tcp":
                    {
                        // The outbound under the profile tag is the backend
                        // SOCKS outbound; BuildProxyOutbounds adds the
                        // companion tunnel outbound and points this
                        // outbound's detour at it. The server address is
                        // not dialed: the tunnel server decides where the
                        // connection goes, the SOCKS handshake names the
                        // destination.
                        outbound.type = Global.ProtocolTypes[EConfigType.SOCKS];
                        outbound.server = "127.0.0.1";
                        outbound.server_port = 1080;
                        outbound.version = JsonValue.Create("5");
                        if (_node.Username.IsNotEmpty()
                            && protocolExtra.DnsSocksPassword.IsNotEmpty())
                        {
                            outbound.username = _node.Username;
                            outbound.password = protocolExtra.DnsSocksPassword;
                        }
                        break;
                    }
                case EConfigType.MasterDNS:
                case EConfigType.Soar:
                    {
                        FillDnsTunnelOutbound(outbound);
                        break;
                    }
                case EConfigType.Psiphon:
                    {
                        // The psiphon outbound has no server fields; the
                        // core reaches the Psiphon network itself. The
                        // data directory is generated under the app
                        // config folder, one per profile, so several
                        // Psiphon profiles do not share server lists.
                        outbound.server = null;
                        outbound.server_port = null;
                        outbound.egress_region = PsiphonFmt.NormalizeRegion(protocolExtra.PsiphonEgressRegion);
                        var protocolMode = PsiphonFmt.NormalizeProtocolMode(protocolExtra.PsiphonProtocolMode);
                        outbound.protocol_mode = protocolMode == "auto" ? null : protocolMode;
                        outbound.sponsor_id = protocolExtra.PsiphonSponsorId.NullIfEmpty();
                        outbound.propagation_channel_id = protocolExtra.PsiphonPropagationChannelId.NullIfEmpty();
                        outbound.config = protocolExtra.PsiphonConfig.NullIfEmpty();
                        outbound.data_directory = ServerlessDataDirectory("psiphon");
                        break;
                    }
                case EConfigType.Tor:
                    {
                        // The tor outbound has no server fields; the
                        // embedded Tor client connects itself. Bridges
                        // ride in extra_args because the torrc map holds
                        // a single value per key.
                        outbound.server = null;
                        outbound.server_port = null;
                        outbound.data_directory = ServerlessDataDirectory("tor");
                        outbound.executable_path = protocolExtra.TorExecutablePath.NullIfEmpty();
                        var bridges = TorFmt.NormalizeBridges(protocolExtra.TorBridges);
                        if (bridges.IsNotEmpty())
                        {
                            outbound.extra_args = ["--UseBridges", "1"];
                            foreach (var bridge in bridges.Split('\n'))
                            {
                                outbound.extra_args.Add("--Bridge");
                                outbound.extra_args.Add(bridge);
                            }
                        }
                        var torrc = new Dictionary<string, string>();
                        if (protocolExtra.TorTransportPlugin.IsNotEmpty())
                        {
                            torrc["ClientTransportPlugin"] = protocolExtra.TorTransportPlugin.TrimEx();
                        }
                        if (protocolExtra.TorExitNodes.IsNotEmpty())
                        {
                            torrc["ExitNodes"] = protocolExtra.TorExitNodes.TrimEx();
                        }
                        outbound.torrc = torrc.Count > 0 ? torrc : null;
                        break;
                    }
                case EConfigType.Bond:
                    {
                        // The bond outbound has no server fields; its
                        // legs are full outbounds written inline.
                        outbound.server = null;
                        outbound.server_port = null;
                        FillBondOutbound(outbound);
                        break;
                    }
                case EConfigType.Call:
                    {
                        // The call outbound has no server fields; the
                        // platform and join link address the call it
                        // joins as a guest.
                        outbound.server = null;
                        outbound.server_port = null;
                        outbound.platform = CallFmt.NormalizePlatform(
                            protocolExtra.CallPlatform);
                        outbound.join_link = protocolExtra.CallJoinLink
                            ?.TrimEx().NullIfEmpty();
                        outbound.mode = CallFmt.NormalizeMode(
                            protocolExtra.CallMode);
                        var cookies = CallFmt.ParseCookies(
                            protocolExtra.CallCookies);
                        outbound.cookies = cookies.Count > 0
                            ? new JsonArray(cookies.Select(cookie =>
                                (JsonNode)new JsonObject
                                {
                                    ["name"] = cookie.Name,
                                    ["value"] = cookie.Value,
                                }).ToArray())
                            : null;
                        outbound.read_buffer = protocolExtra.CallReadBuffer;
                        outbound.max_buffered_amount =
                            protocolExtra.CallMaxBufferedAmount;
                        outbound.memory_limit = protocolExtra.CallMemoryLimit;
                        outbound.credentials_path =
                            protocolExtra.CallCredentialsPath
                                ?.TrimEx().NullIfEmpty();
                        break;
                    }
            }

            FillOutboundTls(outbound);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    /// <summary>
    /// Fill a bond outbound from the profile. Each leg is a full
    /// outbound written inline under "outbounds", with its download
    /// and upload ratios and count. A leg written as a share link is
    /// parsed here; a leg written as profile remarks is resolved
    /// against the profiles registered in the context (the context
    /// builder registers a bond profile's remark legs). A leg that
    /// cannot be resolved or cannot be a leg is left out and the
    /// ratios are re-split evenly over the legs that remain, so the
    /// generated config still loads; with no legs left the outbound
    /// carries an empty list and the core reports the missing legs.
    /// </summary>
    private void FillBondOutbound(Outbound4Sbox outbound)
    {
        var protocolExtra = _node.GetProtocolExtra();
        var legLines = BondFmt.SplitLegs(protocolExtra.BondLegs);
        var counts = BondFmt.EffectiveCounts(protocolExtra, legLines.Count);
        var download = counts == null
            ? null
            : BondFmt.EffectiveRatios(protocolExtra.BondDownloadRatios, counts);
        var upload = counts == null
            ? null
            : BondFmt.EffectiveRatios(protocolExtra.BondUploadRatios, counts);

        var legs = new JsonArray();
        var keptCounts = new List<int>();
        for (var i = 0; i < legLines.Count; i++)
        {
            var legProfile = ResolveBondLeg(legLines[i]);
            if (legProfile == null || !BondFmt.IsLegType(legProfile))
            {
                Logging.SaveLog(
                    $"Bond leg {i + 1} of {_node.Remarks} cannot be used: {legLines[i]}");
                continue;
            }
            var legOutbounds = new CoreConfigSingboxService(
                context with { Node = legProfile })
                .BuildProxyOutbounds($"bond-leg-{i + 1}");
            // Serialize as the concrete outbound type: the generated
            // JSON context has no metadata for the base class, so
            // serializing through it would produce nothing.
            if (legOutbounds is not [Outbound4Sbox legOutbound]
                || JsonUtils.ParseJson(JsonUtils.Serialize(legOutbound, false))
                    is not JsonObject legObject)
            {
                Logging.SaveLog(
                    $"Bond leg {i + 1} of {_node.Remarks} does not expand to one outbound");
                continue;
            }
            var count = counts?[i] ?? 1;
            keptCounts.Add(count);
            legs.Add(new JsonObject
            {
                ["outbound"] = legObject,
                ["download_ratio"] = download?[i] ?? 0,
                ["upload_ratio"] = upload?[i] ?? 0,
                ["count"] = count,
            });
        }

        // Ratios written for legs that were dropped, or no usable
        // stored ratios, would not add up to 100; split evenly over
        // the legs that remain when that is representable.
        if (legs.Count != legLines.Count || download == null || upload == null)
        {
            var even = BondFmt.EffectiveRatios(null, keptCounts);
            if (even != null)
            {
                for (var i = 0; i < legs.Count; i++)
                {
                    var leg = (JsonObject)legs[i]!;
                    if (legs.Count != legLines.Count || download == null)
                    {
                        leg["download_ratio"] = even[i];
                    }
                    if (legs.Count != legLines.Count || upload == null)
                    {
                        leg["upload_ratio"] = even[i];
                    }
                }
            }
        }
        outbound.outbounds = legs;
    }

    private ProfileItem? ResolveBondLeg(string legLine)
    {
        if (BondFmt.IsLinkLeg(legLine))
        {
            return FmtHandler.ResolveConfig(legLine, out _);
        }
        return context.AllProxiesMap.Values.FirstOrDefault(profile =>
            profile.IndexId != _node.IndexId
            && profile.Remarks.Equals(legLine, StringComparison.Ordinal));
    }

    /// <summary>
    /// Fill a dnstt/masterdns/soar outbound from the profile. These
    /// outbounds have no server fields: the tunnel domain and the resolver
    /// list address the server. Resolvers default to "auto" discovery,
    /// which the core requires at least one entry for; with the smart
    /// pool off, masterdns cannot discover, so "auto" becomes well-known
    /// public resolvers. The pool itself is on by core default, so only
    /// an explicit off is emitted.
    /// </summary>
    private void FillDnsTunnelOutbound(Outbound4Sbox outbound)
    {
        var protocolExtra = _node.GetProtocolExtra();
        outbound.server = null;
        outbound.server_port = null;

        var resolvers = DnsTunnelFmt.SplitList(protocolExtra.DnsResolvers);
        if (resolvers.Count == 0)
        {
            resolvers = ["auto"];
        }
        if (_node.ConfigType == EConfigType.MasterDNS
            && protocolExtra.DnsSmartPool == false
            && resolvers.Contains("auto"))
        {
            resolvers = resolvers
                .Where(resolver => resolver != "auto")
                .Concat(["8.8.8.8", "1.1.1.1", "9.9.9.9"])
                .Distinct()
                .ToList();
        }
        outbound.resolvers = resolvers;
        outbound.smart_pool = protocolExtra.DnsSmartPool == false ? false : null;

        switch (_node.ConfigType)
        {
            case EConfigType.DNSTT:
                outbound.domain = _node.Address;
                outbound.pubkey = _node.Password;
                outbound.record_type = protocolExtra.DnsttRecordType.NullIfEmpty();
                outbound.utls = protocolExtra.DnsttUtls.NullIfEmpty();
                outbound.mtu = protocolExtra.DnsttMtu > 0 ? protocolExtra.DnsttMtu : null;
                outbound.rps = protocolExtra.DnsttRps > 0 ? protocolExtra.DnsttRps : null;
                outbound.dnstt_compat = protocolExtra.DnsttCompat == true ? true : null;
                break;

            case EConfigType.MasterDNS:
                outbound.domains = DnsTunnelFmt.SplitList(_node.Address);
                outbound.encryption = protocolExtra.MasterDnsEncryption.NullIfEmpty() ?? "xor";
                outbound.key = outbound.encryption == "none"
                    ? null
                    : _node.Password.NullIfEmpty();
                outbound.mode = protocolExtra.MasterDnsMode.NullIfEmpty() ?? "socks5";
                outbound.balancing = protocolExtra.MasterDnsBalancing.NullIfEmpty();
                outbound.packet_duplication = protocolExtra.MasterDnsPacketDuplication > 0
                    ? protocolExtra.MasterDnsPacketDuplication : null;
                break;

            case EConfigType.Soar:
                outbound.domain = _node.Address;
                outbound.public_key = _node.Password;
                outbound.tcp = protocolExtra.SoarTcp.NullIfEmpty();
                break;
        }
    }

    /// <summary>
    /// Writable state folder for a serverless outbound (Psiphon server
    /// lists, Tor data), generated under the app config folder at
    /// config time and keyed by profile so profiles never share state.
    /// The profile itself stores no path.
    /// </summary>
    private string ServerlessDataDirectory(string kind)
    {
        var profileKey = new string((_node.IndexId ?? string.Empty)
            .Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
            .ToArray());
        if (profileKey.IsNullOrEmpty())
        {
            profileKey = "default";
        }
        return Path.Combine(Utils.GetConfigPath(kind), profileKey);
    }

    private void FillEndpoint(Endpoints4Sbox endpoint)
    {
        try
        {
            var protocolExtra = _node.GetProtocolExtra();

            endpoint.type = Global.ProtocolTypes[_node.ConfigType];

            switch (_node.ConfigType)
            {
                case EConfigType.WireGuard:
                    {
                        endpoint.server = null;
                        endpoint.server_port = null;
                        endpoint.address = Utils.String2List(protocolExtra.WgInterfaceAddress)?.Select(s => s.Trim()).ToList() ?? ["172.16.0.2/32"];
                        var peer = new Peer4Sbox
                        {
                            public_key = protocolExtra.WgPublicKey ?? string.Empty,
                            pre_shared_key = protocolExtra.WgPresharedKey,
                            reserved = Utils.String2List(protocolExtra.WgReserved)?.Select(s => s.Trim()).Select(int.Parse).ToList(),
                            address = _node.Address,
                            port = _node.Port,
                            allowed_ips = ["0.0.0.0/0", "::/0"],
                        };
                        endpoint.private_key = _node.Password;
                        endpoint.mtu = protocolExtra.WgMtu > 0 ? protocolExtra.WgMtu : Global.TunMtus.First();
                        endpoint.peers = [peer];
                        break;
                    }
                case EConfigType.MASQUE:
                    {
                        endpoint.type = "masque-client";
                        endpoint.server = _node.Address;
                        endpoint.server_port = _node.Port;
                        endpoint.username = _node.Username;
                        endpoint.password = _node.Password;
                        endpoint.path = protocolExtra?.MasquePath.NullIfEmpty();
                        if (!string.IsNullOrEmpty(protocolExtra?.MasqueHeaders))
                        {
                            var headers = Utils.ParseHeaders(protocolExtra.MasqueHeaders)
                                .GroupBy(x => x.Item1, StringComparer.OrdinalIgnoreCase)
                                .ToDictionary(
                                    g => g.Key,
                                    g => g.Select(x => x.Item2).ToList(),
                                    StringComparer.OrdinalIgnoreCase
                                );
                            endpoint.headers = headers.Count > 0 ? headers : null;
                        }
                        endpoint.address = Utils.String2List(protocolExtra.WarpAddress)?.Select(s => s.Trim()).ToList();
                        FillOutboundTls(endpoint);
                        break;
                    }
                case EConfigType.WARP:
                    {
                        // WARP is an endpoint, not an outbound. The core
                        // registers a free account by itself and keeps
                        // the device in its cache file, keyed by
                        // unique_identifier; the profile key keeps the
                        // same device across runs and tags. server and
                        // server_port only carry a custom Cloudflare
                        // endpoint; "auto"/"auto4"/"auto6" and an empty
                        // address leave the choice to Cloudflare.
                        endpoint.server = WarpFmt.IsAutoAddress(_node.Address)
                            ? null : _node.Address.TrimEx();
                        endpoint.server_port = endpoint.server.IsNotEmpty() && _node.Port > 0
                            ? _node.Port : null;
                        endpoint.mode = WarpFmt.NormalizeMode(protocolExtra.WarpMode);
                        endpoint.mtu = protocolExtra.WarpMtu > 0 ? protocolExtra.WarpMtu : null;
                        endpoint.unique_identifier = _node.IndexId.IsNotEmpty()
                            ? $"v2rayn-{_node.IndexId}" : null;
                        if (protocolExtra.WarpLicense.IsNotEmpty())
                        {
                            endpoint.profile = new JsonObject
                            {
                                ["license"] = protocolExtra.WarpLicense.TrimEx(),
                            };
                        }
                        endpoint.noise = BuildWarpNoise(protocolExtra, out var noisePreset);
                        if (protocolExtra.WarpScanner == true || noisePreset.IsNotEmpty())
                        {
                            endpoint.scanner = new JsonObject { ["enabled"] = true };
                            if (noisePreset.IsNotEmpty())
                            {
                                // ifpm values like dns/sip/stun name a
                                // scanner noise preset, not a fake-packet
                                // mode; the scanner searches with it.
                                endpoint.scanner["search_noise"] = true;
                                endpoint.scanner["noise_presets"] = new JsonArray(noisePreset);
                            }
                        }
                        var vhttp = WarpFmt.NormalizeVhttp(protocolExtra.WarpVhttp);
                        if (endpoint.mode == "masque"
                            || (vhttp.IsNotEmpty() && endpoint.mode is not ("wg" or "awg")))
                        {
                            // An empty masque object is dropped by the
                            // core, so defaults are written explicitly.
                            endpoint.masque = vhttp.IsNotEmpty() && vhttp != "auto"
                                ? new JsonObject { ["vhttp"] = vhttp }
                                : new JsonObject { ["enabled"] = true };
                        }
                        break;
                    }
                case EConfigType.AmneziaWG:
                    {
                        // Like the wireguard endpoint, with the awg
                        // obfuscation block and the peer key spelled
                        // preshared_key.
                        endpoint.server = null;
                        endpoint.server_port = null;
                        endpoint.address = Utils.String2List(protocolExtra.WgInterfaceAddress)?.Select(s => s.Trim()).ToList() ?? ["10.8.0.2/32"];
                        endpoint.private_key = _node.Password;
                        endpoint.mtu = protocolExtra.WgMtu > 0 ? protocolExtra.WgMtu : null;
                        endpoint.peers =
                        [
                            new Peer4Sbox
                            {
                                public_key = protocolExtra.WgPublicKey ?? string.Empty,
                                preshared_key = protocolExtra.WgPresharedKey,
                                reserved = ParseReserved(protocolExtra.WgReserved),
                                address = _node.Address,
                                port = _node.Port,
                                allowed_ips = Utils.String2List(protocolExtra.AwgAllowedIps)?.Select(s => s.Trim()).ToList()
                                    ?? ["0.0.0.0/0", "::/0"],
                                persistent_keepalive_interval = protocolExtra.AwgKeepalive > 0
                                    ? protocolExtra.AwgKeepalive : null,
                            },
                        ];
                        endpoint.awg = BuildAwgBlock(protocolExtra);
                        break;
                    }
                case EConfigType.OpenVPN:
                    {
                        // The core requires a tls object in TLS mode
                        // and takes the .ovpn cipher as
                        // data_ciphers_fallback there; the plain
                        // cipher field is static-key mode only.
                        endpoint.server = _node.Address;
                        endpoint.server_port = _node.Port > 0 ? _node.Port : 1194;
                        endpoint.network = OpenVpnFmt.NormalizeNetwork(protocolExtra.OvpnNetwork);
                        endpoint.username = _node.Username.NullIfEmpty();
                        endpoint.password = _node.Password.NullIfEmpty();
                        endpoint.mtu = protocolExtra.OvpnMtu > 0 ? protocolExtra.OvpnMtu : null;
                        endpoint.auth = protocolExtra.OvpnAuth.NullIfEmpty();
                        endpoint.data_ciphers = Utils.String2List(protocolExtra.OvpnDataCiphers?
                            .Replace(':', ','))?.Select(s => s.Trim()).ToList();
                        endpoint.data_ciphers_fallback = protocolExtra.OvpnCipher.NullIfEmpty();
                        var extraServers = OpenVpnFmt.SplitServers(protocolExtra.OvpnServers);
                        if (extraServers.Count > 0)
                        {
                            endpoint.servers =
                            [
                                new JsonObject
                                {
                                    ["server"] = endpoint.server,
                                    ["server_port"] = endpoint.server_port,
                                },
                                .. extraServers.Select(server => new JsonObject
                                {
                                    ["server"] = server.Host,
                                    ["server_port"] = server.Port,
                                    ["network"] = server.Proto.NullIfEmpty(),
                                }),
                            ];
                            endpoint.server = null;
                            endpoint.server_port = null;
                        }
                        endpoint.tls = new Tls4Sbox
                        {
                            server_name = _node.Sni.NullIfEmpty(),
                            server_name_type = _node.Sni.IsNotEmpty() ? "name" : null,
                            certificate = MaterialList(protocolExtra.OvpnCa),
                            client_certificate = MaterialList(protocolExtra.OvpnCert),
                            client_key = MaterialList(protocolExtra.OvpnKey),
                            remote_certificate_tls = protocolExtra.OvpnRemoteCertTls.NullIfEmpty(),
                            control_wrap = BuildOpenVpnControlWrap(protocolExtra),
                        };
                        break;
                    }
                case EConfigType.OpenConnect:
                    {
                        // The server field is the whole server URL
                        // authority; there is no server_port.
                        var path = protocolExtra.OcPath?.TrimEx();
                        endpoint.server = $"{FormatHost(_node.Address)}:{(_node.Port > 0 ? _node.Port : 443)}"
                            + (path.IsNotEmpty() ? (path.StartsWith('/') ? path : "/" + path) : string.Empty);
                        endpoint.server_port = null;
                        endpoint.flavor = OpenConnectFmt.NormalizeFlavor(protocolExtra.OcFlavor);
                        endpoint.username = _node.Username.NullIfEmpty();
                        endpoint.password = _node.Password.NullIfEmpty();
                        endpoint.auth_group = protocolExtra.OcAuthGroup.NullIfEmpty();
                        endpoint.cookie = protocolExtra.OcCookie.NullIfEmpty();
                        endpoint.camouflage_secret = protocolExtra.OcCamouflageSecret.NullIfEmpty();
                        endpoint.no_udp = protocolExtra.OcNoUdp == true ? true : null;
                        endpoint.base_mtu = protocolExtra.OcBaseMtu > 0 ? protocolExtra.OcBaseMtu : null;
                        if (protocolExtra.OcTotpSecret.IsNotEmpty())
                        {
                            endpoint.token = new JsonObject
                            {
                                ["mode"] = "totp",
                                ["secret"] = protocolExtra.OcTotpSecret.TrimEx(),
                            };
                        }
                        if (_node.Sni.IsNotEmpty() || _node.GetAllowInsecure()
                            || protocolExtra.OcPin.IsNotEmpty() || protocolExtra.OcCa.IsNotEmpty()
                            || protocolExtra.OcClientCert.IsNotEmpty())
                        {
                            endpoint.tls = new Tls4Sbox
                            {
                                server_name = _node.Sni.NullIfEmpty(),
                                insecure = _node.GetAllowInsecure() ? true : null,
                                peer_fingerprint = protocolExtra.OcPin.IsNotEmpty()
                                    ? [protocolExtra.OcPin.TrimEx()] : null,
                                certificate_authority = MaterialList(protocolExtra.OcCa),
                                client_certificate = MaterialList(protocolExtra.OcClientCert),
                                client_key = MaterialList(protocolExtra.OcClientKey),
                            };
                        }
                        break;
                    }
                case EConfigType.IKEv2:
                    {
                        endpoint.server = _node.Address;
                        endpoint.server_port = _node.Port > 0 ? _node.Port : 500;
                        endpoint.transport = Ikev2Fmt.NormalizeTransport(protocolExtra.IkeTransport);
                        endpoint.username = _node.Username.NullIfEmpty();
                        endpoint.password = _node.Password.NullIfEmpty();
                        endpoint.pre_shared_key = protocolExtra.IkePsk.NullIfEmpty();
                        endpoint.local_id = protocolExtra.IkeLocalId.NullIfEmpty();
                        endpoint.remote_id = protocolExtra.IkeRemoteId.NullIfEmpty();
                        endpoint.certificate = MaterialList(protocolExtra.IkeCa);
                        endpoint.client_certificate = MaterialList(protocolExtra.IkeClientCert);
                        endpoint.client_key = MaterialList(protocolExtra.IkeClientKey);
                        break;
                    }
                case EConfigType.SSTP:
                    {
                        // SSTP always runs inside TLS, so the tls
                        // block is always on; fragment follows the
                        // global fragment setting like other TLS
                        // outbounds.
                        endpoint.server = _node.Address;
                        endpoint.server_port = _node.Port > 0 ? _node.Port : 443;
                        endpoint.username = _node.Username.NullIfEmpty();
                        endpoint.password = _node.Password.NullIfEmpty();
                        endpoint.auth_methods = Utils.String2List(
                            SstpFmt.NormalizeAuthMethods(protocolExtra.SstpAuthMethods));
                        endpoint.mppe = protocolExtra.SstpMppe == true ? true : null;
                        endpoint.host = protocolExtra.SstpHost.NullIfEmpty();
                        endpoint.path = protocolExtra.SstpPath.NullIfEmpty();
                        endpoint.identity = protocolExtra.SstpIdentity.NullIfEmpty();
                        endpoint.tls = new Tls4Sbox
                        {
                            enabled = true,
                            server_name = _node.Sni.NullIfEmpty(),
                            insecure = _node.GetAllowInsecure(),
                            certificate = MaterialList(protocolExtra.SstpCa),
                            client_certificate = MaterialList(protocolExtra.SstpClientCert),
                            client_key = MaterialList(protocolExtra.SstpClientKey),
                            fragment = _config.CoreBasicItem.EnableFragment == true
                                ? new Fragment4Sbox { segment = true, record = true }
                                : null,
                        };
                        break;
                    }
                case EConfigType.Tailscale:
                    {
                        // Serverless: the state directory is
                        // generated per profile under the app config
                        // folder, never stored in the profile.
                        endpoint.server = null;
                        endpoint.server_port = null;
                        endpoint.state_directory = ServerlessDataDirectory("tailscale");
                        endpoint.auth_key = protocolExtra.TsAuthKey.NullIfEmpty();
                        endpoint.control_url = protocolExtra.TsControlUrl.NullIfEmpty();
                        endpoint.hostname = protocolExtra.TsHostname.NullIfEmpty();
                        endpoint.ephemeral = protocolExtra.TsEphemeral == true ? true : null;
                        endpoint.accept_routes = protocolExtra.TsAcceptRoutes == true ? true : null;
                        endpoint.exit_node = protocolExtra.TsExitNode.NullIfEmpty();
                        endpoint.exit_node_allow_lan_access = protocolExtra.TsExitNodeAllowLan == true ? true : null;
                        endpoint.advertise_routes = Utils.String2List(protocolExtra.TsAdvertiseRoutes)?
                            .Select(s => s.Trim()).ToList();
                        endpoint.advertise_exit_node = protocolExtra.TsAdvertiseExitNode == true ? true : null;
                        endpoint.advertise_tags = Utils.String2List(protocolExtra.TsAdvertiseTags)?
                            .Select(s => s.Trim()).ToList();
                        break;
                    }
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private static List<int>? ParseReserved(string? reserved)
    {
        var parts = Utils.String2List(reserved);
        if (parts == null)
        {
            return null;
        }
        var values = new List<int>();
        foreach (var part in parts)
        {
            if (!int.TryParse(part.Trim(), out var value))
            {
                return null;
            }
            values.Add(value);
        }
        return values.Count > 0 ? values : null;
    }

    /// <summary>
    /// The awg obfuscation block; omitted entirely when no value is
    /// set, which the core reads as plain WireGuard framing.
    /// </summary>
    private static JsonObject? BuildAwgBlock(ProtocolExtraItem extra)
    {
        var block = new JsonObject();
        void AddInt(string key, int? value)
        {
            if (value > 0)
            {
                block[key] = value.Value;
            }
        }
        void AddText(string key, string? value)
        {
            if (value.IsNotEmpty())
            {
                block[key] = value.TrimEx();
            }
        }
        AddInt("jc", extra.AwgJc);
        AddInt("jmin", extra.AwgJmin);
        AddInt("jmax", extra.AwgJmax);
        AddInt("s1", extra.AwgS1);
        AddInt("s2", extra.AwgS2);
        AddInt("s3", extra.AwgS3);
        AddInt("s4", extra.AwgS4);
        AddText("h1", extra.AwgH1);
        AddText("h2", extra.AwgH2);
        AddText("h3", extra.AwgH3);
        AddText("h4", extra.AwgH4);
        AddText("i1", extra.AwgI1);
        AddText("i2", extra.AwgI2);
        AddText("i3", extra.AwgI3);
        AddText("i4", extra.AwgI4);
        AddText("i5", extra.AwgI5);
        return block.Count > 0 ? block : null;
    }

    /// <summary>
    /// PEM or static-key text as the core's listable material field:
    /// one entry per line.
    /// </summary>
    private static List<string>? MaterialList(string? material)
    {
        if (material.IsNullOrEmpty())
        {
            return null;
        }
        var lines = material.Replace("\r\n", "\n").Split('\n')
            .Select(line => line.TrimEnd())
            .Where(line => line.IsNotEmpty())
            .ToList();
        return lines.Count > 0 ? lines : null;
    }

    /// <summary>
    /// GooseRelay list fields are multiline in the editor, so entries may
    /// be separated by newlines, spaces, semicolons, or commas. Deployment
    /// URLs reduce to their ID. The generic list splitter removes line
    /// breaks, which would concatenate newline-separated entries.
    /// </summary>
    private static List<string>? GooseList(string? value)
    {
        if (value.IsNullOrEmpty())
        {
            return null;
        }
        var entries = Regex.Split(value, @"[,;\s]+")
            .Select(entry => entry.Trim())
            .Where(entry => entry.IsNotEmpty())
            .Select(entry =>
            {
                var marker = "/macros/s/";
                var start = entry.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
                if (start < 0)
                {
                    return entry;
                }
                var rest = entry[(start + marker.Length)..];
                var end = rest.IndexOf('/');
                return end >= 0 ? rest[..end] : rest;
            })
            .Where(entry => entry.IsNotEmpty())
            .Distinct()
            .ToList();
        return entries.Count > 0 ? entries : null;
    }

    private static JsonObject? BuildOpenVpnControlWrap(ProtocolExtraItem extra)
    {
        var (type, key) = extra.OvpnTlsAuthKey.IsNotEmpty()
            ? ("tls_auth", extra.OvpnTlsAuthKey)
            : extra.OvpnTlsCryptKey.IsNotEmpty()
                ? ("tls_crypt", extra.OvpnTlsCryptKey)
                : extra.OvpnTlsCryptV2Key.IsNotEmpty()
                    ? ("tls_crypt_v2", extra.OvpnTlsCryptV2Key)
                    : (null, null);
        if (type == null || key == null)
        {
            return null;
        }
        var wrap = new JsonObject
        {
            ["type"] = type,
            ["key"] = new JsonArray(MaterialList(key)!.Select(line => (JsonNode)line).ToArray()),
        };
        // Direction is a tls-auth notion only in the core.
        var direction = OpenVpnFmt.NormalizeKeyDirection(extra.OvpnKeyDirection);
        if (type == "tls_auth" && direction.IsNotEmpty())
        {
            wrap["direction"] = direction;
        }
        return wrap;
    }

    private static string FormatHost(string address)
    {
        var host = address.TrimEx();
        return Utils.IsIpv6(host) && !host.StartsWith('[') ? $"[{host}]" : host;
    }

    /// <summary>
    /// The warp endpoint noise block from the profile's ifp/ifps/ifpd/
    /// ifpm values. m4 is the core's default fake packet (short header
    /// plus random bytes), random is raw random bytes and quic/quic-mimic
    /// send QUIC Initials; dns, dns-cloudflare, sip and stun name
    /// scanner noise presets instead and come back in
    /// <paramref name="noisePreset" />.
    /// </summary>
    private static JsonObject? BuildWarpNoise(ProtocolExtraItem protocolExtra, out string? noisePreset)
    {
        noisePreset = null;
        var count = WarpFmt.NormalizeRange(protocolExtra.WarpNoiseCount);
        var size = WarpFmt.NormalizeRange(protocolExtra.WarpNoiseSize);
        var delay = WarpFmt.NormalizeRange(protocolExtra.WarpNoiseDelay);
        var noiseMode = WarpFmt.NormalizeNoiseMode(protocolExtra.WarpNoiseMode);
        if (count.IsNullOrEmpty() && size.IsNullOrEmpty()
            && delay.IsNullOrEmpty() && noiseMode.IsNullOrEmpty())
        {
            return null;
        }

        var fakePacket = new JsonObject { ["enabled"] = true };
        if (count.IsNotEmpty())
        {
            fakePacket["count"] = count;
        }
        if (size.IsNotEmpty())
        {
            fakePacket["size"] = size;
        }
        if (delay.IsNotEmpty())
        {
            fakePacket["delay"] = delay;
        }
        switch (noiseMode)
        {
            case "random":
                fakePacket["mode"] = "raw";
                break;
            case "quic":
            case "quic-mimic":
                fakePacket["mode"] = "quic";
                break;
            case "dns":
                noisePreset = "dns-google";
                break;
            case "dns-cloudflare":
            case "sip":
            case "stun":
                noisePreset = noiseMode;
                break;
        }
        return new JsonObject { ["fake_packet"] = fakePacket };
    }

    private void FillOutboundMux(Outbound4Sbox outbound)
    {
        try
        {
            var muxItem = _node.GetMuxExtra()?.SingBox ?? new();
            var muxEnabled = muxItem.Enabled ?? false;
            if (!muxEnabled)
            {
                return;
            }
            var muxProtocol = muxItem.Protocol;
            if (!Global.SingboxMuxs.Contains(muxProtocol))
            {
                muxProtocol = Global.SingboxMuxs.First();
            }
            var connectionsMode = muxItem?.MaxConnections is > 0 || muxItem?.MaxStreams is not > 0;
            var mux = new Multiplex4Sbox()
            {
                enabled = true,
                protocol = muxProtocol!,
                padding = muxItem.Padding,
            };
            if (connectionsMode)
            {
                mux.max_connections = muxItem.MaxConnections;
                mux.min_streams = muxItem.MinStreams;
            }
            else
            {
                mux.max_streams = muxItem.MaxStreams;
            }
            outbound.multiplex = mux;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private void FillOutboundTls(BaseServer4Sbox server, bool force = false)
    {
        try
        {
            if (!force
                && _node.StreamSecurity is not (Global.StreamSecurityReality or Global.StreamSecurity))
            {
                return;
            }
            // These protocols have no TLS object in the outbound; shadowquic
            // carries its server name in the outbound server_name field instead.
            // A ShadowTLS profile's main outbound is the inner Shadowsocks
            // outbound, which has no TLS object either; the companion
            // ShadowTLS outbound is filled with force set. DNS tunnels
            // carry no TLS object either (dnstt's utls field is a plain
            // fingerprint name for DoH/DoT resolvers), so there is no
            // ClientHello to fragment. Psiphon, Tor and WARP have no
            // TLS object either; their tunnels are the core's own.
            if (!force
                && _node.ConfigType is EConfigType.Shadowsocks or EConfigType.SOCKS or EConfigType.WireGuard
                or EConfigType.Snell or EConfigType.Mieru or EConfigType.Sudoku
                or EConfigType.SSH or EConfigType.ShadowQUIC or EConfigType.GooseRelay
                or EConfigType.ShadowTLS
                or EConfigType.DNSTT or EConfigType.MasterDNS or EConfigType.Soar
                or EConfigType.Psiphon or EConfigType.Tor or EConfigType.WARP
                or EConfigType.AmneziaWG or EConfigType.OpenVPN or EConfigType.OpenConnect
                or EConfigType.IKEv2 or EConfigType.SSTP or EConfigType.Tailscale
                or EConfigType.Bond or EConfigType.Call)
            {
                return;
            }
            var serverName = string.Empty;
            if (_node.Sni.IsNotEmpty())
            {
                serverName = _node.Sni;
            }
            else
            {
                var host = _node.GetNetwork() switch
                {
                    nameof(ETransport.raw) => _node.GetTransportExtra().Host,
                    nameof(ETransport.ws) => _node.GetTransportExtra().Host,
                    nameof(ETransport.httpupgrade) => _node.GetTransportExtra().Host,
                    nameof(ETransport.xhttp) => _node.GetTransportExtra().Host,
                    nameof(ETransport.grpc) => _node.GetTransportExtra().GrpcAuthority,
                    _ => null,
                };
                serverName = Utils.String2List(host)?.First();
            }
            var tls = new Tls4Sbox()
            {
                enabled = true,
                server_name = serverName,
                insecure = _node.GetAllowInsecure(),
                alpn = _node.GetAlpn(),
            };
            // sing-box rejects fragment on naive outbounds; QUIC-based
            // trusttunnel/juicity TLS has no ClientHello to fragment either.
            // The ShadowTLS handshake is relayed to the handshake server
            // as-is, so it is not fragmented either.
            if (_config.CoreBasicItem.EnableFragment == true
                && _node.ConfigType is not (EConfigType.Naive or EConfigType.TrustTunnel or EConfigType.Juicity
                    or EConfigType.ShadowTLS))
            {
                tls.fragment = new()
                {
                    segment = true,
                    record = true,
                };
            }
            if (_node.Fingerprint.IsNotEmpty())
            {
                tls.utls = new Utls4Sbox()
                {
                    enabled = true,
                    fingerprint = _node.Fingerprint.IsNullOrEmpty() ? _config.CoreBasicItem.DefFingerprint : _node.Fingerprint
                };
            }
            if (_node.StreamSecurity == Global.StreamSecurity)
            {
                var certs = CertPemManager.ParsePemChain(_node.Cert);
                if (certs.Count > 0)
                {
                    tls.certificate = certs;
                    tls.insecure = false;
                }
                else if (!_node.CertSha.IsNullOrEmpty())
                {
                    // NOTE: `insecure` option redundant when `certificate_sha256` is set (forced true)

                    // NOTE: This skips standard chain/hostname checks,
                    // matches only the leaf certificate, and accepts any single hash hit.
                    tls.certificate_sha256 = _node.CertSha
                        .Split(',', StringSplitOptions.RemoveEmptyEntries)
                        .Select(s => CertPemManager.TryHexToBase64(s.Trim(), out var b64) ? b64 : null)
                        .Where(s => !s.IsNullOrEmpty())
                        .ToList();
                }
            }
            else if (_node.StreamSecurity == Global.StreamSecurityReality)
            {
                tls.reality = new Reality4Sbox()
                {
                    enabled = true,
                    public_key = _node.PublicKey,
                    short_id = _node.ShortId
                };
                tls.insecure = false;
            }
            // The core only supports ECH on ShadowTLS version 2.
            var echSupported = _node.ConfigType != EConfigType.ShadowTLS
                || _node.GetProtocolExtra().ShadowTlsVersion == 2;
            var (ech, _) = ParseEchParam(_node.EchConfigList);
            if (ech is not null && echSupported)
            {
                tls.ech = ech;
            }
            server.tls = tls;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private void FillOutboundTransport(Outbound4Sbox outbound)
    {
        try
        {
            var transport = new Transport4Sbox();
            var transportExtra = _node.GetTransportExtra();
            var useragent = _config.CoreBasicItem.DefUserAgent ?? string.Empty;
            var useragentValue = Global.RawHttpUserAgentTexts.GetValueOrDefault(useragent, useragent);

            switch (_node.GetNetwork())
            {
                case nameof(ETransport.raw):   //http
                    if (transportExtra.RawHeaderType == Global.RawHeaderHttp)
                    {
                        transport.type = nameof(ETransport.http);
                        transport.host = transportExtra.Host.IsNullOrEmpty()
                            ? null
                            : JsonUtils.SerializeToArray(Utils.String2List(transportExtra.Host));
                        transport.path = transportExtra.Path.NullIfEmpty();
                        if (!useragentValue.IsNullOrEmpty())
                        {
                            transport.headers ??= new();
                            transport.headers.UserAgent = useragentValue;
                        }
                    }
                    break;

                case nameof(ETransport.ws):
                    transport.type = nameof(ETransport.ws);
                    var wsPath = transportExtra.Path;

                    // Parse eh and ed parameters from path using regex
                    if (!wsPath.IsNullOrEmpty())
                    {
                        // Keep the '?' or '&' in front of "ed" out of the match, so removing it
                        // leaves "/ws?ed=2048&key=value" as "/ws?key=value", not "/ws&key=value".
                        var edRegex = new Regex(@"(?<=[?&])ed=(\d+)&?");
                        var edMatch = edRegex.Match(wsPath);
                        if (edMatch.Success && int.TryParse(edMatch.Groups[1].Value, out var edValue))
                        {
                            transport.max_early_data = edValue;
                            transport.early_data_header_name = "Sec-WebSocket-Protocol";

                            wsPath = edRegex.Replace(wsPath, "");
                            wsPath = wsPath.TrimEnd('&').TrimEnd('?');
                        }

                        var ehRegex = new Regex(@"[?&]eh=([^&]+)");
                        var ehMatch = ehRegex.Match(wsPath);
                        if (ehMatch.Success)
                        {
                            transport.early_data_header_name = Uri.UnescapeDataString(ehMatch.Groups[1].Value);
                        }
                    }

                    transport.path = wsPath.NullIfEmpty();
                    if (transportExtra.Host.IsNotEmpty())
                    {
                        transport.headers = new()
                        {
                            Host = transportExtra.Host
                        };
                    }
                    if (!useragentValue.IsNullOrEmpty())
                    {
                        transport.headers ??= new();
                        transport.headers.UserAgent = useragentValue;
                    }
                    break;

                case nameof(ETransport.httpupgrade):
                    transport.type = nameof(ETransport.httpupgrade);
                    transport.path = transportExtra.Path.NullIfEmpty();
                    transport.host = transportExtra.Host.NullIfEmpty();
                    if (!useragentValue.IsNullOrEmpty())
                    {
                        transport.headers ??= new();
                        transport.headers.UserAgent = useragentValue;
                    }

                    break;

                case nameof(ETransport.grpc):
                    transport.type = nameof(ETransport.grpc);
                    transport.service_name = transportExtra.GrpcServiceName;
                    transport.idle_timeout = _config.GrpcItem.IdleTimeout?.ToString("##s");
                    transport.ping_timeout = _config.GrpcItem.HealthCheckTimeout?.ToString("##s");
                    transport.permit_without_stream = _config.GrpcItem.PermitWithoutStream;
                    break;

                default:
                    break;
            }
            if (transport.type != null)
            {
                outbound.transport = transport;
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private List<Outbound4Sbox> BuildSelectorOutbounds(List<string> proxyTags, string baseTagName = Global.ProxyTag)
    {
        var multipleLoad = _node.GetProtocolExtra().MultipleLoad ?? EMultipleLoad.LeastPing;
        var outUrltest = new Outbound4Sbox
        {
            type = "urltest",
            tag = $"{baseTagName}-auto",
            outbounds = new JsonArray(proxyTags
                .Select(tag => (JsonNode)JsonValue.Create(tag)).ToArray()),
            interrupt_exist_connections = false,
        };

        if (multipleLoad == EMultipleLoad.Fallback)
        {
            outUrltest.tolerance = 5000;
        }

        // Add selector outbound (manual selection)
        var outSelector = new Outbound4Sbox
        {
            type = "selector",
            tag = baseTagName,
            outbounds = new JsonArray(proxyTags
                .Select(tag => (JsonNode)JsonValue.Create(tag)).ToArray()),
            interrupt_exist_connections = false,
        };
        ((JsonArray)outSelector.outbounds).Insert(0, JsonValue.Create(outUrltest.tag));

        return [outSelector, outUrltest];
    }

    private List<BaseServer4Sbox> BuildOutboundsList(string baseTagName = Global.ProxyTag)
    {
        var nodes = new List<ProfileItem>();
        foreach (var nodeId in Utils.String2List(_node.GetProtocolExtra().ChildItems) ?? [])
        {
            if (context.AllProxiesMap.TryGetValue(nodeId, out var node))
            {
                nodes.Add(node);
            }
        }
        var resultOutbounds = new List<BaseServer4Sbox>();
        for (var i = 0; i < nodes.Count; i++)
        {
            var node = nodes[i];
            var currentTag = $"{baseTagName}-{i + 1}-{node.Remarks}";

            if (nodes.Count == 1)
            {
                currentTag = baseTagName;
            }

            if (node.ConfigType.IsGroupType())
            {
                var childProfiles = new CoreConfigSingboxService(context with { Node = node, }).BuildGroupProxyOutbounds(currentTag);
                resultOutbounds.AddRange(childProfiles);
                continue;
            }
            var outbounds = new CoreConfigSingboxService(context with { Node = node, }).BuildProxyOutbounds(currentTag);
            resultOutbounds.AddRange(outbounds);
        }
        return resultOutbounds;
    }

    private List<BaseServer4Sbox> BuildChainOutboundsList(string baseTagName = Global.ProxyTag)
    {
        var nodes = new List<ProfileItem>();
        foreach (var nodeId in Utils.String2List(_node.GetProtocolExtra().ChildItems) ?? [])
        {
            if (context.AllProxiesMap.TryGetValue(nodeId, out var node))
            {
                nodes.Add(node);
            }
        }
        // Based on actual network flow instead of data packets
        var nodesReverse = nodes.AsEnumerable().Reverse().ToList();
        var resultOutbounds = new List<BaseServer4Sbox>();
        for (var i = 0; i < nodesReverse.Count; i++)
        {
            var node = nodesReverse[i];
            var currentTag = i == 0 ? baseTagName : $"chain-{baseTagName}-{i}-{node.Remarks}";
            var dialerProxyTag = i != nodesReverse.Count - 1 ? $"chain-{baseTagName}-{i + 1}-{nodesReverse[i + 1].Remarks}" : null;
            if (node.ConfigType.IsGroupType())
            {
                var childProfiles = new CoreConfigSingboxService(context with { Node = node, }).BuildGroupProxyOutbounds(currentTag);
                if (!dialerProxyTag.IsNullOrEmpty())
                {
                    var chainEndNodes =
                        childProfiles.Where(n => n?.detour.IsNullOrEmpty() ?? true);
                    foreach (var chainEndNode in chainEndNodes)
                    {
                        chainEndNode.detour = dialerProxyTag;
                    }
                }
                if (i != 0)
                {
                    var chainStartNodes = childProfiles.Where(n => n.tag.StartsWith(currentTag)).ToList();
                    if (chainStartNodes.Count == 1)
                    {
                        foreach (var existedChainEndNode in resultOutbounds.Where(n => n.detour == currentTag))
                        {
                            existedChainEndNode.detour = chainStartNodes.First().tag;
                        }
                    }
                    else if (chainStartNodes.Count > 1)
                    {
                        var existedChainNodes = CloneOutbounds(resultOutbounds);
                        resultOutbounds.Clear();
                        var j = 0;
                        foreach (var chainStartNode in chainStartNodes)
                        {
                            var existedChainNodesClone = CloneOutbounds(existedChainNodes);
                            foreach (var existedChainNode in existedChainNodesClone)
                            {
                                var cloneTag = $"{existedChainNode.tag}-clone-{j + 1}";
                                existedChainNode.tag = cloneTag;
                            }
                            for (var k = 0; k < existedChainNodesClone.Count; k++)
                            {
                                var existedChainNode = existedChainNodesClone[k];
                                var previousDialerProxyTag = existedChainNode.detour;
                                var nextTag = k + 1 < existedChainNodesClone.Count
                                    ? existedChainNodesClone[k + 1].tag
                                    : chainStartNode.tag;
                                existedChainNode.detour = (previousDialerProxyTag == currentTag)
                                    ? chainStartNode.tag
                                    : nextTag;
                                resultOutbounds.Add(existedChainNode);
                            }
                            j++;
                        }
                    }
                }
                resultOutbounds.AddRange(childProfiles);
                continue;
            }
            var outbounds = new CoreConfigSingboxService(context with { Node = node, }).BuildProxyOutbounds(currentTag);

            if (!dialerProxyTag.IsNullOrEmpty())
            {
                // The chain dialer sits behind the profile's outermost
                // outbound: the companion for ShadowTLS and the DNS
                // tunnels, the profile outbound itself otherwise. A DNS
                // tunnel companion ignores its detour in the core (the
                // resolver queries go out directly), so a chain through
                // another proxy does not carry the tunnel queries.
                outbounds[^1].detour = dialerProxyTag;
            }

            resultOutbounds.AddRange(outbounds);
        }
        return resultOutbounds;
    }

    private List<BaseServer4Sbox> CloneOutbounds(List<BaseServer4Sbox> source)
    {
        if (source is not { Count: > 0 })
        {
            return [];
        }

        var result = new List<BaseServer4Sbox>(source.Count);
        foreach (var item in source)
        {
            BaseServer4Sbox? clone = null;
            if (item is Outbound4Sbox outbound)
            {
                clone = JsonUtils.DeepCopy(outbound);
            }
            else if (item is Endpoints4Sbox endpoint)
            {
                clone = JsonUtils.DeepCopy(endpoint);
            }
            if (clone is null)
            {
                continue;
            }
            result.Add(clone);
            if (context.CustomOutboundMap.ContainsKey(item))
            {
                context.CustomOutboundMap[clone] = context.CustomOutboundMap[item];
            }
        }
        return result;
    }

    private static void FillRangeProxy(List<BaseServer4Sbox> servers, SingboxConfig singboxConfig, bool prepend = true)
    {
        try
        {
            if (servers is null || servers.Count <= 0)
            {
                return;
            }
            var outbounds = servers.OfType<Outbound4Sbox>().ToList();
            var endpoints = servers.OfType<Endpoints4Sbox>().ToList();
            singboxConfig.endpoints ??= [];
            if (prepend)
            {
                singboxConfig.outbounds.InsertRange(0, outbounds);
                singboxConfig.endpoints.InsertRange(0, endpoints);
            }
            else
            {
                singboxConfig.outbounds.AddRange(outbounds);
                singboxConfig.endpoints.AddRange(endpoints);
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private static (Ech4Sbox? ech, Server4Sbox? dnsServer) ParseEchParam(string? echConfig)
    {
        if (echConfig.IsNullOrEmpty())
        {
            return (null, null);
        }
        if (!echConfig.Contains("://"))
        {
            return (new Ech4Sbox()
            {
                enabled = true,
                config = [$"-----BEGIN ECH CONFIGS-----\n" +
                          $"{echConfig}\n" +
                          $"-----END ECH CONFIGS-----"],
            }, null);
        }
        var idx = echConfig.IndexOf('+');
        var queryServerName = idx > 0 ? echConfig[..idx] : null;
        var echDnsServer = idx > 0 ? echConfig[(idx + 1)..] : echConfig;
        return (new Ech4Sbox()
        {
            enabled = true,
            query_server_name = queryServerName,
        }, ParseDnsAddress(echDnsServer));
    }
}
