namespace ServiceLib.Models.Entities;

public class ProfileItem
{
    private ProtocolExtraItem? _protocolExtraCache;
    private TransportExtraItem? _transportExtraCache;
    private MuxExtraItem? _muxExtraCache;

    public ProfileItem()
    {
        IndexId = string.Empty;
        ConfigType = EConfigType.VMess;
        ConfigVersion = 4;
        Subid = string.Empty;
        Address = string.Empty;
        Port = 0;
        Password = string.Empty;
        Username = string.Empty;
        Network = string.Empty;
        Remarks = string.Empty;
        StreamSecurity = string.Empty;
        AllowInsecure = string.Empty;
    }

    #region function

    public string GetSummary()
    {
        var summary = $"[{ConfigType.ToString()}] ";
        if (IsComplex())
        {
            summary += $"[{CoreType.ToString()}]{Remarks}";
        }
        else
        {
            var arrAddr = Address.Contains(':') ? Address.Split(':') : Address.Split('.');
            var addr = arrAddr.Length switch
            {
                > 2 => $"{arrAddr.First()}***{arrAddr.Last()}",
                > 1 => $"***{arrAddr.Last()}",
                _ => Address
            };
            summary += $"{Remarks}({addr}:{Port})";
        }
        return summary;
    }

    public List<string>? GetAlpn()
    {
        return Alpn.IsNullOrEmpty() ? null : Utils.String2List(Alpn);
    }

    public string GetNetwork()
    {
        if (Network.IsNullOrEmpty() || !Global.Networks.Contains(Network))
        {
            return Global.DefaultNetwork;
        }
        return Network.TrimEx();
    }

    public bool IsComplex()
    {
        return ConfigType.IsComplexType();
    }

    public bool IsValid()
    {
        if (IsComplex() || ConfigType == EConfigType.Outbound)
        {
            return true;
        }

        // DNS tunnels are addressed by tunnel domain and server key, not
        // by a dial target: the port carries no meaning and resolvers fall
        // back to discovery ("auto") when none are written.
        if (Global.DnsTunnelConfigType.Contains(ConfigType))
        {
            if (Address.IsNullOrEmpty())
            {
                return false;
            }
            var extra = GetProtocolExtra();
            return ConfigType switch
            {
                EConfigType.MasterDNS => extra.MasterDnsEncryption == "none"
                    || Password.IsNotEmpty(),
                _ => Password.IsNotEmpty(),
            };
        }

        // A Bond profile is addressed by its legs and a Call profile
        // by its platform and join link; neither has an address or
        // port, but both have required fields of their own. A bond
        // leg written as a share link must parse to a type that can
        // be a leg; a leg written as profile remarks can only be
        // checked where the profiles are known, at config time.
        if (ConfigType == EConfigType.Bond)
        {
            var extra = GetProtocolExtra();
            var legs = BondFmt.SplitLegs(extra.BondLegs);
            if (legs.Count == 0)
            {
                return false;
            }
            foreach (var leg in legs.Where(BondFmt.IsLinkLeg))
            {
                var legItem = FmtHandler.ResolveConfig(leg, out _);
                if (legItem == null || !BondFmt.IsLegType(legItem)
                    || !legItem.IsValid())
                {
                    return false;
                }
            }
            var counts = BondFmt.EffectiveCounts(extra, legs.Count);
            return counts != null
                && BondFmt.EffectiveRatios(extra.BondDownloadRatios, counts) != null
                && BondFmt.EffectiveRatios(extra.BondUploadRatios, counts) != null;
        }

        if (ConfigType == EConfigType.Call)
        {
            var extra = GetProtocolExtra();
            return CallFmt.NormalizePlatform(extra.CallPlatform) != null
                && extra.CallJoinLink.IsNotEmpty()
                && CallFmt.IsModeValid(
                    CallFmt.NormalizePlatform(extra.CallPlatform),
                    CallFmt.NormalizeMode(extra.CallMode))
                && CallFmt.IsCredentialsPathValid(extra.CallCredentialsPath);
        }

        // Psiphon, Tor and WARP connect to a network the core reaches
        // by itself; there is no server, so an empty address and port
        // are valid. WARP may carry a custom endpoint, whose port is
        // optional too.
        if (Global.ServerlessConfigType.Contains(ConfigType))
        {
            return Port is >= 0 and < 65536;
        }

        // GooseRelay dials a Google front address; an empty address means
        // the core default, so only the port is required.
        if ((Address.IsNullOrEmpty() && ConfigType != EConfigType.GooseRelay)
            || Port is <= 0 or >= 65536)
        {
            return false;
        }

        if (ConfigType == EConfigType.GooseRelay
            && (Password.IsNullOrEmpty() || GetProtocolExtra().GooseScriptKeys.IsNullOrEmpty()))
        {
            return false;
        }

        switch (ConfigType)
        {
            case EConfigType.VMess:
                if (Password.IsNullOrEmpty() || !Utils.IsGuidByParse(Password))
                {
                    return false;
                }

                break;

            case EConfigType.VLESS:
                if (Password.IsNullOrEmpty() || (!Utils.IsGuidByParse(Password) && Password.Length > 30))
                {
                    return false;
                }

                if (!Global.Flows.Contains(GetProtocolExtra().Flow ?? string.Empty))
                {
                    return false;
                }

                break;

            case EConfigType.Shadowsocks:
                if (Password.IsNullOrEmpty())
                {
                    return false;
                }

                if (string.IsNullOrEmpty(GetProtocolExtra().SsMethod)
                    || !Global.SsSecuritiesInSingbox.Contains(GetProtocolExtra().SsMethod))
                {
                    return false;
                }

                break;

            case EConfigType.ShadowTLS:
                // Both layers need a password: the ShadowTLS password and
                // the inner Shadowsocks password.
                if (Password.IsNullOrEmpty()
                    || GetProtocolExtra().ShadowTlsInnerPassword.IsNullOrEmpty())
                {
                    return false;
                }

                break;

            case EConfigType.ShadowsocksR:
                if (Password.IsNullOrEmpty() || GetProtocolExtra().SsrMethod.IsNullOrEmpty())
                {
                    return false;
                }

                break;

            case EConfigType.AmneziaWG:
                // The password is the private key; the peer public key
                // and the tunnel interface address are required too.
                if (Password.IsNullOrEmpty()
                    || GetProtocolExtra().WgPublicKey.IsNullOrEmpty()
                    || GetProtocolExtra().WgInterfaceAddress.IsNullOrEmpty())
                {
                    return false;
                }

                break;

            case EConfigType.OpenConnect:
                // A login needs a username, a session cookie, or a
                // client certificate.
                if (Username.IsNullOrEmpty()
                    && GetProtocolExtra().OcCookie.IsNullOrEmpty()
                    && GetProtocolExtra().OcClientCert.IsNullOrEmpty())
                {
                    return false;
                }

                break;

            case EConfigType.IKEv2:
                // EAP username/password, a pre-shared key, or a
                // client certificate.
                if (Username.IsNullOrEmpty()
                    && GetProtocolExtra().IkePsk.IsNullOrEmpty()
                    && GetProtocolExtra().IkeClientCert.IsNullOrEmpty())
                {
                    return false;
                }

                break;

            case EConfigType.SSTP:
                if (Username.IsNullOrEmpty()
                    && GetProtocolExtra().SstpClientCert.IsNullOrEmpty())
                {
                    return false;
                }

                break;
        }

        if ((ConfigType is EConfigType.VLESS or EConfigType.Trojan)
            && StreamSecurity == Global.StreamSecurityReality
            && PublicKey.IsNullOrEmpty())
        {
            return false;
        }

        return true;
    }

    public ProtocolExtraItem GetProtocolExtra()
    {
        return _protocolExtraCache ??= JsonUtils.Deserialize<ProtocolExtraItem>(ProtoExtra) ?? new ProtocolExtraItem();
    }

    public void SetProtocolExtra(ProtocolExtraItem extraItem)
    {
        _protocolExtraCache = extraItem;
        ProtoExtra = JsonUtils.Serialize(extraItem, false);
    }

    public TransportExtraItem GetTransportExtra()
    {
        return _transportExtraCache ??= JsonUtils.Deserialize<TransportExtraItem>(TransportExtra) ?? new TransportExtraItem();
    }

    public void SetTransportExtra(TransportExtraItem transportExtra)
    {
        _transportExtraCache = transportExtra;
        TransportExtra = JsonUtils.Serialize(transportExtra, false);
    }

    public MuxExtraItem GetMuxExtra()
    {
        return _muxExtraCache ??= JsonUtils.Deserialize<MuxExtraItem>(MuxExtra) ?? new MuxExtraItem();
    }

    public void SetMuxExtra(MuxExtraItem muxExtra)
    {
        _muxExtraCache = muxExtra;
        MuxExtra = JsonUtils.Serialize(muxExtra, false);
    }

    public bool GetAllowInsecure()
    {
        return AllowInsecure == Global.StringTrue;
    }

    #endregion function

    [PrimaryKey]
    public string IndexId { get; set; }

    public EConfigType ConfigType { get; set; }
    public ECoreType? CoreType { get; set; }
    public int ConfigVersion { get; set; }
    public string Subid { get; set; }
    public bool IsSub { get; set; } = true;
    public int? PreSocksPort { get; set; }
    public bool DisplayLog { get; set; } = true;
    public string Remarks { get; set; }
    public string Address { get; set; }
    public int Port { get; set; }
    public string Password { get; set; }
    public string Username { get; set; }
    public string Network { get; set; }

    [Obsolete("Use TransportExtra.RawHeaderType/XhttpMode/GrpcMode/KcpHeaderType instead.")]
    public string HeaderType { get; set; }

    [Obsolete("Use TransportExtra.Host/GrpcAuthority instead.")]
    public string RequestHost { get; set; }

    [Obsolete("Use TransportExtra.Path/GrpcServiceName/KcpSeed instead.")]
    public string Path { get; set; }

    public string StreamSecurity { get; set; }
    public string AllowInsecure { get; set; }
    public string Sni { get; set; }
    public string Alpn { get; set; } = string.Empty;
    public string Fingerprint { get; set; }
    public string PublicKey { get; set; }
    public string ShortId { get; set; }
    public string SpiderX { get; set; }
    public string Mldsa65Verify { get; set; }

    [Obsolete("Use TransportExtra.XhttpExtra instead.")]
    public string Extra { get; set; }

    [Obsolete("Use MuxExtraItem.Xray(/SingBox).Enabled instead.")]
    public bool? MuxEnabled { get; set; }
    public string Cert { get; set; }
    public string CertSha { get; set; }
    public string EchConfigList { get; set; }
    public string VerifyPeerCertByName { get; set; }
    public string Finalmask { get; set; }

    public string ProtoExtra { get; set; }
    public string TransportExtra { get; set; }
    public string MuxExtra { get; set; }

    [Obsolete("Use ProtocolExtraItem.Ports instead.")]
    public string Ports { get; set; }

    [Obsolete("Use ProtocolExtraItem.AlterId instead.")]
    public int AlterId { get; set; }

    [Obsolete("Use ProtocolExtraItem.Flow instead.")]
    public string Flow { get; set; }

    [Obsolete("Use ProfileItem.Password instead.")]
    public string Id { get; set; }

    [Obsolete("Use ProtocolExtraItem.xxx instead.")]
    public string Security { get; set; }
}
