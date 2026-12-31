namespace ServiceLib.Handler.Fmt;

public class FmtHandler
{
    private static readonly string _tag = "FmtHandler";

    public static string? GetShareUri(ProfileItem item)
    {
        try
        {
            var url = item.ConfigType switch
            {
                EConfigType.VMess => VmessFmt.ToUri(item),
                EConfigType.Shadowsocks => ShadowsocksFmt.ToUri(item),
                EConfigType.SOCKS => SocksFmt.ToUri(item),
                EConfigType.Trojan => TrojanFmt.ToUri(item),
                EConfigType.VLESS => VLESSFmt.ToUri(item),
                EConfigType.Hysteria2 => Hysteria2Fmt.ToUri(item),
                EConfigType.TUIC => TuicFmt.ToUri(item),
                EConfigType.WireGuard => WireguardFmt.ToUri(item),
                EConfigType.Anytls => AnytlsFmt.ToUri(item),
                EConfigType.Naive => NaiveFmt.ToUri(item),
                EConfigType.Snell => SnellFmt.ToUri(item),
                EConfigType.Mieru => MieruFmt.ToUri(item),
                EConfigType.Sudoku => SudokuFmt.ToUri(item),
                EConfigType.TrustTunnel => TrustTunnelFmt.ToUri(item),
                EConfigType.SSH => SshFmt.ToUri(item),
                EConfigType.ShadowQUIC => ShadowQuicFmt.ToUri(item),
                EConfigType.Juicity => JuicityFmt.ToUri(item),
                EConfigType.GooseRelay => GooseRelayFmt.ToUri(item),
                EConfigType.ShadowTLS => ShadowTlsFmt.ToUri(item),
                EConfigType.ShadowsocksR => ShadowsocksRFmt.ToUri(item),
                EConfigType.DNSTT => DnsttFmt.ToUri(item),
                EConfigType.MasterDNS => MasterDnsFmt.ToUri(item),
                EConfigType.Soar => SoarFmt.ToUri(item),
                EConfigType.Psiphon => PsiphonFmt.ToUri(item),
                EConfigType.Tor => TorFmt.ToUri(item),
                EConfigType.WARP => WarpFmt.ToUri(item),
                EConfigType.AmneziaWG => AmneziaWgFmt.ToUri(item),
                EConfigType.OpenVPN => OpenVpnFmt.ToUri(item),
                EConfigType.OpenConnect => OpenConnectFmt.ToUri(item),
                EConfigType.IKEv2 => Ikev2Fmt.ToUri(item),
                EConfigType.SSTP => SstpFmt.ToUri(item),
                EConfigType.Tailscale => TailscaleFmt.ToUri(item),
                EConfigType.Bond => BondFmt.ToUri(item),
                EConfigType.Call => CallFmt.ToUri(item),
                _ => null,
            };

            return url;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            return string.Empty;
        }
    }

    public static ProfileItem? ResolveConfig(string config, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        try
        {
            var str = config.TrimEx();
            if (str.IsNullOrEmpty())
            {
                msg = ResUI.FailedReadConfiguration;
                return null;
            }

            if (str.StartsWith(Global.ProtocolShares[EConfigType.VMess]))
            {
                return VmessFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Shadowsocks]))
            {
                return ShadowsocksFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.SOCKS])
                    || str.StartsWith(Global.SOCKS5Protocol)
                    || str.StartsWith(Global.SOCKS4Protocol))
            {
                return SocksFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Trojan]))
            {
                return TrojanFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.VLESS]))
            {
                return VLESSFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Hysteria2])
                    || str.StartsWith(Global.Hysteria2ProtocolShare))
            {
                return Hysteria2Fmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.Hysteria2RealmProtocolShare)
                || str.StartsWith(Global.Hysteria2HttpRealmProtocolShare))
            {
                return Hysteria2Fmt.ResolveRealm(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.TUIC]))
            {
                return TuicFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.WireGuard]))
            {
                return WireguardFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Anytls]))
            {
                return AnytlsFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Naive])
                     || str.StartsWith(Global.NaiveHttpsProtocolShare)
                     || str.StartsWith(Global.NaiveQuicProtocolShare))
            {
                return NaiveFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Snell]))
            {
                return SnellFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Mieru])
                     || str.StartsWith(Global.MieruProtocolShare))
            {
                return MieruFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Sudoku]))
            {
                return SudokuFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.TrustTunnel]))
            {
                return TrustTunnelFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.SSH]))
            {
                return SshFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.ShadowQUIC])
                     || str.StartsWith(Global.ShadowQuicProtocolShare))
            {
                return ShadowQuicFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Juicity]))
            {
                return JuicityFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.GooseRelay]))
            {
                return GooseRelayFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.ShadowTLS]))
            {
                return ShadowTlsFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.ShadowsocksR]))
            {
                return ShadowsocksRFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.DNSTT]))
            {
                return DnsttFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.MasterDNS]))
            {
                return MasterDnsFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Soar]))
            {
                return SoarFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Psiphon]))
            {
                return PsiphonFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Tor]))
            {
                return TorFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.WARP]))
            {
                return WarpFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.AmneziaWG])
                     || str.StartsWith(Global.AmneziaWgProtocolShare))
            {
                return AmneziaWgFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.OpenVPN]))
            {
                return OpenVpnFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.OpenConnect]))
            {
                return OpenConnectFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.IKEv2]))
            {
                return Ikev2Fmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.SSTP]))
            {
                return SstpFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Tailscale]))
            {
                return TailscaleFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Bond]))
            {
                return BondFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.ProtocolShares[EConfigType.Call]))
            {
                return CallFmt.Resolve(str, out msg);
            }
            else if (str.StartsWith(Global.DnstProtocolShare))
            {
                return DnstFmt.Resolve(str, out msg);
            }
            else
            {
                msg = ResUI.NonvmessOrssProtocol;
                return null;
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            msg = ResUI.Incorrectconfiguration;
            return null;
        }
    }
}
