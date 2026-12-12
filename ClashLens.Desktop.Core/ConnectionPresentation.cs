using System.Net;

namespace ClashLens.Desktop.Core;

public static class ConnectionPresentation
{
    public static bool IsPrimary(ConnectionRow row) => row.Source == "clash"
        || row.RelatedConnectionIds.Count == 0 && row.TransportRole != "proxy-core" && !IsLoopback(row.Metadata.DestinationIp);

    public static bool IsLoopback(string value) => IPAddress.TryParse(value, out var address)
        && IPAddress.IsLoopback(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address);

    public static string Address(string value, string port)
    {
        if (string.IsNullOrWhiteSpace(value) || value == "<nil>") return "";
        if (string.IsNullOrWhiteSpace(port) || port == "0") return value;
        if (value.EndsWith(":" + port, StringComparison.Ordinal)
            && (!IPAddress.TryParse(value, out _) || value.StartsWith('['))) return value;
        return IPAddress.TryParse(value, out var address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? $"[{value.Trim('[', ']')}]:{port}" : $"{value}:{port}";
    }
}
