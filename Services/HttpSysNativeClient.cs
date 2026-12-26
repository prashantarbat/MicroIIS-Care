using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Pure C# Win32 HTTP Server API (<c>httpapi.dll</c>) client for querying, updating, and removing
/// HTTP.sys SSL certificate bindings directly in kernel configuration without spawning <c>netsh.exe</c>.
/// </summary>
internal static class HttpSysNativeClient
{
    private const uint HttpInitializeConfig = 0x00000002;
    private const uint NoError = 0;
    private const uint ErrorInsufficientBuffer = 122;
    private const uint ErrorNoMoreItems = 259;
    private const uint ErrorNotFound = 1168;
    private const uint ErrorAlreadyExists = 183;

    private enum HttpServiceConfigId
    {
        IpListenList = 0,
        SslCertInfo = 1,
        UrlAclInfo = 2,
        Timeout = 3,
        SslSniCertInfo = 4,
        SslCcsCertInfo = 5
    }

    private enum HttpServiceConfigQueryType
    {
        Exact = 0,
        Next = 1
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpApiVersion
    {
        public ushort MajorVersion;
        public ushort MinorVersion;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SockAddrStorage
    {
        public fixed byte Data[128];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslKey
    {
        public IntPtr pIpPort;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslSniKey
    {
        public SockAddrStorage IpPort;
        public IntPtr Host;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslCcsKey
    {
        public SockAddrStorage LocalAddress;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslParam
    {
        public uint SslHashLength;
        public IntPtr pSslHash;
        public Guid AppId;
        public IntPtr pSslCertStoreName;
        public uint DefaultCertCheckMode;
        public uint DefaultRevocationFreshnessTime;
        public uint DefaultRevocationUrlRetrievalTimeout;
        public IntPtr pDefaultSslCtlIdentifier;
        public IntPtr pDefaultSslCtlStoreName;
        public uint DefaultFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslQuery
    {
        public HttpServiceConfigQueryType QueryDesc;
        public HttpServiceConfigSslKey KeyDesc;
        public uint dwToken;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslSet
    {
        public HttpServiceConfigSslKey KeyDesc;
        public HttpServiceConfigSslParam ParamDesc;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslSniQuery
    {
        public HttpServiceConfigQueryType QueryDesc;
        public HttpServiceConfigSslSniKey KeyDesc;
        public uint dwToken;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslSniSet
    {
        public HttpServiceConfigSslSniKey KeyDesc;
        public HttpServiceConfigSslParam ParamDesc;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslCcsQuery
    {
        public HttpServiceConfigQueryType QueryDesc;
        public HttpServiceConfigSslCcsKey KeyDesc;
        public uint dwToken;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpServiceConfigSslCcsSet
    {
        public HttpServiceConfigSslCcsKey KeyDesc;
        public HttpServiceConfigSslParam ParamDesc;
    }

    public static bool TryReadAll(out IReadOnlyList<HttpSysSslMapping> mappings, out string error)
    {
        var list = new List<HttpSysSslMapping>();
        error = "";

        var version = new HttpApiVersion { MajorVersion = 2, MinorVersion = 0 };
        uint initCode;
        try
        {
            initCode = HttpInitialize(version, HttpInitializeConfig, IntPtr.Zero);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            mappings = Array.Empty<HttpSysSslMapping>();
            error = ex.Message;
            return false;
        }

        if (initCode != NoError)
        {
            mappings = Array.Empty<HttpSysSslMapping>();
            error = $"HttpInitialize failed with Win32 error {initCode}.";
            return false;
        }

        try
        {
            if (!TryQueryIpBindings(list, out error))
            {
                mappings = Array.Empty<HttpSysSslMapping>();
                return false;
            }

            // SNI and CCS config IDs are optional on older OS versions; ignore unsupported-id error 87/50 cleanly.
            TryQuerySniBindings(list);
            TryQueryCcsBindings(list);

            mappings = list;
            return true;
        }
        finally
        {
            _ = HttpTerminate(HttpInitializeConfig, IntPtr.Zero);
        }
    }

    public static bool TrySetMapping(
        string key,
        byte[] hashBytes,
        string storeName,
        Guid appId,
        out bool supported,
        out string error)
    {
        supported = true;
        error = "";

        if (!TryParseEndpoint(key, out var isIpBinding, out var ip, out var hostName, out var port))
        {
            supported = false;
            error = $"'{key}' is not a supported IP:port or hostname:port endpoint.";
            return false;
        }

        var version = new HttpApiVersion { MajorVersion = 2, MinorVersion = 0 };
        uint initCode;
        try
        {
            initCode = HttpInitialize(version, HttpInitializeConfig, IntPtr.Zero);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            supported = false;
            error = ex.Message;
            return false;
        }

        if (initCode != NoError)
        {
            error = $"HttpInitialize failed with Win32 error {initCode}.";
            return false;
        }

        var pHash = Marshal.AllocHGlobal(hashBytes.Length);
        Marshal.Copy(hashBytes, 0, pHash, hashBytes.Length);
        var pStore = Marshal.StringToHGlobalUni(storeName);
        var pSockAddr = IntPtr.Zero;
        var pHost = IntPtr.Zero;
        var pSet = IntPtr.Zero;

        try
        {
            var param = new HttpServiceConfigSslParam
            {
                SslHashLength = (uint)hashBytes.Length,
                pSslHash = pHash,
                AppId = appId,
                pSslCertStoreName = pStore
            };

            if (isIpBinding)
            {
                var sockBytes = EncodeSockAddr(ip!, port);
                pSockAddr = Marshal.AllocHGlobal(128);
                Marshal.Copy(sockBytes, 0, pSockAddr, sockBytes.Length);

                var setStruct = new HttpServiceConfigSslSet
                {
                    KeyDesc = new HttpServiceConfigSslKey { pIpPort = pSockAddr },
                    ParamDesc = param
                };
                var size = Marshal.SizeOf<HttpServiceConfigSslSet>();
                pSet = Marshal.AllocHGlobal(size);
                Marshal.StructureToPtr(setStruct, pSet, false);

                var rc = HttpSetServiceConfiguration(IntPtr.Zero, HttpServiceConfigId.SslCertInfo, pSet, (uint)size, IntPtr.Zero);
                if (rc == ErrorAlreadyExists)
                {
                    _ = HttpDeleteServiceConfiguration(IntPtr.Zero, HttpServiceConfigId.SslCertInfo, pSet, (uint)size, IntPtr.Zero);
                    rc = HttpSetServiceConfiguration(IntPtr.Zero, HttpServiceConfigId.SslCertInfo, pSet, (uint)size, IntPtr.Zero);
                }
                if (rc != NoError)
                {
                    error = $"HttpSetServiceConfiguration (IP:port) failed with Win32 error {rc}.";
                    return false;
                }
                return true;
            }
            else
            {
                var sockBytes = EncodeSockAddr(IPAddress.Any, port);
                pHost = Marshal.StringToHGlobalUni(hostName);
                var sniKey = new HttpServiceConfigSslSniKey { Host = pHost };
                unsafe
                {
                    Marshal.Copy(sockBytes, 0, (IntPtr)sniKey.IpPort.Data, sockBytes.Length);
                }

                var setStruct = new HttpServiceConfigSslSniSet
                {
                    KeyDesc = sniKey,
                    ParamDesc = param
                };
                var size = Marshal.SizeOf<HttpServiceConfigSslSniSet>();
                pSet = Marshal.AllocHGlobal(size);
                Marshal.StructureToPtr(setStruct, pSet, false);

                var rc = HttpSetServiceConfiguration(IntPtr.Zero, HttpServiceConfigId.SslSniCertInfo, pSet, (uint)size, IntPtr.Zero);
                if (rc == ErrorAlreadyExists)
                {
                    _ = HttpDeleteServiceConfiguration(IntPtr.Zero, HttpServiceConfigId.SslSniCertInfo, pSet, (uint)size, IntPtr.Zero);
                    rc = HttpSetServiceConfiguration(IntPtr.Zero, HttpServiceConfigId.SslSniCertInfo, pSet, (uint)size, IntPtr.Zero);
                }
                if (rc != NoError)
                {
                    error = $"HttpSetServiceConfiguration (SNI) failed with Win32 error {rc}.";
                    return false;
                }
                return true;
            }
        }
        finally
        {
            if (pSet != IntPtr.Zero) Marshal.FreeHGlobal(pSet);
            if (pHost != IntPtr.Zero) Marshal.FreeHGlobal(pHost);
            if (pSockAddr != IntPtr.Zero) Marshal.FreeHGlobal(pSockAddr);
            Marshal.FreeHGlobal(pStore);
            Marshal.FreeHGlobal(pHash);
            _ = HttpTerminate(HttpInitializeConfig, IntPtr.Zero);
        }
    }

    public static bool TryDeleteMapping(string key, out bool supported, out string error)
    {
        supported = true;
        error = "";

        if (!TryParseEndpoint(key, out var isIpBinding, out var ip, out var hostName, out var port))
        {
            supported = false;
            error = $"'{key}' cannot be deleted natively.";
            return false;
        }

        var version = new HttpApiVersion { MajorVersion = 2, MinorVersion = 0 };
        uint initCode;
        try
        {
            initCode = HttpInitialize(version, HttpInitializeConfig, IntPtr.Zero);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            supported = false;
            error = ex.Message;
            return false;
        }

        if (initCode != NoError)
        {
            error = $"HttpInitialize failed with Win32 error {initCode}.";
            return false;
        }

        var pSockAddr = IntPtr.Zero;
        var pHost = IntPtr.Zero;
        var pSet = IntPtr.Zero;
        try
        {
            if (isIpBinding)
            {
                var sockBytes = EncodeSockAddr(ip!, port);
                pSockAddr = Marshal.AllocHGlobal(128);
                Marshal.Copy(sockBytes, 0, pSockAddr, sockBytes.Length);
                var delStruct = new HttpServiceConfigSslSet
                {
                    KeyDesc = new HttpServiceConfigSslKey { pIpPort = pSockAddr }
                };
                var size = Marshal.SizeOf<HttpServiceConfigSslSet>();
                pSet = Marshal.AllocHGlobal(size);
                Marshal.StructureToPtr(delStruct, pSet, false);

                var rc = HttpDeleteServiceConfiguration(IntPtr.Zero, HttpServiceConfigId.SslCertInfo, pSet, (uint)size, IntPtr.Zero);
                if (rc is NoError or ErrorNotFound)
                    return true;
                error = $"HttpDeleteServiceConfiguration failed with Win32 error {rc}.";
                return false;
            }
            else
            {
                var sockBytes = EncodeSockAddr(IPAddress.Any, port);
                pHost = Marshal.StringToHGlobalUni(hostName);
                var sniKey = new HttpServiceConfigSslSniKey { Host = pHost };
                unsafe
                {
                    Marshal.Copy(sockBytes, 0, (IntPtr)sniKey.IpPort.Data, sockBytes.Length);
                }
                var delStruct = new HttpServiceConfigSslSniSet { KeyDesc = sniKey };
                var size = Marshal.SizeOf<HttpServiceConfigSslSniSet>();
                pSet = Marshal.AllocHGlobal(size);
                Marshal.StructureToPtr(delStruct, pSet, false);

                var rc = HttpDeleteServiceConfiguration(IntPtr.Zero, HttpServiceConfigId.SslSniCertInfo, pSet, (uint)size, IntPtr.Zero);
                if (rc is NoError or ErrorNotFound)
                    return true;
                error = $"HttpDeleteServiceConfiguration (SNI) failed with Win32 error {rc}.";
                return false;
            }
        }
        finally
        {
            if (pSet != IntPtr.Zero) Marshal.FreeHGlobal(pSet);
            if (pHost != IntPtr.Zero) Marshal.FreeHGlobal(pHost);
            if (pSockAddr != IntPtr.Zero) Marshal.FreeHGlobal(pSockAddr);
            _ = HttpTerminate(HttpInitializeConfig, IntPtr.Zero);
        }
    }

    private static bool TryQueryIpBindings(List<HttpSysSslMapping> list, out string error)
    {
        error = "";
        var querySize = Marshal.SizeOf<HttpServiceConfigSslQuery>();
        var pQuery = Marshal.AllocHGlobal(querySize);
        try
        {
            uint token = 0;
            while (true)
            {
                var query = new HttpServiceConfigSslQuery
                {
                    QueryDesc = HttpServiceConfigQueryType.Next,
                    dwToken = token
                };
                Marshal.StructureToPtr(query, pQuery, false);

                var rc = HttpQueryServiceConfiguration(
                    IntPtr.Zero, HttpServiceConfigId.SslCertInfo,
                    pQuery, (uint)querySize, IntPtr.Zero, 0, out var needed, IntPtr.Zero);

                if (rc == ErrorNoMoreItems)
                    return true;
                if (rc != ErrorInsufficientBuffer && rc != NoError)
                {
                    error = $"HttpQueryServiceConfiguration (SSL) failed with Win32 error {rc}.";
                    return false;
                }

                var pOut = Marshal.AllocHGlobal((int)needed);
                try
                {
                    rc = HttpQueryServiceConfiguration(
                        IntPtr.Zero, HttpServiceConfigId.SslCertInfo,
                        pQuery, (uint)querySize, pOut, needed, out _, IntPtr.Zero);
                    if (rc == ErrorNoMoreItems)
                        return true;
                    if (rc != NoError)
                    {
                        error = $"HttpQueryServiceConfiguration (SSL) failed with Win32 error {rc}.";
                        return false;
                    }

                    var set = Marshal.PtrToStructure<HttpServiceConfigSslSet>(pOut);
                    var rawSock = new byte[128];
                    if (set.KeyDesc.pIpPort != IntPtr.Zero)
                        Marshal.Copy(set.KeyDesc.pIpPort, rawSock, 0, 28);

                    var endpoint = DecodeSockAddrEndpoint(rawSock, out var port);
                    list.Add(BuildMapping(HttpSysMappingKind.IpPort, endpoint, port, set.ParamDesc));
                }
                finally
                {
                    Marshal.FreeHGlobal(pOut);
                }
                token++;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pQuery);
        }
    }

    private static void TryQuerySniBindings(List<HttpSysSslMapping> list)
    {
        var querySize = Marshal.SizeOf<HttpServiceConfigSslSniQuery>();
        var pQuery = Marshal.AllocHGlobal(querySize);
        try
        {
            uint token = 0;
            while (true)
            {
                var query = new HttpServiceConfigSslSniQuery
                {
                    QueryDesc = HttpServiceConfigQueryType.Next,
                    dwToken = token
                };
                Marshal.StructureToPtr(query, pQuery, false);

                var rc = HttpQueryServiceConfiguration(
                    IntPtr.Zero, HttpServiceConfigId.SslSniCertInfo,
                    pQuery, (uint)querySize, IntPtr.Zero, 0, out var needed, IntPtr.Zero);
                if (rc != ErrorInsufficientBuffer && rc != NoError)
                    return;

                var pOut = Marshal.AllocHGlobal((int)needed);
                try
                {
                    rc = HttpQueryServiceConfiguration(
                        IntPtr.Zero, HttpServiceConfigId.SslSniCertInfo,
                        pQuery, (uint)querySize, pOut, needed, out _, IntPtr.Zero);
                    if (rc != NoError)
                        return;

                    var set = Marshal.PtrToStructure<HttpServiceConfigSslSniSet>(pOut);
                    var rawSock = new byte[128];
                    unsafe
                    {
                        Marshal.Copy((IntPtr)set.KeyDesc.IpPort.Data, rawSock, 0, 28);
                    }
                    _ = DecodeSockAddrEndpoint(rawSock, out var port);
                    var host = Marshal.PtrToStringUni(set.KeyDesc.Host)?.Trim() ?? "";
                    if (host.Length > 0)
                        list.Add(BuildMapping(HttpSysMappingKind.HostnamePort, $"{host}:{port}", port, set.ParamDesc));
                }
                finally
                {
                    Marshal.FreeHGlobal(pOut);
                }
                token++;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pQuery);
        }
    }

    private static void TryQueryCcsBindings(List<HttpSysSslMapping> list)
    {
        var querySize = Marshal.SizeOf<HttpServiceConfigSslCcsQuery>();
        var pQuery = Marshal.AllocHGlobal(querySize);
        try
        {
            uint token = 0;
            while (true)
            {
                var query = new HttpServiceConfigSslCcsQuery
                {
                    QueryDesc = HttpServiceConfigQueryType.Next,
                    dwToken = token
                };
                Marshal.StructureToPtr(query, pQuery, false);

                var rc = HttpQueryServiceConfiguration(
                    IntPtr.Zero, HttpServiceConfigId.SslCcsCertInfo,
                    pQuery, (uint)querySize, IntPtr.Zero, 0, out var needed, IntPtr.Zero);
                if (rc != ErrorInsufficientBuffer && rc != NoError)
                    return;

                var pOut = Marshal.AllocHGlobal((int)needed);
                try
                {
                    rc = HttpQueryServiceConfiguration(
                        IntPtr.Zero, HttpServiceConfigId.SslCcsCertInfo,
                        pQuery, (uint)querySize, pOut, needed, out _, IntPtr.Zero);
                    if (rc != NoError)
                        return;

                    var set = Marshal.PtrToStructure<HttpServiceConfigSslCcsSet>(pOut);
                    var rawSock = new byte[128];
                    unsafe
                    {
                        Marshal.Copy((IntPtr)set.KeyDesc.LocalAddress.Data, rawSock, 0, 28);
                    }
                    _ = DecodeSockAddrEndpoint(rawSock, out var port);
                    if (port > 0)
                    {
                        list.Add(new HttpSysSslMapping
                        {
                            Key = $"ccs:{port}",
                            Kind = HttpSysMappingKind.CentralCertificateStore,
                            IpAddress = "0.0.0.0",
                            Port = port,
                            ApplicationId = set.ParamDesc.AppId == Guid.Empty ? "" : set.ParamDesc.AppId.ToString("B")
                        });
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pOut);
                }
                token++;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pQuery);
        }
    }

    private static HttpSysSslMapping BuildMapping(HttpSysMappingKind kind, string endpoint, int port, HttpServiceConfigSslParam param)
    {
        var thumb = "";
        if (param.SslHashLength is > 0 and <= 128 && param.pSslHash != IntPtr.Zero)
        {
            var hash = new byte[param.SslHashLength];
            Marshal.Copy(param.pSslHash, hash, 0, hash.Length);
            thumb = Convert.ToHexString(hash);
        }

        var store = param.pSslCertStoreName != IntPtr.Zero
            ? Marshal.PtrToStringUni(param.pSslCertStoreName)?.Trim() ?? ""
            : "";
        if (store.Length == 0)
            store = "My";

        var ipAddress = "";
        var hostName = "";
        if (kind == HttpSysMappingKind.HostnamePort)
        {
            var lastColon = endpoint.LastIndexOf(':');
            hostName = lastColon > 0 ? endpoint[..lastColon].ToLowerInvariant() : endpoint.ToLowerInvariant();
        }
        else if (kind == HttpSysMappingKind.IpPort)
        {
            var lastColon = endpoint.LastIndexOf(':');
            ipAddress = lastColon > 0 ? endpoint[..lastColon] : endpoint;
        }

        return new HttpSysSslMapping
        {
            Key = kind == HttpSysMappingKind.HostnamePort ? endpoint.ToLowerInvariant() : endpoint,
            Kind = kind,
            IpAddress = ipAddress,
            HostName = hostName,
            Port = port,
            CertificateThumbprint = thumb,
            StoreName = store,
            ApplicationId = param.AppId == Guid.Empty ? "" : param.AppId.ToString("B")
        };
    }

    internal static bool TryParseEndpoint(string key, out bool isIpBinding, out IPAddress? ip, out string hostName, out int port)
    {
        isIpBinding = false;
        ip = null;
        hostName = "";
        port = 0;

        if (string.IsNullOrWhiteSpace(key) || key.StartsWith("ccs:", StringComparison.OrdinalIgnoreCase))
            return false;

        var sep = key.LastIndexOf(':');
        if (sep <= 0 || !int.TryParse(key[(sep + 1)..], out port) || port is <= 0 or > 65535)
            return false;

        var host = key[..sep].Trim();
        var cleanIp = host.Trim('[', ']');
        if (cleanIp is "*" or "+")
        {
            isIpBinding = true;
            ip = IPAddress.Any;
            return true;
        }

        if (IPAddress.TryParse(cleanIp, out var parsedIp))
        {
            isIpBinding = true;
            ip = parsedIp;
            return true;
        }

        hostName = host;
        return hostName.Length > 0;
    }

    internal static byte[] EncodeSockAddr(IPAddress ip, int port)
    {
        var buffer = new byte[128];
        var portNetwork = IPAddress.HostToNetworkOrder((short)port);
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            BinaryPrimitives.WriteInt16LittleEndian(buffer.AsSpan(0, 2), 2); // AF_INET
            BinaryPrimitives.WriteInt16LittleEndian(buffer.AsSpan(2, 2), portNetwork);
            ip.TryWriteBytes(buffer.AsSpan(4, 4), out _);
        }
        else
        {
            BinaryPrimitives.WriteInt16LittleEndian(buffer.AsSpan(0, 2), 23); // AF_INET6
            BinaryPrimitives.WriteInt16LittleEndian(buffer.AsSpan(2, 2), portNetwork);
            ip.TryWriteBytes(buffer.AsSpan(8, 16), out _);
        }
        return buffer;
    }

    internal static string DecodeSockAddrEndpoint(ReadOnlySpan<byte> sockBytes, out int port)
    {
        port = 0;
        if (sockBytes.Length < 8)
            return "";

        var family = BinaryPrimitives.ReadInt16LittleEndian(sockBytes[..2]);
        var netPort = BinaryPrimitives.ReadInt16LittleEndian(sockBytes.Slice(2, 2));
        port = (ushort)IPAddress.NetworkToHostOrder(netPort);

        if (family == 2 && sockBytes.Length >= 8)
        {
            var addr = new IPAddress(sockBytes.Slice(4, 4));
            return $"{addr}:{port}";
        }

        if (family == 23 && sockBytes.Length >= 24)
        {
            var addr = new IPAddress(sockBytes.Slice(8, 16));
            return $"[{addr}]:{port}";
        }

        return "";
    }

    [DllImport("httpapi.dll", SetLastError = true)]
    private static extern uint HttpInitialize(HttpApiVersion version, uint flags, IntPtr pReserved);

    [DllImport("httpapi.dll", SetLastError = true)]
    private static extern uint HttpTerminate(uint flags, IntPtr pReserved);

    [DllImport("httpapi.dll", SetLastError = true)]
    private static extern uint HttpQueryServiceConfiguration(
        IntPtr serviceHandle,
        HttpServiceConfigId configId,
        IntPtr pInputConfigInfo,
        uint inputConfigInfoLength,
        IntPtr pOutputConfigInfo,
        uint outputConfigInfoLength,
        out uint pReturnLength,
        IntPtr pOverlapped);

    [DllImport("httpapi.dll", SetLastError = true)]
    private static extern uint HttpSetServiceConfiguration(
        IntPtr serviceHandle,
        HttpServiceConfigId configId,
        IntPtr pConfigInformation,
        uint configInformationLength,
        IntPtr pOverlapped);

    [DllImport("httpapi.dll", SetLastError = true)]
    private static extern uint HttpDeleteServiceConfiguration(
        IntPtr serviceHandle,
        HttpServiceConfigId configId,
        IntPtr pConfigInformation,
        uint configInformationLength,
        IntPtr pOverlapped);
}
