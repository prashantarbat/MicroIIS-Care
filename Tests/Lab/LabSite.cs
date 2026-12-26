using System.Net;
using System.Net.Sockets;
using Microsoft.Web.Administration;

namespace MicronIISSSLManager.LabTests;

/// <summary>
/// A temporary IIS site with one plain HTTP binding, used as the lab target. The site is removed
/// and its folder deleted on dispose, so a failed test leaves nothing behind for the next run.
/// </summary>
internal sealed class LabSite : IDisposable
{
    private readonly long _siteId;

    public string Name { get; }
    public long SiteId => _siteId;
    public int Port { get; }
    public string Root { get; }

    private LabSite(string name, long siteId, int port, string root)
    {
        Name = name;
        _siteId = siteId;
        Port = port;
        Root = root;
    }

    public static LabSite Create()
    {
        var name = "MicronLab-" + Guid.NewGuid().ToString("N")[..10];
        var root = Path.Combine(Path.GetTempPath(), name);
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "index.html"),
            "<!doctype html><html><body>MICRON IIS lab</body></html>");

        var port = FreePort();
        using var manager = new ServerManager();
        var site = manager.Sites.Add(name, "http", $"*:{port}:", root);
        manager.CommitChanges();

        try
        {
            // Start the shared application pool too; a stopped pool serves 503, not the rewrite rule.
            var poolName = site.Applications["/"].ApplicationPoolName;
            var pool = manager.ApplicationPools[poolName];
            if (pool is not null && pool.State != ObjectState.Started)
                pool.Start();

            site.Start();
        }
        catch
        {
            manager.Sites.Remove(site);
            manager.CommitChanges();
            Directory.Delete(root, recursive: true);
            throw;
        }

        return new LabSite(name, site.Id, port, root);
    }

    public static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public void Dispose()
    {
        try
        {
            using var manager = new ServerManager();
            var site = manager.Sites.FirstOrDefault(s => s.Id == _siteId)
                       ?? manager.Sites.FirstOrDefault(s => s.Name == Name);
            if (site is not null)
            {
                manager.Sites.Remove(site);
                manager.CommitChanges();
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or IOException)
        {
            // Cleanup is best effort; Reset-IisLab.cmd removes leftovers.
        }

        try
        {
            if (Directory.Exists(Root))
                Directory.Delete(Root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Cleanup is best effort.
        }
    }
}
