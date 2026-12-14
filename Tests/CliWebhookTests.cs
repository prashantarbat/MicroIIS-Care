using System.Net;
using System.Net.Sockets;
using System.Text;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class CliWebhookTests
{
    [Fact]
    public async Task WebhookPostsTheSummaryAsJson()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        string? body = null;

        var server = Task.Run(() =>
        {
            using var client = listener.AcceptTcpClient();
            using var stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, leaveOpen: true);

            var length = 0;
            string? line;
            while (!string.IsNullOrEmpty(line = reader.ReadLine()))
            {
                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                    length = int.Parse(line.Split(':')[1].Trim());
            }

            var buffer = new char[length];
            var read = 0;
            while (read < length)
                read += reader.Read(buffer, read, length - read);
            body = new string(buffer);

            using var writer = new StreamWriter(stream, Encoding.ASCII, 1024, leaveOpen: true) { NewLine = "\r\n" };
            writer.Write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            writer.Flush();
        });

        var sent = await CliAuditRunner.PostWebhookAsync(
            $"http://127.0.0.1:{port}/hook", new { Critical = 2, Warnings = 3 });

        var received = await Task.WhenAny(server, Task.Delay(TimeSpan.FromSeconds(10))) == server;
        Assert.True(received, "The test listener did not receive the POST.");
        listener.Stop();

        Assert.True(sent);
        Assert.NotNull(body);
        Assert.Contains("\"Critical\":2", body);
        Assert.Contains("\"Warnings\":3", body);
    }

    [Fact]
    public async Task UnreachableWebhookReturnsFalse()
    {
        var sent = await CliAuditRunner.PostWebhookAsync("http://127.0.0.1:1/hook", new { Critical = 0 });

        Assert.False(sent);
    }
}
