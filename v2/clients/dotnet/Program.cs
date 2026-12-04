using System.Net.Http;
using System.Text;

// Synthetic loopback fixture only. No credentials or live payloads.
const int RequestLimit = 4096;
const int ResponseLimit = 16 * 1024;
var utf8 = new UTF8Encoding(false, true);

static async Task<byte[]> ReadBounded(Stream stream, int limit, CancellationToken token)
{
    using var output = new MemoryStream();
    var chunk = new byte[4096];
    while (true)
    {
        int wanted = Math.Min(chunk.Length, limit + 1 - (int)output.Length);
        int n = await stream.ReadAsync(chunk.AsMemory(0, wanted), token);
        if (n == 0) return output.ToArray();
        if (output.Length + n > limit) throw new ArgumentException("fixture byte limit");
        output.Write(chunk, 0, n);
    }
}

using var input = Console.OpenStandardInput();
byte[] raw = await ReadBounded(input, RequestLimit, CancellationToken.None);
_ = utf8.GetCharCount(raw);
using var handler = new SocketsHttpHandler
{
    UseProxy = false,
    AllowAutoRedirect = false,
    ConnectTimeout = TimeSpan.FromSeconds(5)
};
using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
using var request = new HttpRequestMessage(HttpMethod.Post, "http://127.0.0.1:8765/apply");
request.Content = new ByteArrayContent(raw);
request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
using var body = await response.Content.ReadAsStreamAsync(deadline.Token);
byte[] reply = await ReadBounded(body, ResponseLimit, deadline.Token);
_ = utf8.GetCharCount(reply);
// Do not emit a partial response if framing, UTF-8 or deadline failed.
using var stdout = Console.OpenStandardOutput();
await stdout.WriteAsync(Encoding.ASCII.GetBytes(((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture) + "\n"));
await stdout.WriteAsync(reply);
await stdout.FlushAsync();
