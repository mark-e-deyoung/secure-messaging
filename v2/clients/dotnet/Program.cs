using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;

// Synthetic loopback fixture only. No credentials or live payloads.
const int RequestLimit = 4096;
const int ResponseLimit = 16 * 1024;
try
{
    var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // The caller must close stdin or supply a bounded frame. Cancellation on
    // console streams is platform-dependent; the network deadline is separate.
    using var input = Console.OpenStandardInput();
    using var inputDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    var raw = await ReadBoundedAsync(input, RequestLimit, inputDeadline.Token);
    _ = utf8.GetCharCount(raw);

    using var handler = new HttpClientHandler {
        UseProxy = false, AllowAutoRedirect = false, UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None
    };
    using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    using var request = new HttpRequestMessage(HttpMethod.Post, "http://127.0.0.1:8765/apply") {
        Content = new ByteArrayContent(raw)
    };
    request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
    // One cancellation budget for sending, response headers, and body completion.
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
    if (response.Content.Headers.ContentLength is long length && length > ResponseLimit)
        throw new InvalidDataException("fixture response limit");
    using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
    var body = await ReadBoundedAsync(stream, ResponseLimit, deadline.Token);
    _ = utf8.GetCharCount(body);
    if (response.Content.Headers.ContentLength is long expected && body.LongLength != expected)
        throw new InvalidDataException("incomplete fixture response");
    deadline.Token.ThrowIfCancellationRequested();
    // Do not publish a status/body frame until the complete response is validated.
    var prefix = Encoding.ASCII.GetBytes(((int)response.StatusCode).ToString(CultureInfo.InvariantCulture) + "\n");
    var frame = new byte[prefix.Length + body.Length];
    prefix.CopyTo(frame, 0);
    body.CopyTo(frame, prefix.Length);
    using var output = Console.OpenStandardOutput();
    await output.WriteAsync(frame.AsMemory());
    await output.FlushAsync();
    return 0;
}
catch (Exception error) when (error is IOException || error is InvalidDataException ||
    error is HttpRequestException || error is OperationCanceledException ||
    error is DecoderFallbackException || error is TimeoutException)
{
    // Expected input/transport refusals are controlled failures, not process aborts.
    using var stderr = Console.OpenStandardError();
    await stderr.WriteAsync(Encoding.ASCII.GetBytes("fixture_refused\n"));
    await stderr.FlushAsync();
    return 2;
}

static async Task<byte[]> ReadBoundedAsync(Stream stream, int limit, CancellationToken token)
{
    var buffer = new byte[limit + 1];
    int used = 0;
    while (used < buffer.Length)
    {
        token.ThrowIfCancellationRequested();
        int read = await stream.ReadAsync(buffer.AsMemory(used), token);
        if (read == 0) return buffer.AsSpan(0, used).ToArray();
        used += read;
    }
    throw new InvalidDataException("fixture frame limit");
}
