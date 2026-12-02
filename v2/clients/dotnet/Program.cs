using System.Net.Http;
using System.Text;

// Synthetic loopback fixture only. No credentials or live payloads.
var input = await Console.In.ReadToEndAsync();
if (Encoding.UTF8.GetByteCount(input) > 4096) throw new ArgumentException("fixture limit");
using var handler = new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false };
using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
using var request = new StringContent(input, Encoding.UTF8, "application/json");
using var response = await client.PostAsync("http://127.0.0.1:8765/apply", request);
Console.WriteLine((int)response.StatusCode);
Console.Write(await response.Content.ReadAsStringAsync());
