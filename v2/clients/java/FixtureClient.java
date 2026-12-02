import java.net.URI;
import java.net.ProxySelector;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

// Synthetic loopback fixture only. No credentials or live payloads.
public final class FixtureClient {
    public static void main(String[] args) throws Exception {
        byte[] raw = System.in.readNBytes(4097);
        if (raw.length > 4096) throw new IllegalArgumentException("fixture limit");
        var client = HttpClient.newBuilder().proxy(ProxySelector.of(null))
            .connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER).build();
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:8765/apply"))
            .timeout(Duration.ofSeconds(10)).header("Content-Type","application/json")
            .POST(HttpRequest.BodyPublishers.ofByteArray(raw)).build();
        var response = client.send(request,HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        System.out.println(response.statusCode());
        System.out.print(response.body());
    }
}
