import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.ProxySelector;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

// Synthetic loopback fixture only. No credentials or live payloads.
public final class FixtureClient {
    private static final int REQUEST_LIMIT = 4096;
    private static final int RESPONSE_LIMIT = 16 * 1024;

    private static void validateUtf8(byte[] raw) throws Exception {
        StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(raw));
    }

    // Bound the bytes retained by the subscriber, including chunked responses.
    // Never return a successful partial frame on overflow or transport error.
    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private Flow.Subscription subscription;
        public CompletionStage<byte[]> getBody() { return result; }
        public void onSubscribe(Flow.Subscription value) {
            if (subscription != null) { value.cancel(); return; }
            subscription = value;
            value.request(1);
        }
        public void onNext(List<ByteBuffer> buffers) {
            if (result.isDone()) return;
            for (ByteBuffer buffer : buffers) {
                int size = buffer.remaining();
                if (size > RESPONSE_LIMIT - bytes.size()) {
                    subscription.cancel();
                    result.completeExceptionally(new IllegalArgumentException("fixture response limit"));
                    return;
                }
                byte[] chunk = new byte[size];
                buffer.get(chunk);
                bytes.writeBytes(chunk);
            }
            subscription.request(1);
        }
        public void onError(Throwable error) { result.completeExceptionally(error); }
        public void onComplete() { result.complete(bytes.toByteArray()); }
    }

    public static void main(String[] args) throws Exception {
        byte[] raw = System.in.readNBytes(REQUEST_LIMIT + 1);
        if (raw.length > REQUEST_LIMIT) throw new IllegalArgumentException("fixture limit");
        validateUtf8(raw);
        var client = HttpClient.newBuilder().proxy(ProxySelector.of(null))
            .connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER).build();
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:8765/apply"))
            .timeout(Duration.ofSeconds(10)).header("Content-Type","application/json")
            .POST(HttpRequest.BodyPublishers.ofByteArray(raw)).build();
        var pending = client.sendAsync(request, ignored -> new BoundedBody());
        HttpResponse<byte[]> response;
        try {
            // Bound completion of the full response, not only its headers.
            response = pending.get(10, TimeUnit.SECONDS);
        } catch (TimeoutException | InterruptedException error) {
            pending.cancel(true);
            if (error instanceof InterruptedException) Thread.currentThread().interrupt();
            throw error;
        }
        byte[] body = response.body();
        validateUtf8(body);
        // Emit the existing status/body format only after complete validation.
        System.out.write((response.statusCode() + "\n").getBytes(StandardCharsets.US_ASCII));
        System.out.write(body);
        System.out.flush();
    }
}
