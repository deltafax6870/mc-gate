package net.mcgate.client;

import com.google.gson.*;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** No Minecraft dependency: exercised by the standalone cross-language probe. */
public final class Session {
    public static final Gson JSON = new GsonBuilder().setPrettyPrinting().create();
    public static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    public static final Base64.Decoder DEC = Base64.getUrlDecoder();
    public record Config(String server_id, String protected_host, int protected_port, String auth_url,
                         String gateway, String ca_file, int duration_seconds, String gateway_certificate_sha256) {}
    public record Identity(String client_id, String public_key, String private_key_pkcs8) {}
    private final Config config;
    private final Identity identity;
    private final PrivateKey key;
    private final HttpClient http;
    private final SSLContext tlsContext;
    private String contract;
    private long expiry, renew;
    public Config config() { return config; }
    public Session(Path directory) throws Exception {
        config = JSON.fromJson(Files.readString(directory.resolve("server.json")), Config.class);
        if (config == null || !config.auth_url.startsWith("https://") || config.duration_seconds < 30 || config.duration_seconds > 14400)
            throw new IOException("invalid HTTPS server configuration");
        identity = JSON.fromJson(Files.readString(directory.resolve("identity.json")), Identity.class);
        key = KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(DEC.decode(identity.private_key_pkcs8)));
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType()); store.load(null);
        Path ca = Path.of(config.ca_file); if (!ca.isAbsolute()) ca = directory.resolve(ca);
        try (InputStream in = Files.newInputStream(ca)) {
            store.setCertificateEntry("mcgate", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); tm.init(store);
        SSLContext tls = SSLContext.getInstance("TLSv1.3"); tls.init(null, tm.getTrustManagers(), new SecureRandom());tlsContext=tls;
        if(config.gateway_certificate_sha256==null||config.gateway_certificate_sha256.length()!=64)throw new IOException("gateway certificate pin required");
        http = HttpClient.newBuilder().sslContext(tls).connectTimeout(Duration.ofSeconds(3))
            .followRedirects(HttpClient.Redirect.NEVER).proxy(new ProxySelector() {
                public List<Proxy> select(URI uri) { return List.of(Proxy.NO_PROXY); }
                public void connectFailed(URI u, SocketAddress a, IOException e) {}
            }).build();
        Thread.ofVirtual().name("mcgate-renewal").start(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                try { long interval=Math.max(1000,Math.min(15000,config.duration_seconds*1000L/8));Thread.sleep(interval + new SecureRandom().nextInt((int)Math.max(1,interval/4))); contract(); }
                catch (InterruptedException e) { return; }
                catch (Exception e) { System.getLogger("mcgate").log(System.Logger.Level.WARNING, "lease renewal temporarily failed"); }
            }
        });
    }
    public static void generateIdentity(Path directory) throws Exception {
        Files.createDirectories(directory);
        Path p = directory.resolve("identity.json"); if (Files.exists(p)) return;
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] encoded = pair.getPublic().getEncoded();
        String pub = B64.encodeToString(Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length));
        Identity i = new Identity(token(), pub, B64.encodeToString(pair.getPrivate().getEncoded()));
        if(directory.getFileSystem().supportedFileAttributeViews().contains("posix")){
            Files.setPosixFilePermissions(directory,java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
            Files.createFile(p,java.nio.file.attribute.PosixFilePermissions.asFileAttribute(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));
            Files.writeString(p,JSON.toJson(i),StandardOpenOption.WRITE);
        }else{Files.writeString(p, JSON.toJson(i), StandardOpenOption.CREATE_NEW); /* User-profile ACL on Windows. */}
        JsonObject enrollment = new JsonObject(); enrollment.addProperty("client_id", i.client_id); enrollment.addProperty("public_key", pub);
        Files.writeString(directory.resolve("enrollment.public.json"), JSON.toJson(enrollment), StandardOpenOption.CREATE_NEW);
    }
    public static String token() { byte[] b = new byte[24]; new SecureRandom().nextBytes(b); return B64.encodeToString(b); }
    public JsonObject request(String operation) {
        JsonObject r = new JsonObject(); r.addProperty("protocol_version", 1); r.addProperty("request_id", token());
        r.addProperty("operation", operation); r.addProperty("server_id", config.server_id); r.addProperty("client_id", identity.client_id); return r;
    }
    private JsonObject post(String path, JsonObject request) throws Exception {
        var req = HttpRequest.newBuilder(URI.create(config.auth_url.replaceAll("/$", "") + path)).timeout(Duration.ofSeconds(5))
            .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(JSON.toJson(request))).build();
        var resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
        byte[] data; try (var in = resp.body()) { data = in.readNBytes(8193); }
        if (data.length > 8192) throw new IOException("oversized auth reply");
        JsonObject result = JsonParser.parseString(new String(data, StandardCharsets.UTF_8)).getAsJsonObject();
        if (resp.statusCode() != 200 || !approved(result)) throw new IOException("identity authorization denied"); return result;
    }
    public synchronized String contract() throws Exception {
        long now = System.nanoTime(); if (contract != null && now < renew) return contract;
        try {
            JsonObject r = request("contract.challenge"); r.addProperty("requested_duration_seconds", config.duration_seconds);
            JsonObject ch = post("/v1/challenges", r); String sig = sign(ch, r, "contract.request");
            r.addProperty("operation", "contract.request"); r.addProperty("request_id", token());
            r.addProperty("challenge_id", ch.get("challenge_id").getAsString()); r.addProperty("signature", sig);
            JsonObject result = post("/v1/contracts", r); int duration = result.get("duration_seconds").getAsInt(); int refresh = result.get("renew_after_seconds").getAsInt();
            if (duration < 30 || duration > config.duration_seconds || refresh < 1 || refresh >= duration) throw new IOException("invalid lease policy");
            contract = result.get("contract_id").getAsString(); expiry = now + duration * 1000000000L; renew = now + refresh * 1000000000L;
            return contract;
        } catch (Exception e) { if (contract != null && now < expiry) return contract; throw e; }
    }
    public synchronized void invalidate() { contract = null; expiry = renew = 0; }
    public static boolean approved(JsonObject r) { return r.has("ok") && r.get("ok").getAsBoolean(); }
    private static String optional(JsonObject r, String field) { return r.has(field) ? r.get(field).getAsString() : ""; }
    public String sign(JsonObject challenge, JsonObject request, String operation) throws Exception {
        if (!approved(challenge)) throw new IOException("gateway denied challenge");
        byte[] data = DEC.decode(challenge.get("transcript").getAsString()); if (data.length > 8192) throw new IOException("large transcript");
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(data)); String[] f = new String[10];
        for (int i=0;i<10;i++) { int len=in.readInt(); if(len<0||len>2048||len>in.available()) throw new IOException("invalid transcript"); f[i]=new String(in.readNBytes(len),StandardCharsets.UTF_8); }
        int duration = in.readInt(); int expected = request.has("requested_duration_seconds") ? request.get("requested_duration_seconds").getAsInt() : 0;
        if(in.available()!=0 || !f[0].equals("mc-gate/v1") || !f[1].equals(operation) || !f[2].equals(config.server_id) ||
           !f[3].equals(identity.client_id) || !f[4].equals(optional(request,"contract_id")) || f[5].length()<16 || f[6].isEmpty() || f[7].isEmpty() ||
           !f[8].equals(challenge.get("challenge_id").getAsString()) || !f[9].equals(request.get("request_id").getAsString()) || duration!=expected)
            throw new IOException("transcript context mismatch");
        Signature signer = Signature.getInstance("Ed25519"); signer.initSign(key); signer.update(data); return B64.encodeToString(signer.sign());
    }
    public InetSocketAddress endpoint() { int n=config.gateway.lastIndexOf(':');return new InetSocketAddress(config.gateway.substring(0,n),Integer.parseInt(config.gateway.substring(n+1))); }
    public SSLEngine sslEngine(){InetSocketAddress a=endpoint();SSLEngine engine=tlsContext.createSSLEngine(a.getHostString(),a.getPort());engine.setUseClientMode(true);SSLParameters p=engine.getSSLParameters();p.setProtocols(new String[]{"TLSv1.3"});p.setEndpointIdentificationAlgorithm("HTTPS");engine.setSSLParameters(p);return engine;}
    public void verifyGateway(SSLSession ssl)throws Exception{String pin=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(ssl.getPeerCertificates()[0].getEncoded()));if(!pin.equals(config.gateway_certificate_sha256))throw new IOException("gateway certificate pin mismatch");}
    public static JsonObject readFrame(InputStream input) throws Exception {
        DataInputStream in=new DataInputStream(input);int n=in.readInt();if(n<1||n>8192)throw new IOException("invalid frame length");byte[] b=in.readNBytes(n);if(b.length!=n)throw new EOFException();return JsonParser.parseString(new String(b,StandardCharsets.UTF_8)).getAsJsonObject();
    }
    public static void writeFrame(OutputStream output,JsonObject r)throws Exception{byte[] b=JSON.toJson(r).getBytes(StandardCharsets.UTF_8);if(b.length>8192)throw new IOException("frame too large");DataOutputStream out=new DataOutputStream(output);out.writeInt(b.length);out.write(b);out.flush();}
    /** Cross-language test entry: returns a socket only after per-flow proof. */
    public Socket open() throws Exception {
        String lease=contract();SSLSocket socket=(SSLSocket)tlsContext.getSocketFactory().createSocket();try{
            socket.connect(endpoint(),3000);socket.setSoTimeout(5000);SSLParameters params=socket.getSSLParameters();params.setProtocols(new String[]{"TLSv1.3"});params.setEndpointIdentificationAlgorithm("HTTPS");socket.setSSLParameters(params);socket.startHandshake();verifyGateway(socket.getSession());
            JsonObject r=request("game.challenge");r.addProperty("contract_id",lease);writeFrame(socket.getOutputStream(),r);
            JsonObject ch=readFrame(socket.getInputStream());String sig=sign(ch,r,"game.prove");r.addProperty("operation","game.prove");r.addProperty("request_id",token());r.addProperty("challenge_id",ch.get("challenge_id").getAsString());r.addProperty("signature",sig);writeFrame(socket.getOutputStream(),r);
            if(!approved(readFrame(socket.getInputStream())))throw new IOException("connection proof denied");socket.setSoTimeout(0);return socket;
        }catch(Exception e){invalidate();socket.close();throw e;}
    }
}
