package com.fishbowl.app;

import android.content.Context;
import android.util.Log;

import com.termux.shared.termux.TermuxConstants;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.TimeUnit;

/**
 * Caddy-based reverse proxy ("Web Gateway") that exposes every Fishbowl service
 * under a single port as a path, e.g. http://host:8080/jellyfin.
 *
 * Mirrors the path-routing layout used by the reference media-stack Caddyfile:
 *  - Apps with native subpath support (Jellyfin, *arr, Bazarr) keep their prefix
 *    and are configured with a matching Base/UrlBase.
 *  - Apps without stable subpath support (Seerr, Jackett) are proxied with the
 *    prefix stripped, plus catch-all routes for their root-relative assets.
 *  - Transmission already serves under /transmission, so it is passed through.
 *  - Anything unknown falls back to a small HTML index of all services.
 */
public final class CaddyGateway {

    private static final String TAG = "CaddyGateway";

    public static final int PORT = 8080;
    public static final String SERVICE_ID = "gateway";
    public static final String HEALTH_PATH = "/healthz";

    /** True when the gateway has been provisioned and enabled. */
    public static volatile boolean enabled = false;

    /** HTTP Basic Auth for the gateway (disabled by default). */
    public static volatile boolean basicAuthEnabled = false;

    private CaddyGateway() {}

    public static File getConfigDir() {
        return new File(TermuxConstants.TERMUX_HOME_DIR, ".config/fishbowl-gateway");
    }

    public static File getCaddyfile() {
        return new File(getConfigDir(), "Caddyfile");
    }

    private static File getMarker() {
        return new File(getConfigDir(), ".enabled");
    }

    private static File getAuthFile() {
        return new File(getConfigDir(), "auth.txt");
    }

    private static File getHashFile() {
        return new File(getConfigDir(), "auth.hash");
    }

    public static synchronized void refresh() {
        enabled = getMarker().exists() && new File(TermuxConstants.TERMUX_PREFIX_DIR, "bin/caddy").exists();
        if (!enabled) {
            // Marker may exist but binary was removed; keep flag off.
            Log.i(TAG, "Gateway disabled (marker=" + getMarker().exists() + ")");
        }
    }

    public static synchronized void setEnabled(boolean value) {
        File dir = getConfigDir();
        if (!dir.exists()) dir.mkdirs();
        try {
            if (value) {
                if (!getMarker().exists()) getMarker().createNewFile();
            } else if (getMarker().exists()) {
                getMarker().delete();
            }
        } catch (Throwable t) {
            Log.w(TAG, "Failed to update gateway marker: " + t.getMessage());
        }
        enabled = value;
    }

    /** Path prefix used by apps that support a native base URL. */
    public static String serviceBasePath(int port) {
        switch (port) {
            case 8096: return "/jellyfin";
            case 7878: return "/radarr";
            case 8989: return "/sonarr";
            case 9696: return "/prowlarr";
            case 8686: return "/lidarr";
            case 6767: return "/bazarr";
            default: return "";
        }
    }

    /** External gateway path for any service port (includes strip-mode routes). */
    public static String gatewayRoute(int port) {
        switch (port) {
            case 5055: return "/seerr";
            case 9117: return "/jackett";
            case 9091: return "/transmission";
            default: return serviceBasePath(port);
        }
    }

    /**
     * Rewrites an internal loopback service URL to include the gateway base path
     * when the gateway is enabled. External URLs and services without a native
     * base URL are returned unchanged.
     */
    public static String normalizeUrl(String url) {
        if (!enabled || url == null) return url;
        try {
            URL u = new URL(url);
            String host = u.getHost();
            if (!"127.0.0.1".equals(host) && !"localhost".equals(host) && !"::1".equals(host)) return url;
            int port = u.getPort();
            String base = serviceBasePath(port);
            if (base.isEmpty()) return url;
            String path = u.getPath();
            if (path == null || path.isEmpty()) path = "/";
            if (path.equals(base) || path.startsWith(base + "/")) return url;
            String newPath = base + path;
            String q = u.getQuery();
            return u.getProtocol() + "://" + host + ":" + port + newPath + (q != null ? "?" + q : "");
        } catch (Throwable t) {
            return url;
        }
    }

    public static String gatewayUrl(String path) {
        if (path == null || path.isEmpty()) path = "/";
        if (!path.startsWith("/")) path = "/" + path;
        return "http://127.0.0.1:" + PORT + path;
    }

    public static String externalPath(int port) {
        return serviceBasePath(port);
    }

    public static String getPassword() {
        try {
            if (!getAuthFile().exists()) return null;
            String text = new String(java.nio.file.Files.readAllBytes(getAuthFile().toPath()), StandardCharsets.UTF_8);
            String[] lines = text.split("\n");
            return lines.length > 1 ? lines[1].trim() : null;
        } catch (Throwable t) {
            return null;
        }
    }

    public static String getUsername() {
        return "admin";
    }

    /**
     * Ensures the Caddyfile, index page and credentials exist. Must be called
     * before starting Caddy. Safe to call repeatedly.
     */
    public static synchronized void ensureConfig(Context context) {
        File dir = getConfigDir();
        if (!dir.exists()) dir.mkdirs();
        File logs = new File(dir, "logs");
        if (!logs.exists()) logs.mkdirs();

        String password = ensureCredentials(dir);
        String hash = basicAuthEnabled ? ensurePasswordHash(password) : null;

        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("    auto_https off\n");
        sb.append("    admin off\n");
        sb.append("}\n\n");
        sb.append(":").append(PORT).append(" {\n");

        if (basicAuthEnabled && hash != null && !hash.isEmpty()) {
            sb.append("    @protected {\n");
            sb.append("        not path ").append(HEALTH_PATH).append("\n");
            sb.append("    }\n");
            sb.append("    basic_auth @protected {\n");
            sb.append("        ").append(getUsername()).append(" ").append(hash.trim()).append("\n");
            sb.append("    }\n\n");
        }

        sb.append("    handle ").append(HEALTH_PATH).append(" {\n");
        sb.append("        respond \"ok\" 200\n");
        sb.append("    }\n\n");

        // Native-base apps: keep the prefix, apps are configured with Base/UrlBase.
        appendPassThrough(sb, "/jellyfin", 8096);
        appendPassThrough(sb, "/sonarr", 8989);
        appendPassThrough(sb, "/radarr", 7878);
        appendPassThrough(sb, "/prowlarr", 9696);
        appendPassThrough(sb, "/lidarr", 8686);
        appendPassThrough(sb, "/bazarr", 6767);

        // Apps without reliable subpath support: strip prefix and forward.
        sb.append("    handle_path /seerr* {\n");
        appendReverseProxy(sb, 5055);
        sb.append("    }\n");
        sb.append("    @seerrAssets path /api/* /_next/* /logo* /favicon* /apple-* /site.webmanifest /setup* /login* /css/* /js/* /images/*\n");
        sb.append("    handle @seerrAssets {\n");
        appendReverseProxy(sb, 5055);
        sb.append("    }\n\n");

        sb.append("    handle_path /jackett* {\n");
        appendReverseProxy(sb, 9117);
        sb.append("    }\n");
        sb.append("    handle /UI/* {\n");
        appendReverseProxy(sb, 9117);
        sb.append("    }\n\n");

        // Transmission already serves under /transmission.
        sb.append("    handle /transmission* {\n");
        appendReverseProxy(sb, 9091);
        sb.append("    }\n\n");

        sb.append("    handle {\n");
        sb.append("        header Content-Type \"text/html; charset=utf-8\"\n");
        sb.append("        respond <<HTML\n");
        sb.append(buildIndexHtml());
        sb.append("\nHTML\n");
        sb.append("    }\n");
        sb.append("}\n");

        try (FileOutputStream out = new FileOutputStream(getCaddyfile())) {
            out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            Log.e(TAG, "Failed writing Caddyfile: " + t.getMessage());
        }
    }

    private static void appendPassThrough(StringBuilder sb, String path, int port) {
        sb.append("    handle ").append(path).append("* {\n");
        appendReverseProxy(sb, port);
        sb.append("    }\n\n");
    }

    private static void appendReverseProxy(StringBuilder sb, int port) {
        sb.append("        reverse_proxy 127.0.0.1:").append(port).append(" {\n");
        if (basicAuthEnabled) {
            // Only strip the gateway's own HTTP Basic credentials. When auth is
            // disabled this must stay intact: Jellyfin sends its client identity
            // in the Authorization header and breaks login if it is removed.
            sb.append("            header_up -Authorization\n");
        }
        sb.append("        }\n");
    }

    private static String ensureCredentials(File dir) {
        File auth = getAuthFile();
        try {
            if (auth.exists()) {
                String text = new String(java.nio.file.Files.readAllBytes(auth.toPath()), StandardCharsets.UTF_8).trim();
                String[] lines = text.split("\n");
                if (lines.length > 1 && !lines[1].trim().isEmpty()) return lines[1].trim();
            }
        } catch (Throwable ignored) {}
        String password = randomPassword(16);
        try (FileOutputStream out = new FileOutputStream(auth)) {
            out.write((getUsername() + "\n" + password + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            Log.w(TAG, "Failed writing gateway credentials: " + t.getMessage());
        }
        File hash = getHashFile();
        if (hash.exists()) hash.delete();
        return password;
    }

    private static String ensurePasswordHash(String password) {
        if (password == null || password.isEmpty()) return null;
        File hashFile = getHashFile();
        try {
            if (hashFile.exists()) {
                String cached = new String(java.nio.file.Files.readAllBytes(hashFile.toPath()), StandardCharsets.UTF_8).trim();
                if (cached.startsWith("$")) return cached;
            }
        } catch (Throwable ignored) {}

        String hash = runCaddyHash(password);
        if (hash != null && hash.startsWith("$")) {
            try (FileOutputStream out = new FileOutputStream(hashFile)) {
                out.write(hash.getBytes(StandardCharsets.UTF_8));
            } catch (Throwable ignored) {}
            return hash;
        }
        Log.w(TAG, "Unable to compute Caddy password hash; gateway will run without basic auth");
        return null;
    }

    private static String runCaddyHash(String password) {
        File caddy = new File(TermuxConstants.TERMUX_PREFIX_DIR, "bin/caddy");
        if (!caddy.exists()) return null;
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(caddy.getAbsolutePath(), "hash-password", "--plaintext", password);
            pb.redirectErrorStream(true);
            p = pb.start();
            StringBuilder out = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) out.append(line);
            }
            if (!p.waitFor(15, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return null;
            }
            String result = out.toString().trim();
            int idx = result.indexOf("$2");
            return idx >= 0 ? result.substring(idx).trim() : null;
        } catch (Throwable t) {
            Log.w(TAG, "caddy hash-password failed: " + t.getMessage());
            return null;
        } finally {
            if (p != null && p.isAlive()) p.destroyForcibly();
        }
    }

    private static String randomPassword(int len) {
        String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        SecureRandom rnd = new SecureRandom();
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) sb.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
        return sb.toString();
    }

    private static String buildIndexHtml() {
        String[][] services = new String[][] {
            {"Jellyfin", "jellyfin", "8096"},
            {"Sonarr", "sonarr", "8989"},
            {"Radarr", "radarr", "7878"},
            {"Prowlarr", "prowlarr", "9696"},
            {"Lidarr", "lidarr", "8686"},
            {"Bazarr", "bazarr", "6767"},
            {"Seerr", "seerr", "5055"},
            {"Jackett", "jackett", "9117"},
            {"Transmission", "transmission", "9091"}
        };
        StringBuilder rows = new StringBuilder();
        for (String[] s : services) {
            String primary = "/" + s[1];
            rows.append("<a class=card href=\"").append(primary).append("\"><span class=name>").append(s[0])
                .append("</span><span class=path>").append(primary).append("</span></a>\n");
        }
        return "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">"
            + "<title>Fishbowl Gateway</title><style>"
            + "body{margin:0;background:#0b0b0d;color:#e4e4e7;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}"
            + "header{padding:24px 20px 8px}h1{margin:0;font-size:22px;letter-spacing:.5px}"
            + "p{margin:6px 0 0;color:#8b8b93;font-size:13px}"
            + ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px;padding:20px}"
            + ".card{display:flex;flex-direction:column;gap:6px;padding:14px;border:1px solid #26262b;border-radius:12px;background:#151518;color:#e4e4e7;text-decoration:none}"
            + ".card:hover{border-color:#3ddc84;background:#1a1a1e}.name{font-weight:600}.path{font-size:12px;color:#8b8b93;word-break:break-all}"
            + "</style></head><body><header><h1>Fishbowl Gateway</h1><p>One port, every service.</p></header><div class=grid>\n"
            + rows + "</div></body></html>";
    }
}
