package com.ktcp.relay;

import android.util.Log;

/**
 * 云视听极光去广告与自更新拦截辅助类：
 * 在 OkHttp 拦截器及 AdCore HttpURLConnection 处调用，将广告与升级请求导流至中转网关空 Stub。
 */
public final class TxspTvAdHelper {
    private static final String RELAY_HOST = "__RELAY_HOST__";
    private static final String BASE = "http://" + RELAY_HOST + ":";
    private static final String RK = "/_rk/__RELAY_KEY__";

    private TxspTvAdHelper() {
    }

    public static okhttp3.HttpUrl rewriteOkHttpUrl(okhttp3.HttpUrl url) {
        if (url == null) {
            return null;
        }
        try {
            String raw = url.toString();
            String rewritten = rewriteUrl(raw, false);
            if (rewritten == null || rewritten.equals(raw)) {
                return url;
            }
            okhttp3.HttpUrl parsed = okhttp3.HttpUrl.parse(rewritten);
            return parsed != null ? parsed : url;
        } catch (Throwable t) {
            return url;
        }
    }

    public static String rewriteAdSdkUrl(String url) {
        return rewriteUrl(url, true);
    }

    private static String rewriteUrl(String url, boolean fromAdSdk) {
        if (url == null || url.length() < 8) {
            return url;
        }
        if (url.contains(RELAY_HOST + ":")) {
            return url;
        }
        int schemeIdx = url.indexOf("://");
        if (schemeIdx <= 0) {
            return url;
        }
        String scheme = url.substring(0, schemeIdx).toLowerCase();
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            return url;
        }
        int hostStart = schemeIdx + 3;
        int pathIdx = url.indexOf('/', hostStart);
        String authority = pathIdx >= 0 ? url.substring(hostStart, pathIdx) : url.substring(hostStart);
        String pathAndQuery = pathIdx >= 0 ? url.substring(pathIdx) : "/";

        int atIdx = authority.lastIndexOf('@');
        if (atIdx >= 0) {
            authority = authority.substring(atIdx + 1);
        }
        int colonIdx = authority.indexOf(':');
        if (colonIdx >= 0) {
            authority = authority.substring(0, colonIdx);
        }
        String host = authority.toLowerCase();
        if (host.length() == 0 || "127.0.0.1".equals(host) || "localhost".equals(host) || RELAY_HOST.equals(host)) {
            return url;
        }

        int qIdx = pathAndQuery.indexOf('?');
        String barePath = qIdx >= 0 ? pathAndQuery.substring(0, qIdx) : pathAndQuery;
        String lowerPath = barePath.toLowerCase();

        if ("version.tgpa.qq.com".equals(host)
                || "rconfig.qq.com".equals(host)
                || lowerPath.contains("/i-tvbin/upgrade")
                || lowerPath.contains("nativeloadpatch")) {
            Log.i("TxspAdRelay", "UPD " + host + barePath);
            return BASE + "8601/_p/txsp/tv/access" + RK + "/__upd/" + host + pathAndQuery;
        }

        if (fromAdSdk
                || host.endsWith(".l.qq.com")
                || "l.qq.com".equals(host)
                || host.endsWith(".gdt.qq.com")
                || "dp3.qq.com".equals(host)
                || host.contains("adsmind.")
                || host.startsWith("news-l.play.")
                || host.startsWith("p-l.play.")
                || host.startsWith("c-l.play.")
                || lowerPath.contains("/getvmind")
                || lowerPath.contains("/diffvmind")
                || lowerPath.contains("/livemsg")) {
            Log.i("TxspAdRelay", "AD " + host + barePath);
            return BASE + "8601/_p/txsp/tv/tv" + RK + "/__ad/" + host + pathAndQuery;
        }

        return url;
    }
}
