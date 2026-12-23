package com.relay.device;

import android.app.Application;
import android.os.Build;
import android.provider.Settings;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.UUID;

public final class RelayDeviceId {
    private static volatile String sCached;

    private RelayDeviceId() {
    }

    public static String get(String prefix) {
        String pfx = (prefix == null) ? "relay_" : prefix;
        String cur = sCached;
        if (cur != null && cur.startsWith(pfx)) {
            return cur;
        }
        synchronized (RelayDeviceId.class) {
            cur = sCached;
            if (cur != null && cur.startsWith(pfx)) {
                return cur;
            }
            try {
                Application app = getApplication();
                if (app != null) {
                    File file = new File(app.getFilesDir(), ".relay_dev_id");
                    String persisted = readSmallFile(file);
                    if (persisted != null && persisted.startsWith(pfx) && persisted.length() >= pfx.length() + 8) {
                        sCached = persisted;
                        return persisted;
                    }
                    String aid = null;
                    try {
                        aid = Settings.Secure.getString(app.getContentResolver(), Settings.Secure.ANDROID_ID);
                    } catch (Throwable ignored) {
                    }
                    String seed;
                    if (aid != null && !aid.isEmpty()
                            && !"9774d56d682e549c".equalsIgnoreCase(aid)
                            && !"0000000000000000".equals(aid)) {
                        seed = aid + "|" + Build.BRAND + "|" + Build.MODEL + "|" + Build.DEVICE;
                    } else {
                        seed = UUID.randomUUID().toString() + "|" + Build.MODEL + "|" + System.nanoTime();
                    }
                    String generated = pfx + sha256Hex16(seed);
                    writeSmallFile(file, generated);
                    sCached = generated;
                    return generated;
                }
            } catch (Throwable ignored) {
            }
            return pfx + sha256Hex16(Build.BOARD + "|" + Build.BRAND + "|" + Build.MODEL + "|" + Build.DEVICE + "|" + Build.FINGERPRINT);
        }
    }

    private static Application getApplication() {
        try {
            Class<?> atCls = Class.forName("android.app.ActivityThread");
            Method m = atCls.getDeclaredMethod("currentApplication");
            m.setAccessible(true);
            Object obj = m.invoke(null);
            if (obj instanceof Application) {
                return (Application) obj;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String readSmallFile(File f) {
        if (f == null || !f.exists() || !f.isFile()) return null;
        FileInputStream fis = null;
        try {
            byte[] buf = new byte[128];
            fis = new FileInputStream(f);
            int n = fis.read(buf);
            if (n > 0) {
                return new String(buf, 0, n, StandardCharsets.UTF_8).trim();
            }
        } catch (Throwable ignored) {
        } finally {
            if (fis != null) {
                try { fis.close(); } catch (Throwable ignored) {}
            }
        }
        return null;
    }

    private static void writeSmallFile(File f, String content) {
        if (f == null || content == null) return;
        FileOutputStream fos = null;
        try {
            File parent = f.getParentFile();
            if (parent != null && !parent.exists()) {
                parent.mkdirs();
            }
            fos = new FileOutputStream(f, false);
            fos.write(content.getBytes(StandardCharsets.UTF_8));
            fos.flush();
        } catch (Throwable ignored) {
        } finally {
            if (fos != null) {
                try { fos.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static String sha256Hex16(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(16);
            for (int i = 0; i < 8 && i < dig.length; i++) {
                int b = dig[i] & 0xff;
                if (b < 0x10) sb.append('0');
                sb.append(Integer.toHexString(b));
            }
            return sb.toString();
        } catch (Throwable t) {
            int h = (input == null ? 0 : input.hashCode());
            return String.format("%08x%08x", h, h ^ 0x5a5a5a5a);
        }
    }
}
