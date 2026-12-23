package com.relay.sig;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Parcel;
import android.os.Parcelable;
import android.util.Base64;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;

/**
 * 通用双层 APK 原签名还原组件 (Android 7 ~ 16)：
 * 【Java 层】
 * 1. 动态代理 ActivityThread.sPackageManager（拦截 getPackageInfo / getPackageInfoVersioned 等）
 * 2. 替换 ApplicationPackageManager.mPM
 * 3. 代理 PackageInfo.CREATOR（拦截底层 Binder Parcel 反序列化）
 * 4. 关闭并就地修补进程级 PropertyInvalidatedCache (sPackageInfoCache) 脏缓存
 * 【Native 层】
 * 5. 加载 libsigkiller.so 对 App 业务 SO（libckeygenerator.so / libmgfp.so 等）进行 PLT/GOT + seccomp IO 重定向，
 *    将对 base.apk 的直读透明重定向至释放的 assets/origin_sig.apk（保留原版 META-INF 证书，零误伤系统资源），
 *    并在无 App 栈帧 Native 线程关闭 sPackageInfoCache 与 Hidden API 限制。
 */
public final class SigKiller {
    public static String TARGET_PKG = "__TARGET_PKG__";
    public static String ORIG_CERT_B64 = "__ORIG_CERT_B64__";

    private static volatile boolean sInstalled = false;
    private static volatile boolean sNativeLoaded = false;
    private static Signature sFakeSig;

    private static native void nativeInit(String origApkPath, String fakeApkPath);
    private static native void nativeRefresh();

    public static synchronized void install(Context ctx) {
        if (sInstalled) return;
        try {
            if (ORIG_CERT_B64 == null || ORIG_CERT_B64.startsWith("__")) return;
            byte[] certBytes = Base64.decode(ORIG_CERT_B64, Base64.DEFAULT);
            sFakeSig = new Signature(certBytes);
            if ((TARGET_PKG == null || TARGET_PKG.startsWith("__")) && ctx != null) {
                TARGET_PKG = ctx.getPackageName();
            }
            initNativeRedirect(ctx);
            disablePackageInfoCacheQuietly();
            hookPackageManager(ctx);
            hookPackageInfoCreator();
            warmAndPatchPackageInfoCache(ctx);
            sInstalled = true;
        } catch (Throwable ignored) {
        }
    }

    private static void disablePackageInfoCacheQuietly() {
        try {
            Method m = PackageManager.class.getDeclaredMethod("disablePackageInfoCache");
            m.setAccessible(true);
            m.invoke(null);
        } catch (Throwable ignored) {
        }
    }

    private static void warmAndPatchPackageInfoCache(Context ctx) {
        if (ctx == null || TARGET_PKG == null) return;
        try {
            PackageManager pm = ctx.getPackageManager();
            if (pm == null) return;
            int[] flagList = new int[]{
                    0,
                    PackageManager.GET_SIGNATURES,
                    0x08000000, // GET_SIGNING_CERTIFICATES
                    PackageManager.GET_SIGNATURES | 0x08000000,
                    PackageManager.GET_META_DATA,
                    PackageManager.GET_META_DATA | PackageManager.GET_SIGNATURES,
                    PackageManager.GET_META_DATA | 0x08000000
            };
            for (int f : flagList) {
                try {
                    PackageInfo pi = pm.getPackageInfo(TARGET_PKG, f);
                    patchPackageInfo(pi);
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void initNativeRedirect(Context ctx) {
        if (ctx == null) return;
        try {
            String srcDir = ctx.getApplicationInfo().sourceDir;
            if (srcDir == null || srcDir.isEmpty()) return;
            File outFile = new File(ctx.getFilesDir(), "origin_sig.apk");
            if (!outFile.exists() || outFile.length() == 0) {
                InputStream in = ctx.getAssets().open("origin_sig.apk");
                FileOutputStream out = new FileOutputStream(outFile);
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
                out.close();
                in.close();
            }
            System.loadLibrary("sigkiller");
            sNativeLoaded = true;
            nativeInit(srcDir, outFile.getAbsolutePath());
        } catch (Throwable ignored) {
        }
    }

    private static void patchPackageInfo(PackageInfo pi) {
        if (sNativeLoaded) {
            try { nativeRefresh(); } catch (Throwable ignored) {}
        }
        if (pi == null || sFakeSig == null) return;
        if (TARGET_PKG != null && !TARGET_PKG.equals(pi.packageName)) return;

        if (pi.signatures != null && pi.signatures.length > 0) {
            pi.signatures = new Signature[]{sFakeSig};
        }
        if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {
            try {
                Field fDetails = pi.signingInfo.getClass().getDeclaredField("mSigningDetails");
                fDetails.setAccessible(true);
                Object details = fDetails.get(pi.signingInfo);
                if (details != null) {
                    Signature[] arr = new Signature[]{sFakeSig};
                    setFieldIfPresent(details, "signatures", arr);
                    setFieldIfPresent(details, "mSignatures", arr);
                    setFieldIfPresent(details, "pastSigningCertificates", arr);
                    setFieldIfPresent(details, "mPastSigningCertificates", arr);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void setFieldIfPresent(Object obj, String name, Object val) {
        try {
            Field f = obj.getClass().getDeclaredField(name);
            f.setAccessible(true);
            f.set(obj, val);
        } catch (Throwable ignored) {
        }
    }

    private static void replacePackageManagerField(Context ctx, Object proxyPM) {
        if (ctx == null) return;
        try {
            PackageManager pm = ctx.getPackageManager();
            if (pm != null) {
                Field mPMField = pm.getClass().getDeclaredField("mPM");
                mPMField.setAccessible(true);
                mPMField.set(pm, proxyPM);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void hookPackageManager(Context ctx) {
        try {
            if (ctx != null) {
                try { ctx.getPackageManager(); } catch (Throwable ignored) {}
            }
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Method currentAT = atClass.getDeclaredMethod("currentActivityThread");
            currentAT.setAccessible(true);
            Object at = currentAT.invoke(null);

            try {
                Method getPM = atClass.getDeclaredMethod("getPackageManager");
                getPM.setAccessible(true);
                getPM.invoke(null);
            } catch (Throwable ignored) {
            }

            Field sPMField = atClass.getDeclaredField("sPackageManager");
            sPMField.setAccessible(true);
            final Object origPM = sPMField.get(at);
            if (origPM == null) return;

            Class<?> iPMClass = Class.forName("android.content.pm.IPackageManager");
            Object proxyPM = Proxy.newProxyInstance(
                    iPMClass.getClassLoader(),
                    new Class<?>[]{iPMClass},
                    new InvocationHandler() {
                        @Override
                        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
                            Object res = method.invoke(origPM, args);
                            String name = method.getName();
                            if (name != null && name.startsWith("getPackageInfo")
                                    && res instanceof PackageInfo) {
                                patchPackageInfo((PackageInfo) res);
                            }
                            return res;
                        }
                    }
            );
            sPMField.set(at, proxyPM);
            replacePackageManagerField(ctx, proxyPM);
            if (ctx != null) {
                Context appCtx = ctx.getApplicationContext();
                if (appCtx != null && appCtx != ctx) {
                    replacePackageManagerField(appCtx, proxyPM);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void hookPackageInfoCreator() {
        try {
            Field creatorField = PackageInfo.class.getField("CREATOR");
            creatorField.setAccessible(true);
            try {
                Field accessFlags = Field.class.getDeclaredField("accessFlags");
                accessFlags.setAccessible(true);
                accessFlags.setInt(creatorField, creatorField.getModifiers() & ~Modifier.FINAL);
            } catch (Throwable ignored) {
            }
            final Parcelable.Creator<PackageInfo> origCreator =
                    (Parcelable.Creator<PackageInfo>) creatorField.get(null);

            Parcelable.Creator<PackageInfo> proxyCreator = new Parcelable.Creator<PackageInfo>() {
                @Override
                public PackageInfo createFromParcel(Parcel source) {
                    PackageInfo pi = origCreator.createFromParcel(source);
                    patchPackageInfo(pi);
                    return pi;
                }

                @Override
                public PackageInfo[] newArray(int size) {
                    return origCreator.newArray(size);
                }
            };
            creatorField.set(null, proxyCreator);
        } catch (Throwable ignored) {
        }
    }
}
