.class public final Lcom/relay/sig/SigKiller;
.super Ljava/lang/Object;
.source "SigKiller.java"


# static fields
.field public static ORIG_CERT_B64:Ljava/lang/String;

.field public static TARGET_PKG:Ljava/lang/String;

.field private static sFakeSig:Landroid/content/pm/Signature;

.field private static volatile sInstalled:Z

.field private static volatile sNativeLoaded:Z


# direct methods
.method static constructor <clinit>()V
    .locals 1

    .line 34
    const-string v0, "__TARGET_PKG__"

    sput-object v0, Lcom/relay/sig/SigKiller;->TARGET_PKG:Ljava/lang/String;

    .line 35
    const-string v0, "__ORIG_CERT_B64__"

    sput-object v0, Lcom/relay/sig/SigKiller;->ORIG_CERT_B64:Ljava/lang/String;

    .line 37
    const/4 v0, 0x0

    sput-boolean v0, Lcom/relay/sig/SigKiller;->sInstalled:Z

    .line 38
    sput-boolean v0, Lcom/relay/sig/SigKiller;->sNativeLoaded:Z

    return-void
.end method

.method public constructor <init>()V
    .locals 0

    .line 33
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

.method static synthetic access$000(Landroid/content/pm/PackageInfo;)V
    .locals 0

    .line 33
    invoke-static {p0}, Lcom/relay/sig/SigKiller;->patchPackageInfo(Landroid/content/pm/PackageInfo;)V

    return-void
.end method

.method private static disablePackageInfoCacheQuietly()V
    .locals 4

    .line 65
    :try_start_0
    const-class v0, Landroid/content/pm/PackageManager;

    const-string v1, "disablePackageInfoCache"

    const/4 v2, 0x0

    new-array v3, v2, [Ljava/lang/Class;

    invoke-virtual {v0, v1, v3}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    .line 66
    const/4 v1, 0x1

    invoke-virtual {v0, v1}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    .line 67
    new-array v1, v2, [Ljava/lang/Object;

    const/4 v2, 0x0

    invoke-virtual {v0, v2, v1}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 69
    goto :goto_0

    .line 68
    :catchall_0
    move-exception v0

    .line 70
    :goto_0
    return-void
.end method

.method private static hookPackageInfoCreator()V
    .locals 4

    .line 223
    :try_start_0
    const-class v0, Landroid/content/pm/PackageInfo;

    const-string v1, "CREATOR"

    invoke-virtual {v0, v1}, Ljava/lang/Class;->getField(Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v0

    .line 224
    const/4 v1, 0x1

    invoke-virtual {v0, v1}, Ljava/lang/reflect/Field;->setAccessible(Z)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    .line 226
    :try_start_1
    const-class v2, Ljava/lang/reflect/Field;

    const-string v3, "accessFlags"

    invoke-virtual {v2, v3}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v2

    .line 227
    invoke-virtual {v2, v1}, Ljava/lang/reflect/Field;->setAccessible(Z)V

    .line 228
    invoke-virtual {v0}, Ljava/lang/reflect/Field;->getModifiers()I

    move-result v1

    and-int/lit8 v1, v1, -0x11

    invoke-virtual {v2, v0, v1}, Ljava/lang/reflect/Field;->setInt(Ljava/lang/Object;I)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    .line 230
    goto :goto_0

    .line 229
    :catchall_0
    move-exception v1

    .line 231
    :goto_0
    nop

    .line 232
    const/4 v1, 0x0

    :try_start_2
    invoke-virtual {v0, v1}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v2

    check-cast v2, Landroid/os/Parcelable$Creator;

    .line 234
    new-instance v3, Lcom/relay/sig/SigKiller$2;

    invoke-direct {v3, v2}, Lcom/relay/sig/SigKiller$2;-><init>(Landroid/os/Parcelable$Creator;)V

    .line 247
    invoke-virtual {v0, v1, v3}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_1

    .line 249
    goto :goto_1

    .line 248
    :catchall_1
    move-exception v0

    .line 250
    :goto_1
    return-void
.end method

.method private static hookPackageManager(Landroid/content/Context;)V
    .locals 7

    .line 172
    if-eqz p0, :cond_0

    .line 173
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    :catchall_0
    move-exception v0

    .line 175
    :cond_0
    :goto_0
    :try_start_1
    const-string v0, "android.app.ActivityThread"

    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v0

    .line 176
    const-string v1, "currentActivityThread"

    const/4 v2, 0x0

    new-array v3, v2, [Ljava/lang/Class;

    invoke-virtual {v0, v1, v3}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v1

    .line 177
    const/4 v3, 0x1

    invoke-virtual {v1, v3}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    .line 178
    new-array v4, v2, [Ljava/lang/Object;

    const/4 v5, 0x0

    invoke-virtual {v1, v5, v4}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v1
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_2

    .line 181
    :try_start_2
    const-string v4, "getPackageManager"

    new-array v6, v2, [Ljava/lang/Class;

    invoke-virtual {v0, v4, v6}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v4

    .line 182
    invoke-virtual {v4, v3}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    .line 183
    new-array v6, v2, [Ljava/lang/Object;

    invoke-virtual {v4, v5, v6}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_1

    .line 185
    goto :goto_1

    .line 184
    :catchall_1
    move-exception v4

    .line 187
    :goto_1
    :try_start_3
    const-string v4, "sPackageManager"

    invoke-virtual {v0, v4}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v0

    .line 188
    invoke-virtual {v0, v3}, Ljava/lang/reflect/Field;->setAccessible(Z)V

    .line 189
    invoke-virtual {v0, v1}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v4

    .line 190
    if-nez v4, :cond_1

    return-void

    .line 192
    :cond_1
    const-string v5, "android.content.pm.IPackageManager"

    invoke-static {v5}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v5

    .line 193
    nop

    .line 194
    invoke-virtual {v5}, Ljava/lang/Class;->getClassLoader()Ljava/lang/ClassLoader;

    move-result-object v6

    new-array v3, v3, [Ljava/lang/Class;

    aput-object v5, v3, v2

    new-instance v2, Lcom/relay/sig/SigKiller$1;

    invoke-direct {v2, v4}, Lcom/relay/sig/SigKiller$1;-><init>(Ljava/lang/Object;)V

    .line 193
    invoke-static {v6, v3, v2}, Ljava/lang/reflect/Proxy;->newProxyInstance(Ljava/lang/ClassLoader;[Ljava/lang/Class;Ljava/lang/reflect/InvocationHandler;)Ljava/lang/Object;

    move-result-object v2

    .line 209
    invoke-virtual {v0, v1, v2}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V

    .line 210
    invoke-static {p0, v2}, Lcom/relay/sig/SigKiller;->replacePackageManagerField(Landroid/content/Context;Ljava/lang/Object;)V

    .line 211
    if-eqz p0, :cond_2

    .line 212
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationContext()Landroid/content/Context;

    move-result-object v0

    .line 213
    if-eqz v0, :cond_2

    if-eq v0, p0, :cond_2

    .line 214
    invoke-static {v0, v2}, Lcom/relay/sig/SigKiller;->replacePackageManagerField(Landroid/content/Context;Ljava/lang/Object;)V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_2

    .line 218
    :cond_2
    goto :goto_2

    .line 217
    :catchall_2
    move-exception p0

    .line 219
    :goto_2
    return-void
.end method

.method private static initNativeRedirect(Landroid/content/Context;)V
    .locals 7

    .line 98
    const-string v0, "origin_sig.apk"

    if-nez p0, :cond_0

    return-void

    .line 100
    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v1

    iget-object v1, v1, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    .line 101
    if-eqz v1, :cond_5

    invoke-virtual {v1}, Ljava/lang/String;->isEmpty()Z

    move-result v2

    if-eqz v2, :cond_1

    goto :goto_1

    .line 102
    :cond_1
    new-instance v2, Ljava/io/File;

    invoke-virtual {p0}, Landroid/content/Context;->getFilesDir()Ljava/io/File;

    move-result-object v3

    invoke-direct {v2, v3, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    .line 103
    invoke-virtual {v2}, Ljava/io/File;->exists()Z

    move-result v3

    if-eqz v3, :cond_2

    invoke-virtual {v2}, Ljava/io/File;->length()J

    move-result-wide v3

    const-wide/16 v5, 0x0

    cmp-long v3, v3, v5

    if-nez v3, :cond_4

    .line 104
    :cond_2
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;

    move-result-object p0

    invoke-virtual {p0, v0}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;

    move-result-object p0

    .line 105
    new-instance v0, Ljava/io/FileOutputStream;

    invoke-direct {v0, v2}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V

    .line 106
    const/16 v3, 0x2000

    new-array v3, v3, [B

    .line 108
    :goto_0
    invoke-virtual {p0, v3}, Ljava/io/InputStream;->read([B)I

    move-result v4

    if-lez v4, :cond_3

    .line 109
    const/4 v5, 0x0

    invoke-virtual {v0, v3, v5, v4}, Ljava/io/FileOutputStream;->write([BII)V

    goto :goto_0

    .line 111
    :cond_3
    invoke-virtual {v0}, Ljava/io/FileOutputStream;->close()V

    .line 112
    invoke-virtual {p0}, Ljava/io/InputStream;->close()V

    .line 114
    :cond_4
    const-string p0, "sigkiller"

    invoke-static {p0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V

    .line 115
    const/4 p0, 0x1

    sput-boolean p0, Lcom/relay/sig/SigKiller;->sNativeLoaded:Z

    .line 116
    invoke-virtual {v2}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object p0

    invoke-static {v1, p0}, Lcom/relay/sig/SigKiller;->nativeInit(Ljava/lang/String;Ljava/lang/String;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 118
    goto :goto_2

    .line 101
    :cond_5
    :goto_1
    return-void

    .line 117
    :catchall_0
    move-exception p0

    .line 119
    :goto_2
    return-void
.end method

.method public static declared-synchronized install(Landroid/content/Context;)V
    .locals 3

    const-class v0, Lcom/relay/sig/SigKiller;

    monitor-enter v0

    .line 45
    :try_start_0
    sget-boolean v1, Lcom/relay/sig/SigKiller;->sInstalled:Z
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    if-eqz v1, :cond_0

    monitor-exit v0

    return-void

    .line 47
    :cond_0
    :try_start_1
    sget-object v1, Lcom/relay/sig/SigKiller;->ORIG_CERT_B64:Ljava/lang/String;

    if-eqz v1, :cond_4

    const-string v2, "__"

    invoke-virtual {v1, v2}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_1

    goto :goto_0

    .line 48
    :cond_1
    sget-object v1, Lcom/relay/sig/SigKiller;->ORIG_CERT_B64:Ljava/lang/String;

    const/4 v2, 0x0

    invoke-static {v1, v2}, Landroid/util/Base64;->decode(Ljava/lang/String;I)[B

    move-result-object v1

    .line 49
    new-instance v2, Landroid/content/pm/Signature;

    invoke-direct {v2, v1}, Landroid/content/pm/Signature;-><init>([B)V

    sput-object v2, Lcom/relay/sig/SigKiller;->sFakeSig:Landroid/content/pm/Signature;

    .line 50
    sget-object v1, Lcom/relay/sig/SigKiller;->TARGET_PKG:Ljava/lang/String;

    if-eqz v1, :cond_2

    const-string v2, "__"

    invoke-virtual {v1, v2}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_3

    :cond_2
    if-eqz p0, :cond_3

    .line 51
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;

    move-result-object v1

    sput-object v1, Lcom/relay/sig/SigKiller;->TARGET_PKG:Ljava/lang/String;

    .line 53
    :cond_3
    invoke-static {p0}, Lcom/relay/sig/SigKiller;->initNativeRedirect(Landroid/content/Context;)V

    .line 54
    invoke-static {}, Lcom/relay/sig/SigKiller;->disablePackageInfoCacheQuietly()V

    .line 55
    invoke-static {p0}, Lcom/relay/sig/SigKiller;->hookPackageManager(Landroid/content/Context;)V

    .line 56
    invoke-static {}, Lcom/relay/sig/SigKiller;->hookPackageInfoCreator()V

    .line 57
    invoke-static {p0}, Lcom/relay/sig/SigKiller;->warmAndPatchPackageInfoCache(Landroid/content/Context;)V

    .line 58
    const/4 p0, 0x1

    sput-boolean p0, Lcom/relay/sig/SigKiller;->sInstalled:Z
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    .line 60
    goto :goto_1

    .line 47
    :cond_4
    :goto_0
    monitor-exit v0

    return-void

    .line 59
    :catchall_0
    move-exception p0

    .line 61
    :goto_1
    monitor-exit v0

    return-void

    .line 44
    :catchall_1
    move-exception p0

    monitor-exit v0

    throw p0
.end method

.method private static native nativeInit(Ljava/lang/String;Ljava/lang/String;)V
.end method

.method private static native nativeRefresh()V
.end method

.method private static patchPackageInfo(Landroid/content/pm/PackageInfo;)V
    .locals 4

    .line 122
    sget-boolean v0, Lcom/relay/sig/SigKiller;->sNativeLoaded:Z

    if-eqz v0, :cond_0

    .line 123
    :try_start_0
    invoke-static {}, Lcom/relay/sig/SigKiller;->nativeRefresh()V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    :catchall_0
    move-exception v0

    .line 125
    :cond_0
    :goto_0
    if-eqz p0, :cond_6

    sget-object v0, Lcom/relay/sig/SigKiller;->sFakeSig:Landroid/content/pm/Signature;

    if-nez v0, :cond_1

    goto :goto_2

    .line 126
    :cond_1
    sget-object v0, Lcom/relay/sig/SigKiller;->TARGET_PKG:Ljava/lang/String;

    if-eqz v0, :cond_2

    iget-object v1, p0, Landroid/content/pm/PackageInfo;->packageName:Ljava/lang/String;

    invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-nez v0, :cond_2

    return-void

    .line 128
    :cond_2
    iget-object v0, p0, Landroid/content/pm/PackageInfo;->signatures:[Landroid/content/pm/Signature;

    const/4 v1, 0x0

    const/4 v2, 0x1

    if-eqz v0, :cond_3

    iget-object v0, p0, Landroid/content/pm/PackageInfo;->signatures:[Landroid/content/pm/Signature;

    array-length v0, v0

    if-lez v0, :cond_3

    .line 129
    new-array v0, v2, [Landroid/content/pm/Signature;

    sget-object v3, Lcom/relay/sig/SigKiller;->sFakeSig:Landroid/content/pm/Signature;

    aput-object v3, v0, v1

    iput-object v0, p0, Landroid/content/pm/PackageInfo;->signatures:[Landroid/content/pm/Signature;

    .line 131
    :cond_3
    sget v0, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v3, 0x1c

    if-lt v0, v3, :cond_5

    iget-object v0, p0, Landroid/content/pm/PackageInfo;->signingInfo:Landroid/content/pm/SigningInfo;

    if-eqz v0, :cond_5

    .line 133
    :try_start_1
    iget-object v0, p0, Landroid/content/pm/PackageInfo;->signingInfo:Landroid/content/pm/SigningInfo;

    invoke-virtual {v0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v0

    const-string v3, "mSigningDetails"

    invoke-virtual {v0, v3}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v0

    .line 134
    invoke-virtual {v0, v2}, Ljava/lang/reflect/Field;->setAccessible(Z)V

    .line 135
    iget-object p0, p0, Landroid/content/pm/PackageInfo;->signingInfo:Landroid/content/pm/SigningInfo;

    invoke-virtual {v0, p0}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object p0

    .line 136
    if-eqz p0, :cond_4

    .line 137
    new-array v0, v2, [Landroid/content/pm/Signature;

    sget-object v2, Lcom/relay/sig/SigKiller;->sFakeSig:Landroid/content/pm/Signature;

    aput-object v2, v0, v1

    .line 138
    const-string v1, "signatures"

    invoke-static {p0, v1, v0}, Lcom/relay/sig/SigKiller;->setFieldIfPresent(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)V

    .line 139
    const-string v1, "mSignatures"

    invoke-static {p0, v1, v0}, Lcom/relay/sig/SigKiller;->setFieldIfPresent(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)V

    .line 140
    const-string v1, "pastSigningCertificates"

    invoke-static {p0, v1, v0}, Lcom/relay/sig/SigKiller;->setFieldIfPresent(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)V

    .line 141
    const-string v1, "mPastSigningCertificates"

    invoke-static {p0, v1, v0}, Lcom/relay/sig/SigKiller;->setFieldIfPresent(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    .line 144
    :cond_4
    goto :goto_1

    .line 143
    :catchall_1
    move-exception p0

    .line 146
    :cond_5
    :goto_1
    return-void

    .line 125
    :cond_6
    :goto_2
    return-void
.end method

.method private static replacePackageManagerField(Landroid/content/Context;Ljava/lang/Object;)V
    .locals 2

    .line 158
    if-nez p0, :cond_0

    return-void

    .line 160
    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;

    move-result-object p0

    .line 161
    if-eqz p0, :cond_1

    .line 162
    invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v0

    const-string v1, "mPM"

    invoke-virtual {v0, v1}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v0

    .line 163
    const/4 v1, 0x1

    invoke-virtual {v0, v1}, Ljava/lang/reflect/Field;->setAccessible(Z)V

    .line 164
    invoke-virtual {v0, p0, p1}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 167
    :cond_1
    goto :goto_0

    .line 166
    :catchall_0
    move-exception p0

    .line 168
    :goto_0
    return-void
.end method

.method private static setFieldIfPresent(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)V
    .locals 1

    .line 150
    :try_start_0
    invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v0

    invoke-virtual {v0, p1}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object p1

    .line 151
    const/4 v0, 0x1

    invoke-virtual {p1, v0}, Ljava/lang/reflect/Field;->setAccessible(Z)V

    .line 152
    invoke-virtual {p1, p0, p2}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 154
    goto :goto_0

    .line 153
    :catchall_0
    move-exception p0

    .line 155
    :goto_0
    return-void
.end method

.method private static warmAndPatchPackageInfoCache(Landroid/content/Context;)V
    .locals 5

    .line 73
    if-eqz p0, :cond_3

    sget-object v0, Lcom/relay/sig/SigKiller;->TARGET_PKG:Ljava/lang/String;

    if-nez v0, :cond_0

    goto :goto_3

    .line 75
    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;

    move-result-object p0

    .line 76
    if-nez p0, :cond_1

    return-void

    .line 77
    :cond_1
    const/4 v0, 0x7

    new-array v1, v0, [I

    fill-array-data v1, :array_0

    .line 86
    const/4 v2, 0x0

    :goto_0
    if-ge v2, v0, :cond_2

    aget v3, v1, v2
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    .line 88
    :try_start_1
    sget-object v4, Lcom/relay/sig/SigKiller;->TARGET_PKG:Ljava/lang/String;

    invoke-virtual {p0, v4, v3}, Landroid/content/pm/PackageManager;->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;

    move-result-object v3

    .line 89
    invoke-static {v3}, Lcom/relay/sig/SigKiller;->patchPackageInfo(Landroid/content/pm/PackageInfo;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    .line 91
    goto :goto_1

    .line 90
    :catchall_0
    move-exception v3

    .line 86
    :goto_1
    add-int/lit8 v2, v2, 0x1

    goto :goto_0

    .line 94
    :cond_2
    goto :goto_2

    .line 93
    :catchall_1
    move-exception p0

    .line 95
    :goto_2
    return-void

    .line 73
    :cond_3
    :goto_3
    return-void

    nop

    :array_0
    .array-data 4
        0x0
        0x40
        0x8000000
        0x8000040
        0x80
        0xc0
        0x8000080
    .end array-data
.end method
