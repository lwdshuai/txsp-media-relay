.class Lcom/relay/sig/SigKiller$1;
.super Ljava/lang/Object;
.source "SigKiller.java"

# interfaces
.implements Ljava/lang/reflect/InvocationHandler;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/relay/sig/SigKiller;->hookPackageManager(Landroid/content/Context;)V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic val$origPM:Ljava/lang/Object;


# direct methods
.method constructor <init>(Ljava/lang/Object;)V
    .locals 0
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "()V"
        }
    .end annotation

    .line 196
    iput-object p1, p0, Lcom/relay/sig/SigKiller$1;->val$origPM:Ljava/lang/Object;

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public invoke(Ljava/lang/Object;Ljava/lang/reflect/Method;[Ljava/lang/Object;)Ljava/lang/Object;
    .locals 0
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    .line 199
    iget-object p1, p0, Lcom/relay/sig/SigKiller$1;->val$origPM:Ljava/lang/Object;

    invoke-virtual {p2, p1, p3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object p1

    .line 200
    invoke-virtual {p2}, Ljava/lang/reflect/Method;->getName()Ljava/lang/String;

    move-result-object p2

    .line 201
    if-eqz p2, :cond_0

    const-string p3, "getPackageInfo"

    invoke-virtual {p2, p3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result p2

    if-eqz p2, :cond_0

    instance-of p2, p1, Landroid/content/pm/PackageInfo;

    if-eqz p2, :cond_0

    .line 203
    move-object p2, p1

    check-cast p2, Landroid/content/pm/PackageInfo;

    invoke-static {p2}, Lcom/relay/sig/SigKiller;->access$000(Landroid/content/pm/PackageInfo;)V

    .line 205
    :cond_0
    return-object p1
.end method
