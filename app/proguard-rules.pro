# Bouncy Castle PQC (ML-KEM-1024, X25519, Argon2id, HKDF)
-keep class org.bouncycastle.jcajce.** { *; }
-keep class org.bouncycastle.jce.** { *; }
-keep class org.bouncycastle.pqc.** { *; }
-keep class org.bouncycastle.crypto.** { *; }
-dontwarn org.bouncycastle.**

# SQLCipher Android
-keep class net.zetetic.** { *; }
-dontwarn net.zetetic.**

# Argon2Kt JNI
-keep class com.lambdapioneer.argon2kt.** { *; }

# Shizuku & HiddenApiBypass
-keep class rikka.shizuku.** { *; }
-keep class com.yoursecrets.hider.IPackageHiderService** { *; }
-keep class com.yoursecrets.hider.ShizukuPackageService { *; }
-keep class org.lsposed.hiddenapibypass.** { *; }

# Room entities
-keep class com.yoursecrets.data.db.** { *; }
