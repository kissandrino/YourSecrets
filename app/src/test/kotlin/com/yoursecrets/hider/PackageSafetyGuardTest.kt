package com.yoursecrets.hider

import org.junit.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PackageSafetyGuardTest {

    @Test
    fun `valid third-party package names are accepted`() {
        assertTrue(PackageSafetyGuard.isValidPackageName("com.whatsapp"))
        assertTrue(PackageSafetyGuard.isValidPackageName("org.thoughtcrime.securesms"))
        assertFalse(PackageSafetyGuard.isProtectedPackage("org.thoughtcrime.securesms", "com.yoursecrets"))
    }

    @Test
    fun `shell injection and malformed package names are rejected`() {
        val malicious = listOf(
            "com.example; rm -rf /",
            "com.example && id",
            "-user 0 com.example",
            "com.example/../system",
            "singleword",
            ""
        )
        for (bad in malicious) {
            assertFalse(PackageSafetyGuard.isValidPackageName(bad), "Should reject: $bad")
            assertFailsWith<IllegalArgumentException> {
                PackageSafetyGuard.validateOrThrow(bad)
            }
        }
    }

    @Test
    fun `critical system packages, self, and active IMEs are protected`() {
        val protectedOnes = listOf(
            "android",
            "com.android.systemui",
            "com.android.settings",
            "com.yoursecrets",
            "com.google.android.gms",
            "com.android.vending"
        )
        for (pkg in protectedOnes) {
            assertTrue(PackageSafetyGuard.isProtectedPackage(pkg, "com.yoursecrets"))
            assertFailsWith<IllegalArgumentException> {
                PackageSafetyGuard.validateOrThrow(pkg, "com.yoursecrets")
            }
        }

        val imes = setOf("com.google.android.inputmethod.latin")
        assertTrue(
            PackageSafetyGuard.isProtectedPackage(
                "com.google.android.inputmethod.latin",
                "com.yoursecrets",
                imes
            )
        )
    }
}
