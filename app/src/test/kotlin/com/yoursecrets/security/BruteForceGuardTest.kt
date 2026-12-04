package com.yoursecrets.security

import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BruteForceGuardTest {

    @Test
    fun `exponential cooldown schedule escalates at 3, 5, and 7 failures`() {
        assertEquals(0L, BruteForceGuard.computeCooldownMillis(1))
        assertEquals(0L, BruteForceGuard.computeCooldownMillis(2))
        assertEquals(5_000L, BruteForceGuard.computeCooldownMillis(3))
        assertEquals(5_000L, BruteForceGuard.computeCooldownMillis(4))
        assertEquals(30_000L, BruteForceGuard.computeCooldownMillis(5))
        assertEquals(30_000L, BruteForceGuard.computeCooldownMillis(6))
        assertEquals(120_000L, BruteForceGuard.computeCooldownMillis(7))
        assertEquals(120_000L, BruteForceGuard.computeCooldownMillis(10))
    }

    @Test
    fun `panic wipe threshold respects disabled 0 and triggers at threshold`() {
        assertFalse(BruteForceGuard.shouldTriggerPanicWipe(100, 0))
        assertFalse(BruteForceGuard.shouldTriggerPanicWipe(4, 5))
        assertTrue(BruteForceGuard.shouldTriggerPanicWipe(5, 5))
        assertTrue(BruteForceGuard.shouldTriggerPanicWipe(6, 5))
    }
}
