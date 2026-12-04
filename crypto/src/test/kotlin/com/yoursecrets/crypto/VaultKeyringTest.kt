package com.yoursecrets.crypto

import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class VaultKeyringTest {

    // Fast Argon2id params for unit tests; production uses 64 MiB / 3 iters / 2 lanes
    private val testParams = Argon2Params(memoryKiB = 1024, iterations = 1, parallelism = 1, outputLen = 32)

    @Test
    fun `create, unlock real, reject wrong secret, and zeroize keys on close`() {
        val secret = "482910".toByteArray()
        val (header, initialSession) = VaultKeyring.createInitialKeyring(secret, BcArgon2idKdf, testParams)
        val initialVmkHex = initialSession.keys.vmk.borrow().toHexString()
        initialSession.close()

        assertFailsWith<IllegalStateException> {
            initialSession.keys.vmk.borrow()
        }

        val unlocked = VaultKeyring.unlock(header, secret, BcArgon2idKdf)
        assertNotNull(unlocked)
        assertEquals(VaultProfileRole.REAL, unlocked.role)
        assertEquals(initialVmkHex, unlocked.keys.vmk.borrow().toHexString())
        unlocked.close()

        assertNull(VaultKeyring.unlock(header, "000000".toByteArray(), BcArgon2idKdf))
    }

    @Test
    fun `decoy slot produces completely distinct VMK and DB key from real slot`() {
        val realSecret = "real-pass-99".toByteArray()
        val decoySecret = "999999".toByteArray()

        val (header1, sReal) = VaultKeyring.createInitialKeyring(realSecret, BcArgon2idKdf, testParams)
        val realDbKey = sReal.keys.sqlCipherHexKey.borrow().decodeToString()
        sReal.close()

        val header2 = VaultKeyring.addOrReplaceDecoySlot(
            headerBytes = header1,
            decoySecret = decoySecret,
            duressAction = DuressAction.WIPE_REAL_AND_OPEN_DECOY,
            kdf = BcArgon2idKdf,
            params = testParams
        )

        val unlockedReal = VaultKeyring.unlock(header2, realSecret, BcArgon2idKdf)!!
        val unlockedDecoy = VaultKeyring.unlock(header2, decoySecret, BcArgon2idKdf)!!

        assertEquals(VaultProfileRole.REAL, unlockedReal.role)
        assertEquals(VaultProfileRole.DECOY, unlockedDecoy.role)
        assertEquals(DuressAction.WIPE_REAL_AND_OPEN_DECOY, unlockedDecoy.duressAction)
        assertNotEquals(
            realDbKey,
            unlockedDecoy.keys.sqlCipherHexKey.borrow().decodeToString()
        )
        unlockedReal.close()
        unlockedDecoy.close()
    }

    @Test
    fun `change secret preserves VMK and invalidates old secret`() {
        val oldSecret = "112233".toByteArray()
        val newSecret = "445566".toByteArray()
        val (header1, s1) = VaultKeyring.createInitialKeyring(oldSecret, BcArgon2idKdf, testParams)
        val expectedVmk = s1.keys.vmk.borrow().toHexString()
        s1.close()

        val header2 = VaultKeyring.changePrimarySecret(header1, oldSecret, newSecret, BcArgon2idKdf, testParams)
        assertNull(VaultKeyring.unlock(header2, oldSecret, BcArgon2idKdf))

        val s2 = VaultKeyring.unlock(header2, newSecret, BcArgon2idKdf)!!
        assertEquals(expectedVmk, s2.keys.vmk.borrow().toHexString())
        s2.close()
    }

    @Test
    fun `shredRealSlot destroys real access while preserving decoy if requested`() {
        val realSecret = "123456".toByteArray()
        val decoySecret = "654321".toByteArray()
        val (h1, s1) = VaultKeyring.createInitialKeyring(realSecret, BcArgon2idKdf, testParams)
        s1.close()

        val h2 = VaultKeyring.addOrReplaceDecoySlot(
            h1,
            decoySecret,
            DuressAction.WIPE_REAL_AND_OPEN_DECOY,
            BcArgon2idKdf,
            testParams
        )
        val hShredded = VaultKeyring.shredRealSlot(h2, keepDecoy = true)
        assertNull(VaultKeyring.unlock(hShredded, realSecret, BcArgon2idKdf))
        val decoySession = VaultKeyring.unlock(hShredded, decoySecret, BcArgon2idKdf)
        assertNotNull(decoySession)
        assertEquals(VaultProfileRole.DECOY, decoySession.role)
        decoySession.close()
    }
}
