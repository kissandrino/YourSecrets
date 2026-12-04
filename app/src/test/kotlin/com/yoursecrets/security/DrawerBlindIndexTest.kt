package com.yoursecrets.security

import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DrawerBlindIndexTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `blind index hides selected packages and stores zero plaintext package names on disk`() {
        val indexFile = File(tempFolder.root, "drawer_filter.bin")
        val index = DrawerBlindIndex(indexFile)

        val hidden = setOf("com.example.secretchat", "org.private.wallet")
        index.updateHiddenPackages(hidden)

        assertTrue(index.isHidden("com.example.secretchat"))
        assertTrue(index.isHidden("org.private.wallet"))
        assertFalse(index.isHidden("com.android.chrome"))

        val rawText = indexFile.readBytes().toString(Charsets.ISO_8859_1)
        assertFalse(rawText.contains("com.example.secretchat"))
        assertFalse(rawText.contains("org.private.wallet"))

        // Header = 4 (magic) + 1 (ver) + 32 (salt) + 4 (count) = 41 bytes + >= 32 * 32 entries
        assertTrue(indexFile.length() >= 41 + DrawerBlindIndex.MIN_PADDED_ENTRIES * 32)

        // Reloading from disk preserves exact lookups
        val reloaded = DrawerBlindIndex(indexFile)
        assertTrue(reloaded.isHidden("com.example.secretchat"))
        assertFalse(reloaded.isHidden("com.android.chrome"))

        reloaded.clear()
        assertFalse(indexFile.exists())
        assertFalse(reloaded.isHidden("com.example.secretchat"))
    }

    @Test
    fun `updating with empty set removes index file`() {
        val indexFile = File(tempFolder.root, "drawer_filter.bin")
        val index = DrawerBlindIndex(indexFile)
        index.updateHiddenPackages(setOf("com.example.app"))
        assertTrue(indexFile.exists())

        index.updateHiddenPackages(emptySet())
        assertEquals(false, indexFile.exists())
        assertFalse(index.isHidden("com.example.app"))
    }
}
