package com.yoursecrets.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Copies sensitive strings with Android 13+ `EXTRA_IS_SENSITIVE` preview suppression and
 * automatically clears the clipboard after 30 seconds.
 */
class SecureClipboard(context: Context) {
    private val clipboard = context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val scope = CoroutineScope(Dispatchers.Main.immediate)
    private var clearJob: Job? = null

    fun copySensitive(label: String, secretText: String, clearAfterMillis: Long = 30_000L) {
        val clip = ClipData.newPlainText(label, secretText).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        clipboard.setPrimaryClip(clip)

        clearJob?.cancel()
        clearJob = scope.launch {
            delay(clearAfterMillis)
            try {
                val current = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
                if (current == secretText) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        clipboard.clearPrimaryClip()
                    } else {
                        clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            } catch (_: Throwable) {
                // Ignore if background clipboard access is restricted
            }
        }
    }
}
