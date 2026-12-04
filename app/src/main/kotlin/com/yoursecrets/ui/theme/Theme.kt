package com.yoursecrets.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object YourSecretsColors {
    val Obsidian = Color(0xFF09090B)
    val CardSurface = Color(0xFF141418)
    val ElevatedSurface = Color(0xFF1C1C22)
    val Border = Color(0xFF27272A)
    val TextPrimary = Color(0xFFF4F4F5)
    val TextSecondary = Color(0xFFA1A1AA)
    val Emerald = Color(0xFF10B981)
    val EmeraldContainer = Color(0xFF064E3B)
    val Amber = Color(0xFFF59E0B)
    val AmberContainer = Color(0xFF451A03)
    val Crimson = Color(0xFFEF4444)
    val CrimsonContainer = Color(0xFF450A0A)
    val Sky = Color(0xFF38BDF8)
}

private val DarkPalette = darkColorScheme(
    primary = YourSecretsColors.Emerald,
    onPrimary = YourSecretsColors.Obsidian,
    primaryContainer = YourSecretsColors.EmeraldContainer,
    onPrimaryContainer = YourSecretsColors.TextPrimary,
    secondary = YourSecretsColors.Sky,
    onSecondary = YourSecretsColors.Obsidian,
    background = YourSecretsColors.Obsidian,
    onBackground = YourSecretsColors.TextPrimary,
    surface = YourSecretsColors.CardSurface,
    onSurface = YourSecretsColors.TextPrimary,
    surfaceVariant = YourSecretsColors.ElevatedSurface,
    onSurfaceVariant = YourSecretsColors.TextSecondary,
    outline = YourSecretsColors.Border,
    error = YourSecretsColors.Crimson,
    onError = YourSecretsColors.TextPrimary,
    errorContainer = YourSecretsColors.CrimsonContainer,
    onErrorContainer = YourSecretsColors.TextPrimary
)

private val AppTypography = Typography(
    headlineLarge = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 30.sp,
        lineHeight = 36.sp,
        letterSpacing = (-0.5).sp
    ),
    headlineSmall = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 16.sp,
        lineHeight = 22.sp
    ),
    bodyMedium = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp
    )
)

@Composable
fun YourSecretsTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DarkPalette,
        typography = AppTypography,
        content = content
    )
}
