package com.yoursecrets.ui.disguise

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.yoursecrets.YourSecretsApp
import com.yoursecrets.security.UnlockOutcome
import com.yoursecrets.security.VaultSessionState
import com.yoursecrets.ui.theme.YourSecretsColors
import com.yoursecrets.ui.theme.YourSecretsTheme
import com.yoursecrets.ui.vault.VaultActivity
import kotlinx.coroutines.launch

/**
 * Genuine working Calculator disguise activity.
 * Entering the user's secret numeric PIN followed by `=` silently unlocks and opens `VaultActivity`;
 * any other input behaves identically to a normal pocket calculator.
 */
class CalculatorActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        )
        val container = (application as YourSecretsApp).container

        // If vault isn't initialized yet, go straight to VaultActivity onboarding
        if (container.sessionManager.state.value is VaultSessionState.Uninitialized) {
            startActivity(Intent(this, VaultActivity::class.java))
            finish()
            return
        }

        setContent {
            YourSecretsTheme {
                val engine = remember { CalculatorEngine() }
                var calcState by remember { mutableStateOf(engine.state) }
                val scope = rememberCoroutineScope()

                CalculatorScreen(
                    state = calcState,
                    onDigit = {
                        engine.onDigit(it)
                        calcState = engine.state
                    },
                    onDecimal = {
                        engine.onDecimal()
                        calcState = engine.state
                    },
                    onBackspace = {
                        engine.onBackspace()
                        calcState = engine.state
                    },
                    onClear = {
                        engine.onClear()
                        calcState = engine.state
                    },
                    onToggleSign = {
                        engine.onToggleSign()
                        calcState = engine.state
                    },
                    onPercent = {
                        engine.onPercent()
                        calcState = engine.state
                    },
                    onOperator = {
                        engine.onOperator(it)
                        calcState = engine.state
                    },
                    onEquals = {
                        val candidate = engine.onEquals()
                        calcState = engine.state
                        if (candidate != null) {
                            scope.launch {
                                val outcome = container.sessionManager.unlockWithSecret(
                                    candidate.toByteArray(Charsets.UTF_8)
                                )
                                if (outcome is UnlockOutcome.Success || outcome is UnlockOutcome.WipedOnly) {
                                    engine.onClear()
                                    calcState = engine.state
                                    startActivity(Intent(this@CalculatorActivity, VaultActivity::class.java))
                                    finish()
                                }
                            }
                        }
                    }
                )
            }
        }
    }
}

@Composable
private fun CalculatorScreen(
    state: CalculatorState,
    onDigit: (Char) -> Unit,
    onDecimal: () -> Unit,
    onBackspace: () -> Unit,
    onClear: () -> Unit,
    onToggleSign: () -> Unit,
    onPercent: () -> Unit,
    onOperator: (CalcOp) -> Unit,
    onEquals: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(YourSecretsColors.Obsidian)
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(horizontal = 18.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.Bottom
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .padding(bottom = 16.dp),
            verticalArrangement = Arrangement.Bottom,
            horizontalAlignment = Alignment.End
        ) {
            Text(
                text = state.expression,
                style = MaterialTheme.typography.titleMedium,
                color = YourSecretsColors.TextSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(8.dp))
            Text(
                text = state.display,
                fontSize = 58.sp,
                fontWeight = FontWeight.Light,
                color = YourSecretsColors.TextPrimary,
                textAlign = TextAlign.End,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        val rows = listOf(
            listOf("C", "⌫", "%", "÷"),
            listOf("7", "8", "9", "×"),
            listOf("4", "5", "6", "-"),
            listOf("1", "2", "3", "+"),
            listOf("±", "0", ".", "=")
        )

        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            rows.forEach { row ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    row.forEach { label ->
                        val bg = when (label) {
                            "=" -> YourSecretsColors.Sky
                            "÷", "×", "-", "+" -> Color(0xFF27272A)
                            "C", "⌫", "%" -> Color(0xFF1F1F24)
                            else -> YourSecretsColors.CardSurface
                        }
                        val fg = if (label == "=") YourSecretsColors.Obsidian else YourSecretsColors.TextPrimary

                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .aspectRatio(1.1f)
                                .clip(CircleShape)
                                .background(bg)
                                .clickable {
                                    when (label) {
                                        "C" -> onClear()
                                        "⌫" -> onBackspace()
                                        "%" -> onPercent()
                                        "±" -> onToggleSign()
                                        "." -> onDecimal()
                                        "=" -> onEquals()
                                        "+" -> onOperator(CalcOp.ADD)
                                        "-" -> onOperator(CalcOp.SUB)
                                        "×" -> onOperator(CalcOp.MUL)
                                        "÷" -> onOperator(CalcOp.DIV)
                                        else -> onDigit(label.first())
                                    }
                                },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = label,
                                fontSize = 24.sp,
                                fontWeight = FontWeight.Medium,
                                color = fg
                            )
                        }
                    }
                }
            }
        }
    }
}
