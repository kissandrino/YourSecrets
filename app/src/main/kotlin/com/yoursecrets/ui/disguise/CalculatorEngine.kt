package com.yoursecrets.ui.disguise

import java.math.BigDecimal
import java.math.MathContext
import java.math.RoundingMode

enum class CalcOp(val symbol: String) {
    ADD("+"),
    SUB("-"),
    MUL("×"),
    DIV("÷")
}

data class CalculatorState(
    val display: String = "0",
    val expression: String = "",
    val accumulator: BigDecimal? = null,
    val pendingOp: CalcOp? = null,
    val freshInput: Boolean = true,
    val rawDigitTriggerCandidate: String = ""
)

/**
 * Pure, unit-tested arithmetic calculator state machine with silent secret PIN trigger on `=`.
 */
class CalculatorEngine {
    var state: CalculatorState = CalculatorState()
        private set

    fun onDigit(digit: Char) {
        require(digit in '0'..'9')
        val cur = state
        val nextDisplay = if (cur.freshInput || cur.display == "0" || cur.display == "Error") {
            digit.toString()
        } else if (cur.display.length < 16) {
            cur.display + digit
        } else {
            cur.display
        }

        val nextCandidate = if (cur.pendingOp == null && cur.accumulator == null && !cur.display.contains('.')) {
            if (cur.freshInput) digit.toString() else cur.rawDigitTriggerCandidate + digit
        } else {
            ""
        }

        state = cur.copy(
            display = nextDisplay,
            freshInput = false,
            rawDigitTriggerCandidate = nextCandidate
        )
    }

    fun onDecimal() {
        val cur = state
        val next = if (cur.freshInput || cur.display == "Error") {
            "0."
        } else if (!cur.display.contains('.')) {
            cur.display + "."
        } else {
            cur.display
        }
        state = cur.copy(display = next, freshInput = false, rawDigitTriggerCandidate = "")
    }

    fun onBackspace() {
        val cur = state
        if (cur.freshInput || cur.display == "Error") {
            state = cur.copy(display = "0", freshInput = true, rawDigitTriggerCandidate = "")
            return
        }
        val next = if (cur.display.length <= 1 || (cur.display.length == 2 && cur.display.startsWith("-"))) {
            "0"
        } else {
            cur.display.dropLast(1)
        }
        val nextCand = if (cur.rawDigitTriggerCandidate.isNotEmpty()) {
            cur.rawDigitTriggerCandidate.dropLast(1)
        } else {
            ""
        }
        state = cur.copy(display = next, rawDigitTriggerCandidate = nextCand)
    }

    fun onClear() {
        state = CalculatorState()
    }

    fun onToggleSign() {
        val cur = state
        if (cur.display == "0" || cur.display == "Error") return
        val toggled = if (cur.display.startsWith("-")) cur.display.drop(1) else "-" + cur.display
        state = cur.copy(display = toggled, rawDigitTriggerCandidate = "")
    }

    fun onPercent() {
        val cur = state
        val value = cur.display.toBigDecimalOrNull() ?: return
        val pct = value.divide(BigDecimal(100), MathContext.DECIMAL64).stripTrailingZeros()
        state = cur.copy(
            display = pct.toPlainString(),
            freshInput = true,
            rawDigitTriggerCandidate = ""
        )
    }

    fun onOperator(op: CalcOp) {
        val cur = state
        val currentVal = cur.display.toBigDecimalOrNull() ?: BigDecimal.ZERO
        val newAcc = if (cur.accumulator != null && cur.pendingOp != null && !cur.freshInput) {
            eval(cur.accumulator, currentVal, cur.pendingOp) ?: run {
                state = CalculatorState(display = "Error")
                return
            }
        } else {
            currentVal
        }
        val formatted = formatNumber(newAcc)
        state = CalculatorState(
            display = formatted,
            expression = "$formatted ${op.symbol}",
            accumulator = newAcc,
            pendingOp = op,
            freshInput = true,
            rawDigitTriggerCandidate = ""
        )
    }

    /**
     * Evaluates `=`, and returns a non-null secret digit candidate if the user typed a pure
     * digit sequence (>= 4 digits) without any arithmetic operators.
     */
    fun onEquals(): String? {
        val cur = state
        if (cur.pendingOp == null && cur.accumulator == null && cur.rawDigitTriggerCandidate.length >= 4) {
            val candidate = cur.rawDigitTriggerCandidate
            state = cur.copy(freshInput = true, rawDigitTriggerCandidate = "")
            return candidate
        }

        val acc = cur.accumulator ?: return null
        val op = cur.pendingOp ?: return null
        val rhs = cur.display.toBigDecimalOrNull() ?: return null
        val result = eval(acc, rhs, op) ?: run {
            state = CalculatorState(display = "Error")
            return null
        }
        val formatted = formatNumber(result)
        state = CalculatorState(
            display = formatted,
            expression = "${formatNumber(acc)} ${op.symbol} ${formatNumber(rhs)} =",
            accumulator = null,
            pendingOp = null,
            freshInput = true,
            rawDigitTriggerCandidate = ""
        )
        return null
    }

    private fun eval(a: BigDecimal, b: BigDecimal, op: CalcOp): BigDecimal? = when (op) {
        CalcOp.ADD -> a.add(b)
        CalcOp.SUB -> a.subtract(b)
        CalcOp.MUL -> a.multiply(b)
        CalcOp.DIV -> if (b.compareTo(BigDecimal.ZERO) == 0) null else a.divide(b, 10, RoundingMode.HALF_UP)
    }

    private fun formatNumber(num: BigDecimal): String {
        val stripped = num.stripTrailingZeros()
        val text = if (stripped.scale() <= 0) {
            stripped.setScale(0, RoundingMode.UNNECESSARY).toPlainString()
        } else {
            stripped.toPlainString()
        }
        return if (text.length > 16) stripped.round(MathContext(12)).toString() else text
    }
}
