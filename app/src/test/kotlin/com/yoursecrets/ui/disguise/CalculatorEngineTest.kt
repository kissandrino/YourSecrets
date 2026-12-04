package com.yoursecrets.ui.disguise

import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class CalculatorEngineTest {

    @Test
    fun `standard arithmetic operations evaluate accurately`() {
        val calc = CalculatorEngine()
        calc.onDigit('1')
        calc.onDigit('2')
        calc.onOperator(CalcOp.ADD)
        calc.onDigit('8')
        assertNull(calc.onEquals())
        assertEquals("20", calc.state.display)

        calc.onOperator(CalcOp.MUL)
        calc.onDigit('3')
        assertNull(calc.onEquals())
        assertEquals("60", calc.state.display)

        calc.onOperator(CalcOp.DIV)
        calc.onDigit('0')
        assertNull(calc.onEquals())
        assertEquals("Error", calc.state.display)
    }

    @Test
    fun `pure digit sequence of 4+ digits followed by equals emits unlock candidate`() {
        val calc = CalculatorEngine()
        "482910".forEach { calc.onDigit(it) }
        val candidate = calc.onEquals()
        assertEquals("482910", candidate)
    }

    @Test
    fun `digit sequence after operator does not emit unlock candidate`() {
        val calc = CalculatorEngine()
        calc.onDigit('1')
        calc.onOperator(CalcOp.ADD)
        "123456".forEach { calc.onDigit(it) }
        val candidate = calc.onEquals()
        assertNull(candidate)
        assertEquals("123457", calc.state.display)
    }
}
