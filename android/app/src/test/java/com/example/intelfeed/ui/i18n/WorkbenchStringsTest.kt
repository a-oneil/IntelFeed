package com.example.intelfeed.ui.i18n

import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.ui.workbench.filterFields
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WorkbenchStringsTest {
    private val placeholder = Regex("\\{\\d\\}")

    @Test
    fun everyRowHasAllLanguagesAndKeepsItsPlaceholders() {
        for ((english, row) in workbenchRows) {
            assertEquals(english, WORKBENCH_LANGUAGES.size, row.size)
            assertTrue(english, row.none { it.isBlank() })
            val expected = placeholder.findAll(english).map { it.value }.toSet()
            for (text in row) assertEquals(text, expected, placeholder.findAll(text).map { it.value }.toSet())
        }
    }

    @Test
    fun everyLanguageTableIsReachable() {
        for (code in WORKBENCH_LANGUAGES) assertEquals(code, AppStrings.forLanguage(code).language)
    }

    @Test
    fun everyTabAndFilterLabelHasARow() {
        // The first four tabs' names are AppStrings fields.
        val tabs = WorkbenchTab.entries.drop(4).map { it.label }
        val fields = WorkbenchTab.entries.flatMap { it.filterFields() }.flatMap { listOf(it.label, it.defaultLabel) }
        val numbers = Regex("\\d+")
        assertEquals(emptyList<String>(), (tabs + fields).distinct().filter { it !in workbenchRows && !numbers.matches(it) })
    }

    @Test
    fun translatesFillsInValuesAndFallsBackToEnglish() {
        val spanish = AppStrings.forLanguage("es")
        assertEquals("Todas las pestañas", spanish.tr("All tabs"))
        assertEquals("Fuentes: 3", spanish.tr("{0} sources", 3))
        assertEquals("3 sources", EnglishStrings.tr("{0} sources", 3))
        assertEquals("Splunk SPL", spanish.tr("Splunk SPL"))
        assertEquals("Versión {1} · x", spanish.tr("Version {0} · {1}", "{1}", "x"))
    }
}
