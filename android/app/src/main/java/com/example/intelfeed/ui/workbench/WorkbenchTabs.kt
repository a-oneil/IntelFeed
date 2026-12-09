package com.example.intelfeed.ui.workbench

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import com.example.intelfeed.ui.WorkbenchTab
import com.example.intelfeed.ui.i18n.tr
import com.example.intelfeed.ui.i18n.LocalStrings

@Composable
internal fun WorkbenchTab.displayName(): String {
    val strings = LocalStrings.current
    return when (this) {
        WorkbenchTab.ACTORS -> strings.tabThreatActors
        WorkbenchTab.MALWARE -> strings.tabMalware
        WorkbenchTab.CVES -> strings.tabVulnerabilities
        WorkbenchTab.TTPS -> strings.tabTechniques
        else -> tr(label)
    }
}
