package com.nullshield.dns.ui

import android.content.Context
import com.nullshield.dns.NullShieldApp

object DomainTesterDialog {
    fun show(context: Context, app: NullShieldApp, prefill: String = "") {
        SiteAnalyzerDialog.show(context, app, prefill)
    }
}
