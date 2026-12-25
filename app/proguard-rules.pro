# Preserve readable line numbers and source filenames for in-app crash logs
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Android entry points & components
-keep class com.nullshield.dns.NullShieldApp { *; }
-keep class com.nullshield.dns.vpn.** { *; }
-keep class com.nullshield.dns.sync.SyncWorker { *; }
-keep class com.nullshield.dns.widget.NullShieldWidgetProvider { *; }
-keep class com.nullshield.dns.ui.MainActivity { *; }
-keep class com.nullshield.dns.ui.widget.HourlyChartView {
    public <init>(android.content.Context);
    public <init>(android.content.Context, android.util.AttributeSet);
    public <init>(android.content.Context, android.util.AttributeSet, int);
}
-keep class com.nullshield.dns.ui.widget.PowerShieldView {
    public <init>(android.content.Context);
    public <init>(android.content.Context, android.util.AttributeSet);
    public <init>(android.content.Context, android.util.AttributeSet, int);
}

# Preserve enum values() / valueOf() used in JSON config serialization
-keepclassmembers enum com.nullshield.dns.data.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
-keepclassmembers enum com.nullshield.dns.ui.theme.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# Preserve ViewBinding classes
-keep class com.nullshield.dns.databinding.** { *; }

# Keep engine class/member names readable in crash reports without disabling R8 optimization
-keepnames class com.nullshield.dns.engine.** { *; }

# Strip verbose/debug/info logs from release bytecode
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
