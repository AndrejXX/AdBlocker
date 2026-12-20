package com.nullshield.dns.shizuku

import android.content.Context
import androidx.annotation.Keep
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

@Keep
class ShellUserService() : IShellService.Stub() {

    @Keep
    constructor(@Suppress("UNUSED_PARAMETER") context: Context) : this()

    override fun destroy() {
        exitProcess(0)
    }

    override fun exec(command: String?): String {
        if (command.isNullOrBlank()) return "EXIT:1\nEmpty command"
        return try {
            val proc = ProcessBuilder("sh", "-c", command)
                .redirectErrorStream(true)
                .start()

            val sb = StringBuilder()
            BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    if (sb.length < 16384) {
                        sb.append(line).append('\n')
                    }
                    line = reader.readLine()
                }
            }
            val finished = proc.waitFor(5, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return "EXIT:124\nCommand timed out"
            }
            "EXIT:${proc.exitValue()}\n${sb.toString().trim()}"
        } catch (e: Exception) {
            "EXIT:1\n${e.message ?: "exec error"}"
        }
    }
}
