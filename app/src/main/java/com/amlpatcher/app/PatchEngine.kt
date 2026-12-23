package com.amlpatcher.app

import android.content.Context
import java.io.File

fun humanSize(n: Long): String = when {
    n < 1024L -> "$n B"
    n < 1024L * 1024L -> "${n / 1024L} KB"
    else -> "${n / (1024L * 1024L)} MB"
}

object PatchEngine {

    const val ABI32 = "armeabi-v7a"
    private val DEX_RE = Regex("classes\\d*\\.dex")

    class Candidate(val lib: String, val hits: Int, val size: Long)

    class ScanResult(
        val apks: List<File>,
        val packageName: String,
        val candidates: List<Candidate>,
        val has32: Boolean,
        val has64: Boolean,
        val totalHits: Int,
        val dexHits: Map<String, Int>,
        val totalStorage: Int,
        val dexStorage: Map<String, Int>
    )

    private fun workDir(ctx: Context): File {
        val w = File(ctx.cacheDir, "work")
        w.deleteRecursively()
        w.mkdirs()
        return w
    }

    private fun libName(entryName: String): String =
        entryName.substringAfterLast('/').removePrefix("lib").removeSuffix(".so")

    private fun isSignatureFile(name: String): Boolean {
        if (!name.startsWith("META-INF/")) return false
        val rest = name.removePrefix("META-INF/")
        if (rest.contains('/')) return false
        return rest == "MANIFEST.MF" || rest.endsWith(".SF") || rest.endsWith(".RSA") ||
            rest.endsWith(".DSA") || rest.endsWith(".EC")
    }

    fun scan(ctx: Context, apks: List<File>, packageName: String, log: (String) -> Unit): ScanResult {
        val work = workDir(ctx)
        val libSizes = HashMap<String, Long>()
        val counts = HashMap<String, Int>()
        val dexHits = HashMap<String, Int>()
        val dexStorage = HashMap<String, Int>()
        var has32 = false
        var has64 = false
        var total = 0
        var totalStorage = 0
        for ((idx, apk) in apks.withIndex()) {
            ZipSource(apk).use { z ->
                for (e in z.entries) {
                    if (e.name.startsWith("lib/$ABI32/") && e.name.endsWith(".so")) {
                        has32 = true
                        val n = libName(e.name)
                        libSizes[n] = maxOf(libSizes[n] ?: 0L, e.usize)
                    } else if (e.name.startsWith("lib/arm64-v8a/") || e.name.startsWith("lib/x86_64/")) {
                        has64 = true
                    }
                    if (DEX_RE.matches(e.name)) {
                        log("Scanning ${apk.name}/${e.name}")
                        val tmp = File(work, "scan.dex")
                        z.extractTo(e, tmp)
                        val r = DexPatcher.scan(tmp)
                        tmp.delete()
                        if (r.total > 0) dexHits["$idx:${e.name}"] = r.total
                        if (r.storage > 0) dexStorage["$idx:${e.name}"] = r.storage
                        total += r.total
                        totalStorage += r.storage
                        for ((k, v) in r.libs) counts[k] = (counts[k] ?: 0) + v
                    }
                }
            }
        }
        val candidates = counts.entries
            .filter { (libSizes[it.key] ?: 0L) > 0L }
            .map { Candidate(it.key, it.value, libSizes[it.key] ?: 0L) }
            .sortedByDescending { it.size }
        return ScanResult(
            apks, packageName, candidates, has32, has64, total, dexHits, totalStorage, dexStorage
        )
    }

    private fun isOnly64Split(z: ZipSource): Boolean {
        val has64 = z.entries.any { it.name.startsWith("lib/arm64-v8a/") || it.name.startsWith("lib/x86_64/") }
        val has32 = z.entries.any { it.name.startsWith("lib/$ABI32/") }
        val hasDex = z.entries.any { DEX_RE.matches(it.name) }
        return has64 && !has32 && !hasDex
    }

    private fun nextDexName(z: ZipSource): String {
        var max = 0
        for (e in z.entries) {
            if (!DEX_RE.matches(e.name)) continue
            val n = e.name.removePrefix("classes").removeSuffix(".dex")
            val v = if (n.isEmpty()) 1 else n.toInt()
            if (v > max) max = v
        }
        return "classes${max + 1}.dex"
    }

    fun patch(
        ctx: Context,
        scan: ScanResult,
        target: String,
        remove64: Boolean,
        redirect: Boolean,
        outDir: File,
        log: (String) -> Unit
    ): List<File> {
        val work = workDir(ctx)
        outDir.deleteRecursively()
        outDir.mkdirs()
        val libBytes = ctx.assets.open("libAML.so").use { it.readBytes() }
        log("Building AML hook for lib$target.so")
        val hookDex = DexPatcher.buildHookDex(work, target)

        val sources = scan.apks.map { ZipSource(it) }
        try {
            for (s in sources) {
                if (s.entries.any { it.name == "lib/$ABI32/libAML.so" }) {
                    throw IllegalStateException("This app already contains libAML.so (already patched?)")
                }
            }
            val libApk = sources.indexOfFirst { s -> s.entries.any { it.name == "lib/$ABI32/lib$target.so" } }
            if (libApk < 0) throw IllegalStateException("lib$target.so not found in the 32-bit libraries")
            val codeApk = sources.indexOfFirst { s -> s.entries.any { DEX_RE.matches(it.name) } }
            if (codeApk < 0) throw IllegalStateException("no classes.dex found")

            val results = ArrayList<File>()
            for ((i, src) in sources.withIndex()) {
                if (remove64 && isOnly64Split(src)) {
                    log("Leaving out 64-bit-only split ${src.file.name}")
                    continue
                }
                val unsigned = File(work, "unsigned_$i.apk")
                ZipWriter(unsigned).use { w ->
                    for (e in src.entries) {
                        if (isSignatureFile(e.name)) continue
                        if (remove64 && (e.name.startsWith("lib/arm64-v8a/") || e.name.startsWith("lib/x86_64/"))) continue
                        val hits = scan.dexHits["$i:${e.name}"] ?: 0
                        val storage = if (redirect) (scan.dexStorage["$i:${e.name}"] ?: 0) else 0
                        if (DEX_RE.matches(e.name) && (hits > 0 || storage > 0)) {
                            log("Patching ${e.name}: $hits loadLibrary, $storage storage call site(s)")
                            val inF = File(work, "in.dex")
                            val outF = File(work, "out.dex")
                            src.extractTo(e, inF)
                            DexPatcher.rewrite(inF, outF, redirect)
                            w.addData(e.name, outF.readBytes(), false, e)
                            inF.delete()
                            outF.delete()
                            continue
                        }
                        w.addRaw(src, e)
                    }
                    if (i == libApk) {
                        val stored = src.entries.any { it.name.endsWith(".so") && it.method == 0 }
                        w.addData("lib/$ABI32/libAML.so", libBytes, stored, null)
                        log("Added lib/$ABI32/libAML.so")
                    }
                    if (i == codeApk) {
                        val n = nextDexName(src)
                        w.addData(n, hookDex, false, null)
                        log("Added $n (AML loader classes)")
                    }
                }
                val outName = if (sources.size == 1) "${scan.packageName}_aml.apk" else src.file.name
                val finalFile = File(outDir, outName)
                log("Signing $outName")
                Signer.sign(ctx, unsigned, finalFile)
                unsigned.delete()
                results.add(finalFile)
            }
            return results
        } finally {
            sources.forEach { it.close() }
        }
    }
}
