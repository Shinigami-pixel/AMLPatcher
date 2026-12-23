package com.amlpatcher.app

import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.rewriter.DexRewriter
import com.android.tools.smali.dexlib2.rewriter.InstructionRewriter
import com.android.tools.smali.dexlib2.rewriter.MethodReferenceRewriter
import com.android.tools.smali.dexlib2.rewriter.Rewriter
import com.android.tools.smali.dexlib2.rewriter.RewriterModule
import com.android.tools.smali.dexlib2.rewriter.Rewriters
import com.android.tools.smali.dexlib2.writer.io.FileDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.android.tools.smali.smali.Smali
import com.android.tools.smali.smali.SmaliOptions
import java.io.File
import java.io.FileInputStream

object DexPatcher {

    class ScanOutcome(val total: Int, val libs: Map<String, Int>, val storage: Int)

    private const val HOOK_CLASS = "Lnet/rusjj/AMLHook;"
    private const val STR = "Ljava/lang/String;"
    private const val FILE = "Ljava/io/File;"
    private const val FILES = "[Ljava/io/File;"
    private const val CTX = "Landroid/content/Context;"

    /** Where redirected game data and OBB live. */
    const val UNPROTECTED_ROOT = "/storage/emulated/0/Android_unprotected"

    /** Context methods that are redirected to AMLHook (name -> parameter list, return type). */
    private fun storageProto(name: String): Pair<List<String>, String>? = when (name) {
        "getObbDir", "getExternalCacheDir" -> Pair(emptyList(), FILE)
        "getExternalFilesDir" -> Pair(listOf(STR), FILE)
        "getObbDirs", "getExternalCacheDirs" -> Pair(emptyList(), FILES)
        "getExternalFilesDirs" -> Pair(listOf(STR), FILES)
        else -> null
    }

    private fun isStorageCall(ref: MethodReference): Boolean {
        val proto = storageProto(ref.name) ?: return false
        if (ref.returnType != proto.second) return false
        val p = ref.parameterTypes
        if (p.size != proto.first.size) return false
        for (k in p.indices) if (p[k].toString() != proto.first[k]) return false
        val dc = ref.definingClass
        // framework classes and app subclasses of Context are fine; skip other libraries' own classes
        return !dc.startsWith("Ljava/") && !dc.startsWith("Lkotlin/")
    }

    private fun storageHookRef(ref: MethodReference): MethodReference {
        val proto = storageProto(ref.name)!!
        return ImmutableMethodReference(HOOK_CLASS, ref.name, listOf(CTX) + proto.first, proto.second)
    }

    private fun redirectInstruction(x: Instruction, defined: Set<String>): Instruction? {
        if (x.opcode != Opcode.INVOKE_VIRTUAL && x.opcode != Opcode.INVOKE_VIRTUAL_RANGE) return null
        val ref = (x as? ReferenceInstruction)?.reference as? MethodReference ?: return null
        if (!isStorageCall(ref)) return null
        if (defined.contains(ref.definingClass + "->" + ref.name)) return null
        val hook = storageHookRef(ref)
        return when (x) {
            is Instruction35c -> ImmutableInstruction35c(
                Opcode.INVOKE_STATIC, x.registerCount, x.registerC, x.registerD,
                x.registerE, x.registerF, x.registerG, hook
            )
            is Instruction3rc -> ImmutableInstruction3rc(
                Opcode.INVOKE_STATIC_RANGE, x.startRegister, x.registerCount, hook
            )
            else -> null
        }
    }

    private val HOOK_REF = ImmutableMethodReference(
        HOOK_CLASS, "load", listOf("Ljava/lang/String;"), "V"
    )

    private fun isLoadLibrary(ref: MethodReference): Boolean {
        if (ref.definingClass != "Ljava/lang/System;" || ref.name != "loadLibrary") return false
        val p = ref.parameterTypes
        return p.size == 1 && p[0].toString() == "Ljava/lang/String;"
    }

    private fun openDex(file: File): DexFile {
        val header = ByteArray(8)
        FileInputStream(file).use { it.read(header) }
        // "dex\n035\0" -> version number at bytes 4..6
        val version = String(header, 4, 3, Charsets.US_ASCII).toIntOrNull() ?: 35
        return DexFileFactory.loadDexFile(file, Opcodes.forDexVersion(version))
    }

    private fun constStringBefore(ins: List<Instruction>, callIndex: Int, reg: Int): String? {
        if (reg < 0) return null
        var j = callIndex - 1
        val stop = maxOf(0, callIndex - 12)
        while (j >= stop) {
            val y = ins[j]
            if ((y.opcode == Opcode.CONST_STRING || y.opcode == Opcode.CONST_STRING_JUMBO) &&
                y is OneRegisterInstruction && y.registerA == reg
            ) {
                val r = (y as ReferenceInstruction).reference
                return (r as? StringReference)?.string
            }
            j--
        }
        return null
    }

    /** Counts System.loadLibrary(String) call sites and the constant library names they use. */
    fun scan(dexFile: File): ScanOutcome {
        val dex = openDex(dexFile)
        var total = 0
        var storage = 0
        val libs = HashMap<String, Int>()
        for (cls in dex.classes) {
            for (m in cls.methods) {
                val impl = m.implementation ?: continue
                val ins = impl.instructions.toList()
                for (i in ins.indices) {
                    val x = ins[i]
                    if (x.opcode == Opcode.INVOKE_VIRTUAL || x.opcode == Opcode.INVOKE_VIRTUAL_RANGE) {
                        val vr = (x as? ReferenceInstruction)?.reference as? MethodReference
                        if (vr != null && isStorageCall(vr)) storage++
                        continue
                    }
                    if (x.opcode != Opcode.INVOKE_STATIC && x.opcode != Opcode.INVOKE_STATIC_RANGE) continue
                    val ref = (x as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (!isLoadLibrary(ref)) continue
                    total++
                    val reg = when (x) {
                        is Instruction35c -> x.registerC
                        is Instruction3rc -> x.startRegister
                        else -> -1
                    }
                    val name = constStringBefore(ins, i, reg)
                    if (name != null) libs[name] = (libs[name] ?: 0) + 1
                }
            }
        }
        return ScanOutcome(total, libs, storage)
    }

    /**
     * Rewrites every System.loadLibrary(String) call to AMLHook.load(String) and, when [redirect]
     * is set, Context.getObbDir / getExternalFilesDir / getExternalCacheDir (and the plural forms)
     * to AMLHook versions that point into Android_unprotected.
     */
    fun rewrite(inFile: File, outFile: File, redirect: Boolean) {
        val dex = openDex(inFile)
        val defined = HashSet<String>()
        if (redirect) {
            for (cls in dex.classes) {
                for (m in cls.methods) {
                    if (storageProto(m.name) != null) defined.add(cls.type + "->" + m.name)
                }
            }
        }
        val module = object : RewriterModule() {
            override fun getInstructionRewriter(rewriters: Rewriters): Rewriter<Instruction> {
                return object : InstructionRewriter(rewriters) {
                    override fun rewrite(instruction: Instruction): Instruction {
                        if (redirect) {
                            val r = redirectInstruction(instruction, defined)
                            if (r != null) return r
                        }
                        return super.rewrite(instruction)
                    }
                }
            }

            override fun getMethodReferenceRewriter(rewriters: Rewriters): Rewriter<MethodReference> {
                return object : MethodReferenceRewriter(rewriters) {
                    override fun rewrite(methodReference: MethodReference): MethodReference {
                        if (isLoadLibrary(methodReference)) return HOOK_REF
                        return super.rewrite(methodReference)
                    }
                }
            }
        }
        val rewritten = DexRewriter(module).dexFileRewriter.rewrite(dex)
        DexPool.writeTo(FileDataStore(outFile), rewritten)
    }

    private fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"")

    private fun hookSmali(target: String): String = """
.class public Lnet/rusjj/AMLHook;
.super Ljava/lang/Object;
.source "AMLHook.java"

.field private static started:Z

.method public static load(Ljava/lang/String;)V
    .registers 2
    invoke-static {p0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
    const-string v0, "${esc(target)}"
    invoke-virtual {v0, p0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v0
    if-eqz v0, :done
    invoke-static {}, Lnet/rusjj/AMLHook;->start()V
    :done
    return-void
.end method

.method private static start()V
    .registers 1
    sget-boolean v0, Lnet/rusjj/AMLHook;->started:Z
    if-nez v0, :done
    const/4 v0, 0x1
    sput-boolean v0, Lnet/rusjj/AMLHook;->started:Z
    const-string v0, "AML"
    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
    const-string v0, ""
    invoke-static {v0}, Lnet/rusjj/amlcore;->launchAMLCore(Ljava/lang/String;)V
    :done
    return-void
.end method

.method private static dir(Ljava/lang/String;)Ljava/io/File;
    .registers 2
    new-instance v0, Ljava/io/File;
    invoke-direct {v0, p0}, Ljava/io/File;-><init>(Ljava/lang/String;)V
    invoke-virtual {v0}, Ljava/io/File;->mkdirs()Z
    return-object v0
.end method

.method public static getObbDir(Landroid/content/Context;)Ljava/io/File;
    .registers 3
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v0
    const-string v1, "${UNPROTECTED_ROOT}/obb/"
    invoke-virtual {v1, v0}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    invoke-static {v0}, Lnet/rusjj/AMLHook;->dir(Ljava/lang/String;)Ljava/io/File;
    move-result-object v0
    return-object v0
.end method

.method public static getExternalCacheDir(Landroid/content/Context;)Ljava/io/File;
    .registers 3
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v0
    const-string v1, "${UNPROTECTED_ROOT}/data/"
    invoke-virtual {v1, v0}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    const-string v1, "/cache"
    invoke-virtual {v0, v1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    invoke-static {v0}, Lnet/rusjj/AMLHook;->dir(Ljava/lang/String;)Ljava/io/File;
    move-result-object v0
    return-object v0
.end method

.method public static getExternalFilesDir(Landroid/content/Context;Ljava/lang/String;)Ljava/io/File;
    .registers 4
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
    move-result-object v0
    const-string v1, "${UNPROTECTED_ROOT}/data/"
    invoke-virtual {v1, v0}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    const-string v1, "/files"
    invoke-virtual {v0, v1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    if-eqz p1, :notype
    const-string v1, "/"
    invoke-virtual {v0, v1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v0, p1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    :notype
    invoke-static {v0}, Lnet/rusjj/AMLHook;->dir(Ljava/lang/String;)Ljava/io/File;
    move-result-object v0
    return-object v0
.end method

.method public static getObbDirs(Landroid/content/Context;)[Ljava/io/File;
    .registers 4
    invoke-static {p0}, Lnet/rusjj/AMLHook;->getObbDir(Landroid/content/Context;)Ljava/io/File;
    move-result-object v0
    const/4 v1, 0x1
    new-array v1, v1, [Ljava/io/File;
    const/4 v2, 0x0
    aput-object v0, v1, v2
    return-object v1
.end method

.method public static getExternalCacheDirs(Landroid/content/Context;)[Ljava/io/File;
    .registers 4
    invoke-static {p0}, Lnet/rusjj/AMLHook;->getExternalCacheDir(Landroid/content/Context;)Ljava/io/File;
    move-result-object v0
    const/4 v1, 0x1
    new-array v1, v1, [Ljava/io/File;
    const/4 v2, 0x0
    aput-object v0, v1, v2
    return-object v1
.end method

.method public static getExternalFilesDirs(Landroid/content/Context;Ljava/lang/String;)[Ljava/io/File;
    .registers 5
    invoke-static {p0, p1}, Lnet/rusjj/AMLHook;->getExternalFilesDir(Landroid/content/Context;Ljava/lang/String;)Ljava/io/File;
    move-result-object v0
    const/4 v1, 0x1
    new-array v1, v1, [Ljava/io/File;
    const/4 v2, 0x0
    aput-object v0, v1, v2
    return-object v1
.end method
""".trimIndent() + "\n"

    // Same class AML ships in external/java/net/rusjj/amlcore.smali (JNI symbol Java_net_rusjj_amlcore_launchAMLCore).
    private val CORE_SMALI = """
.class public Lnet/rusjj/amlcore;
.super Ljava/lang/Object;
.source "amlcore.java"

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static native launchAMLCore(Ljava/lang/String;)V
.end method
""".trimIndent() + "\n"

    /** Assembles the two helper classes into a standalone DEX that is added to the APK. */
    fun buildHookDex(work: File, target: String): ByteArray {
        val root = File(work, "smali")
        val dir = File(root, "net/rusjj")
        dir.mkdirs()
        File(dir, "AMLHook.smali").writeText(hookSmali(target))
        File(dir, "amlcore.smali").writeText(CORE_SMALI)
        val out = File(work, "hook.dex")
        val opts = SmaliOptions()
        opts.outputDexFile = out.path
        opts.apiLevel = 24
        val ok = Smali.assemble(opts, root.path)
        if (!ok || !out.exists()) throw IllegalStateException("could not assemble the AML hook classes")
        return out.readBytes()
    }
}
