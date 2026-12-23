package com.amlpatcher.app

import android.app.Activity
import android.app.AlertDialog
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import java.io.File

class MainActivity : Activity() {

    private lateinit var info: TextView
    private lateinit var logView: TextView
    private lateinit var libSpinner: Spinner
    private lateinit var remove64: CheckBox
    private lateinit var redirectBox: CheckBox
    private lateinit var patchBtn: Button
    private lateinit var uninstallBtn: Button
    private lateinit var installBtn: Button

    private var scan: PatchEngine.ScanResult? = null
    private var outputs: List<File> = emptyList()

    @Volatile
    private var busy = false

    private val installReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -999)
            val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: ""
            when (status) {
                PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                    @Suppress("DEPRECATION")
                    val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                    if (confirm != null) {
                        confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        startActivity(confirm)
                    }
                }
                PackageInstaller.STATUS_SUCCESS ->
                    log("Installed. Put your .so mods in the game's files folder under mods/ (Android/data/<package>/files/mods).")
                else -> log("Install failed ($status): $msg")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = dp(16)
        val root = LinearLayout(this)
        root.orientation = LinearLayout.VERTICAL
        root.setPadding(pad, pad, pad, pad)
        val scroll = ScrollView(this)
        scroll.addView(root)
        setContentView(scroll)

        val intro = TextView(this)
        intro.text = "Adds Android Mod Loader (32-bit libAML.so) to a game. " +
            "The patched app is signed with a key made on this phone, so the original must be uninstalled first (its data is deleted)."
        root.addView(intro)

        root.addView(button("Choose installed app") { pickInstalled() })
        root.addView(button("Choose APK file") { pickFile() })

        info = TextView(this)
        info.setPadding(0, dp(12), 0, dp(8))
        root.addView(info)

        libSpinner = Spinner(this)
        libSpinner.visibility = View.GONE
        root.addView(libSpinner)

        remove64 = CheckBox(this)
        remove64.text = "Remove 64-bit libraries (AML here is 32-bit; needed on 64-bit phones)"
        remove64.isChecked = true
        remove64.visibility = View.GONE
        root.addView(remove64)

        redirectBox = CheckBox(this)
        redirectBox.text = "Load game data and OBB from /storage/emulated/0/Android_unprotected/ (data/ and obb/)"
        redirectBox.isChecked = true
        redirectBox.visibility = View.GONE
        root.addView(redirectBox)

        patchBtn = button("Patch") { doPatch() }
        patchBtn.visibility = View.GONE
        root.addView(patchBtn)

        uninstallBtn = button("Uninstall original app") { uninstallOriginal() }
        uninstallBtn.visibility = View.GONE
        root.addView(uninstallBtn)

        installBtn = button("Install patched app") { installPatched() }
        installBtn.visibility = View.GONE
        root.addView(installBtn)

        logView = TextView(this)
        logView.typeface = Typeface.MONOSPACE
        logView.textSize = 12f
        logView.setTextIsSelectable(true)
        logView.setPadding(0, dp(12), 0, 0)
        root.addView(logView)

        val filter = IntentFilter(INSTALL_ACTION)
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(installReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(installReceiver, filter)
        }
    }

    override fun onDestroy() {
        unregisterReceiver(installReceiver)
        super.onDestroy()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun button(text: String, onClick: () -> Unit): Button {
        val b = Button(this)
        b.text = text
        b.setOnClickListener { onClick() }
        return b
    }

    private fun log(msg: String) {
        logView.append(msg + "\n")
    }

    private fun resetUi() {
        scan = null
        outputs = emptyList()
        libSpinner.visibility = View.GONE
        remove64.visibility = View.GONE
        redirectBox.visibility = View.GONE
        patchBtn.visibility = View.GONE
        uninstallBtn.visibility = View.GONE
        installBtn.visibility = View.GONE
        info.text = ""
        logView.text = ""
    }

    // ------------------------------------------------------------ choosing the app

    private fun pickInstalled() {
        if (busy) return
        val pm = packageManager
        val apps = pm.getInstalledApplications(0)
            .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != packageName }
            .sortedBy { pm.getApplicationLabel(it).toString().lowercase() }
        val labels = apps.map { pm.getApplicationLabel(it).toString() + "\n" + it.packageName }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Installed apps")
            .setItems(labels) { _, which ->
                val ai = apps[which]
                val files = ArrayList<File>()
                files.add(File(ai.sourceDir))
                ai.splitSourceDirs?.forEach { files.add(File(it)) }
                startScan(files, ai.packageName)
            }
            .show()
    }

    private fun pickFile() {
        if (busy) return
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT)
        i.addCategory(Intent.CATEGORY_OPENABLE)
        i.type = "*/*"
        @Suppress("DEPRECATION")
        startActivityForResult(i, REQ_FILE)
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_FILE && resultCode == RESULT_OK) {
            val uri = data?.data ?: return
            busy = true
            resetUi()
            log("Copying the APK...")
            Thread {
                try {
                    val dir = File(cacheDir, "input")
                    dir.deleteRecursively()
                    dir.mkdirs()
                    val f = File(dir, "picked.apk")
                    contentResolver.openInputStream(uri)!!.use { ins ->
                        f.outputStream().use { ins.copyTo(it) }
                    }
                    val pkg = packageManager.getPackageArchiveInfo(f.path, 0)?.packageName ?: "unknown"
                    runOnUiThread {
                        busy = false
                        startScan(listOf(f), pkg)
                    }
                } catch (e: Throwable) {
                    runOnUiThread {
                        busy = false
                        log("Could not read the file: ${e.message}")
                    }
                }
            }.start()
        } else if (requestCode == REQ_UNINSTALL) {
            refreshUninstallButton()
        }
    }

    // ------------------------------------------------------------ scan

    private fun startScan(apks: List<File>, pkg: String) {
        if (busy) return
        busy = true
        resetUi()
        info.text = "$pkg  (${apks.size} APK file(s))"
        log("Scanning...")
        Thread {
            try {
                val r = PatchEngine.scan(this, apks, pkg) { m -> runOnUiThread { log(m) } }
                runOnUiThread { showScan(r) }
            } catch (e: Throwable) {
                runOnUiThread { log("Scan failed: ${e.message}") }
            } finally {
                busy = false
            }
        }.start()
    }

    private fun showScan(r: PatchEngine.ScanResult) {
        scan = r
        info.text = r.packageName + "\n32-bit libs: " + (if (r.has32) "yes" else "no") +
            ", 64-bit libs: " + (if (r.has64) "yes" else "no") +
            ", loadLibrary call sites: " + r.totalHits
        if (!r.has32) {
            log("This app has no 32-bit (armeabi-v7a) libraries. The bundled libAML.so is 32-bit only, so it cannot be patched.")
            return
        }
        if (r.candidates.isEmpty()) {
            log("No System.loadLibrary call for a bundled native library was found. Games that start native code another way (NativeActivity, custom loaders) are not supported yet.")
            return
        }
        val labels = r.candidates.map { "lib${it.lib}.so  -  ${humanSize(it.size)}, ${it.hits} call site(s)" }
        libSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        libSpinner.setSelection(0)
        libSpinner.visibility = View.VISIBLE
        remove64.visibility = if (r.has64) View.VISIBLE else View.GONE
        redirectBox.visibility = View.VISIBLE
        log("Storage call sites that can be redirected: ${r.totalStorage}")
        storageWarning(r)
        patchBtn.visibility = View.VISIBLE
        log("Pick the game's main library (largest is preselected) and tap Patch.")
    }

    /** Android 11+ blocks apps targeting API 30+ from /storage/emulated/0/<folder> without all-files access. */
    private fun storageWarning(r: PatchEngine.ScanResult) {
        try {
            val pi = packageManager.getPackageArchiveInfo(r.apks[0].path, PackageManager.GET_PERMISSIONS)
                ?: return
            val target = pi.applicationInfo?.targetSdkVersion ?: return
            val perms = pi.requestedPermissions?.toList() ?: emptyList()
            val hasAll = perms.contains("android.permission.MANAGE_EXTERNAL_STORAGE")
            if (target >= 30 && !hasAll) {
                log("Warning: this app targets API $target and does not request all-files access. " +
                    "On Android 11+ it may not be able to read Android_unprotected. " +
                    "Games targeting API 29 or lower normally can.")
            } else {
                log("Target API $target. Storage access looks fine for Android_unprotected" +
                    (if (hasAll) " (all-files access requested)." else "."))
            }
        } catch (e: Throwable) {
            // best effort only
        }
    }

    // ------------------------------------------------------------ patch

    private fun doPatch() {
        val r = scan ?: return
        if (busy) return
        val target = r.candidates[libSpinner.selectedItemPosition].lib
        val strip = remove64.visibility == View.VISIBLE && remove64.isChecked
        val redirect = redirectBox.isChecked
        val outDir = File(getExternalFilesDir("patched"), r.packageName)
        busy = true
        patchBtn.isEnabled = false
        Thread {
            try {
                val files = PatchEngine.patch(this, r, target, strip, redirect, outDir) { m -> runOnUiThread { log(m) } }
                runOnUiThread {
                    outputs = files
                    log("Done. Patched files are in " + outDir.path)
                    installBtn.visibility = View.VISIBLE
                    refreshUninstallButton()
                }
            } catch (e: Throwable) {
                runOnUiThread { log("Patch failed: ${e.javaClass.simpleName}: ${e.message}") }
            } finally {
                busy = false
                runOnUiThread { patchBtn.isEnabled = true }
            }
        }.start()
    }

    // ------------------------------------------------------------ uninstall / install

    private fun isInstalled(pkg: String): Boolean = try {
        packageManager.getPackageInfo(pkg, 0)
        true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }

    private fun refreshUninstallButton() {
        val r = scan ?: return
        uninstallBtn.visibility =
            if (outputs.isNotEmpty() && isInstalled(r.packageName)) View.VISIBLE else View.GONE
    }

    private fun uninstallOriginal() {
        val r = scan ?: return
        AlertDialog.Builder(this)
            .setTitle("Uninstall original?")
            .setMessage("This deletes the app and its data (saves in internal storage). OBB files and Android/data stay unless Android clears them. Back up first.")
            .setPositiveButton("Uninstall") { _, _ ->
                @Suppress("DEPRECATION")
                startActivityForResult(
                    Intent(Intent.ACTION_DELETE, Uri.parse("package:" + r.packageName)),
                    REQ_UNINSTALL
                )
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun installPatched() {
        if (outputs.isEmpty()) return
        if (Build.VERSION.SDK_INT >= 26 && !packageManager.canRequestPackageInstalls()) {
            log("Allow this app to install apps, then tap Install again.")
            startActivity(
                Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName"))
            )
            return
        }
        val r = scan
        if (r != null && isInstalled(r.packageName)) {
            log("The original is still installed. Uninstall it first (signatures differ).")
            return
        }
        try {
            val pi = packageManager.packageInstaller
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            val id = pi.createSession(params)
            val session = pi.openSession(id)
            for (f in outputs) {
                f.inputStream().use { ins ->
                    session.openWrite(f.name, 0, f.length()).use { os ->
                        ins.copyTo(os)
                        session.fsync(os)
                    }
                }
            }
            val intent = Intent(INSTALL_ACTION).setPackage(packageName)
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            val pending = PendingIntent.getBroadcast(this, id, intent, flags)
            session.commit(pending.intentSender)
            session.close()
            log("Installing...")
        } catch (e: Throwable) {
            log("Install failed: ${e.message}")
        }
    }

    companion object {
        private const val REQ_FILE = 11
        private const val REQ_UNINSTALL = 12
        private const val INSTALL_ACTION = "com.amlpatcher.app.INSTALL_RESULT"
    }
}
