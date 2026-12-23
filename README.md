# AML Patcher

Android app that patches Android Mod Loader (AML, 32-bit) into another app's APK, on the phone.

## What it does

1. Reads the app's APK (or all split APKs of an installed app).
2. Finds every `System.loadLibrary(String)` call in the DEX files and redirects it to a small hook class.
3. The hook loads the real library, and after the game's main library is loaded it loads `libAML.so` and calls `net.rusjj.amlcore.launchAMLCore("")` (the AML 1.4.1+ start sequence).
4. Adds `lib/armeabi-v7a/libAML.so`, the hook DEX, then signs the APK (v2/v3) with a key generated on the phone.
5. Installs it through the system installer.

## Icon and storage redirect

- The launcher icon is the AML icon (adaptive).
- Optional (on by default): `Context.getObbDir`, `getExternalFilesDir`, `getExternalCacheDir` and their plural forms are redirected to
  `/storage/emulated/0/Android_unprotected/obb/<package>/` and
  `/storage/emulated/0/Android_unprotected/data/<package>/files|cache/`. Put the game's OBB and data there.
- Paths hardcoded as text or inside native libraries are not changed.
- On Android 11+ a game targeting API 30+ also needs all-files access to read that folder.

## Use

1. Choose an installed app or an APK file.
2. Pick the game's main native library (largest one is preselected).
3. Tap Patch, then Uninstall original app (data is deleted), then Install patched app.

## Limits

- 32-bit only (the bundled `libAML.so` is armeabi-v7a). 64-bit libraries are removed so the game runs as 32-bit.
- Games that never call `System.loadLibrary` (NativeActivity, custom loaders) are not supported.
- Games that check their own signature or use Play Integrity will refuse to run.
- The original must be uninstalled first, which deletes its internal data.
- XAPK/APKS bundle files are not read; pick an installed app or a single APK.
- Replace `app/src/main/assets/libAML.so` to bundle a different AML build.
