plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

// The version (ADR-0029): the node crate's (vork), a release's when
// this commit is tagged with it, else a build towards it.
// clients/android/ in the vork repository.
val repo = rootProject.projectDir.parentFile.parentFile
fun git(vararg args: String): String = try {
    ProcessBuilder(listOf("git", "-C", repo.path) + args).redirectErrorStream(true).start().inputStream.bufferedReader().readText().trim()
} catch (e: Exception) {
    ""
}
val workspaceVersion = File(repo, "Cargo.toml").readLines().dropWhile { it.trim() != "[package]" }.first { it.startsWith("version = ") }.substringAfter('"').substringBefore('"')
val commits = git("rev-list", "--count", "HEAD").toIntOrNull() ?: 1
val released = git("describe", "--exact-match", "--tags", "HEAD") == "v$workspaceVersion"
// The versionCode follows the last release tag: vX.Y.Z is X*1000000 +
// Y*10000 + Z*100, a build after it that plus the commits since. Each build
// installs over the one before, and F-Droid works a release's code out from
// its tag (packaging/fdroid).
fun code(version: String): Int = version.split('.').map { it.toInt() }.let { (x, y, z) -> x * 1_000_000 + y * 10_000 + z * 100 }
// "v0.8.0-2-gb15d071": the last release and the commits since it.
val since = Regex("""^v(\d+\.\d+\.\d+)-(\d+)-g[0-9a-f]+$""").find(git("describe", "--tags", "--long", "--match", "v[0-9]*"))
val versionCodeNow = since?.let { code(it.groupValues[1]) + it.groupValues[2].toInt() } ?: code(workspaceVersion)
// -Pfdroid: the build F-Droid makes and signs with its own key. The app then
// says its updates come from F-Droid (the dashboard offers no GitHub files),
// and the APK is left unsigned.
val fdroid = project.hasProperty("fdroid")

android {
    namespace = "org.vork.net"
    compileSdk = 34

    defaultConfig {
        applicationId = "org.vork.net"
        minSdk = 26
        targetSdk = 34
        versionCode = versionCodeNow
        versionName = if (released) workspaceVersion else "$workspaceVersion-dev.$commits"
        // Where its updates come from: "" (GitHub, the dashboard shows its files) or "F-Droid".
        buildConfigField("String", "STORE", if (fdroid) "\"F-Droid\"" else "\"\"")
        // The node can be built for 64-bit ARM phones, 32-bit ARM (TV boxes such as
        // the Mi Box run a 32-bit Android) and x86_64 emulators.
        // Only the ABIs the native build made (its jniLibs: build-apk.ps1 or
        // build-native.sh), so a device of another one isn't offered an APK
        // without the app's own libraries.
        ndk { abiFilters += (File(projectDir, "src/main/jniLibs").listFiles()?.filter { it.isDirectory }?.map { it.name } ?: emptyList()).ifEmpty { listOf("arm64-v8a") } }
    }

    // The window is the node's web dashboard (src/web/index.html), the same
    // page the desktop app and a server's browser show.
    sourceSets["main"].assets.srcDir(File(repo, "src/web"))

    buildTypes {
        // Signed with the debug key for now (testers, GitHub); F-Droid's is
        // left unsigned for F-Droid to sign.
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (!fdroid) signingConfig = signingConfigs.getByName("debug")
        }
    }

    // The node runs as a program from the native library folder (Android
    // lets an app execute its native libraries, not files it writes): it
    // must be extracted there, not left in the APK.
    packaging { jniLibs { useLegacyPackaging = true } }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { buildConfig = true }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.ktx)
    // Scanning another device's pairing code inside the app: ZXing (open source,
    // Apache-2.0, decodes on the phone; no Play services, nothing leaves it).
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}
