plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "app.udb.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.udb.android"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        // The two ABIs crates/udb-ffi is cross-compiled for. Pinning them means an
        // APK that is missing the pairing library fails here rather than at
        // System.loadLibrary time on a device.
        ndk { abiFilters.addAll(listOf("arm64-v8a", "x86_64")) }
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // Native SPAKE2+ pairing crypto: apps/android/build-native.sh writes
    // src/main/jniLibs/<abi>/libudb_ffi.so and those prebuilts are committed, so
    // a Gradle build needs no Rust toolchain.
    sourceSets {
        getByName("main") { jniLibs.srcDirs("src/main/jniLibs") }
    }

    packaging { jniLibs { useLegacyPackaging = false } }

    buildFeatures { compose = true }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    // Single-copy parity vectors: the authoritative JSON lives in the repo-root
    // protocol/vectors (read by the Rust suite too). Map it onto the JVM test
    // classpath instead of duplicating files, so both languages assert the same bytes.
    // Files land at classpath paths "vectors/framing.json" and "vectors/pairing.json".
    sourceSets {
        getByName("test") {
            resources.srcDir("../../../protocol")
        }
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    debugImplementation("androidx.compose.ui:ui-tooling")
    testImplementation("junit:junit:4.13.2")

    // Local-network socket work and NSD, from the Phase 1 Android side.
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")

    // Ed25519 identity: java.security Ed25519 is API 31+, this app supports API 24.
    implementation("org.bouncycastle:bcprov-jdk18on:1.77")
    // X.509 certificate builders and signature operators (not in bcprov).
    implementation("org.bouncycastle:bcpkix-jdk18on:1.77")
    // X.509 device CA/leaf generation and JSSE plumbing.
    implementation("org.conscrypt:conscrypt-android:2.5.2")
    // Trust store: the same migration 2 schema Rust's udb-core writes.
    implementation("androidx.sqlite:sqlite:2.4.0")
    implementation("androidx.sqlite:sqlite-framework:2.4.0")

    // Camera QR scanning (the link/paste entry point does not need these at runtime).
    implementation("androidx.camera:camera-core:1.3.4")
    implementation("androidx.camera:camera-camera2:1.3.4")
    implementation("androidx.camera:camera-lifecycle:1.3.4")
    implementation("androidx.camera:camera-view:1.3.4")
    implementation("com.google.mlkit:barcode-scanning:17.2.0")

    // JVM tests get the same TLS stack Android ships, so the RFC 5705 exporter is
    // exercised against a real handshake instead of a stub.
    testImplementation("org.conscrypt:conscrypt-openjdk-uber:2.5.2")

    // TrustStore needs a real SQLite + Context, so its coverage is instrumented.
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.1")
    androidTestImplementation("androidx.test:core:1.6.1")
}

// Conscrypt on a desktop JDK needs reflective access to java.net.InetAddress
// internals; the Android runtime has that by definition, a plain test JVM does not.
tasks.withType<Test>().configureEach {
    jvmArgs("--add-opens=java.base/java.net=ALL-UNNAMED")
}

// MigrationParityTest reads Rust's migrations off disk at runtime (it walks up from the
// working directory to the repo root and reads crates/udb-core/src/store.rs; the module
// directory is where that walk starts, so the relative path below is the file it gets).
// Gradle cannot see a read like that, so before this declaration editing store.rs left
// testDebugUnitTest UP-TO-DATE and printed a BUILD SUCCESSFUL the parity test took no
// part in — a stale pass on the one guard that keeps the two SQLite schemas together.
// Declared as an input of the unit test tasks only (the same `Test` selection, and the
// same module-relative path convention, the two blocks above use), so a Rust edit
// re-runs the tests that read Rust without touching anything else in the build.
tasks.withType<Test>().configureEach {
    inputs.file("../../../crates/udb-core/src/store.rs")
        .withPropertyName("udbCoreStoreSchema")
}
