import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.lanxfer"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.lanxfer"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
        resourceConfigurations += listOf("en", "in")
        ndk {
            debugSymbolLevel = "NONE"
        }
    }

    signingConfigs {
        create("release") {
            val keystoreFile = file("/home/rasyidk/vscode/my-keystore/developer-keystore.p12")
            val configFile = file("/home/rasyidk/vscode/my-keystore/.config")
            val configText = if (configFile.exists()) configFile.readText() else ""
            val pwFromConfig = Regex("""(?m)^(?:set\s+(?:-\w+\s+)*)?PW(?:=|\s+)["']?([^"'\r\n]+?)["']?\s*$""")
                .find(configText)
                ?.groupValues
                ?.getOrNull(1)
                ?.trim()
            val pw = System.getenv("LANXFER_KEYSTORE_PW")
                ?: pwFromConfig
                ?: ""
            storeFile = keystoreFile
            storeType = "PKCS12"
            storePassword = pw
            keyAlias = System.getenv("LANXFER_KEY_ALIAS") ?: "developer-main"
            keyPassword = pw
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.02.00")
    implementation(composeBom)
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")

    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.1")

    testImplementation("junit:junit:4.13.2")
}
