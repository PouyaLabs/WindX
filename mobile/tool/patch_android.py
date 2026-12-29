"""Adjusts the android/ folder that "flutter create" generated. Run from mobile/.

Stops with an error if the Flutter template changed and a setting can't be applied.
"""
import os
import re
import shutil
from pathlib import Path

APP = Path("android/app")


def sub(path: Path, pattern: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    text, n = re.subn(pattern, new, text, count=1)
    if not n:
        raise SystemExit(f"{path}: pattern not found: {pattern}")
    path.write_text(text, encoding="utf-8")


gradle = APP / "build.gradle.kts"
sub(gradle, r"minSdk\s*=\s*[\w.]+", "minSdk = 24")

manifest = APP / "src/main/AndroidManifest.xml"
sub(manifest, r'android:label="[^"]*"', 'android:label="WindBro" android:allowBackup="false"')
sub(manifest, r"<application", '<uses-permission android:name="android.permission.INTERNET"/>\n'
    '    <uses-permission android:name="android.permission.POST_NOTIFICATIONS"/>\n'
    '    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>\n    <application')

# the protocol test runs the engine without a VPN, which needs the plugin's proxy-only service
sub(manifest, r"</application>", '''    <service
            android:name="com.qusadprod.sing_box.service.SingBoxProxyService"
            android:exported="false"
            android:foregroundServiceType="specialUse">
            <property android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE" android:value="proxy"/>
        </service>
    </application>''')
sub(manifest, r"<application", '<uses-permission android:name="android.permission.FOREGROUND_SERVICE"/>\n'
    '    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE"/>\n    <application')

shutil.copy("tool/MainActivity.kt", APP / "src/main/kotlin/com/windbro/windbro_mobile/MainActivity.kt")

shutil.copy("tool/Ikev2.kt", APP / "src/main/kotlin/com/windbro/windbro_mobile/Ikev2.kt")

# launcher icon (replaces the Flutter one, adds the adaptive version)
shutil.copytree("tool/res", APP / "src/main/res", dirs_exist_ok=True)

# keep the Go core's Java classes if the release build shrinks code
(APP / "proguard-rules.pro").write_text(
    "-keep class go.** { *; }\n-keep class io.nekohasekai.** { *; }\n", encoding="utf-8")

# release signing, only when the GitHub secrets are set (otherwise the debug key is used)
if os.environ.get("KEYSTORE_PASSWORD") and Path("android/release.jks").is_file():
    sub(gradle, r"buildTypes\s*\{", '''signingConfigs {
        create("release") {
            storeFile = file("../release.jks")
            storePassword = System.getenv("KEYSTORE_PASSWORD")
            keyAlias = "windbro"
            keyPassword = System.getenv("KEYSTORE_PASSWORD")
        }
    }

    buildTypes {''')
    sub(gradle, r'signingConfigs\.getByName\("debug"\)', 'signingConfigs.getByName("release")')

print("android/ patched")
