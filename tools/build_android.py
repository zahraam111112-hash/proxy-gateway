#!/usr/bin/env python3
"""Build the ProxGate Local Android APK without Gradle/AGP.

Uses only the Android SDK build-tools (aapt2, d8, zipalign, apksigner) and a
JDK (javac/keytool). The Go engine binary is built separately and passed via
--go-binary (see README / deploy notes):

    CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath \
        -ldflags="-s -w" -o android/libs/arm64-v8a/libproxgateapp.so ./localapp

The script compiles resources, Java sources, DEX, packages the APK with the
native Go library under lib/arm64-v8a/, aligns and signs it with a persistent
signed keystore (android/proxgate-release.jks) so future builds update in
place.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANDROID = ROOT / "android"
BUILD = ROOT / "build_android"
DIST = ROOT / "dist"
KEYSTORE = ANDROID / "proxgate-release.jks"
KS_PASS = "proxgate-local"
KS_ALIAS = "proxgate"


def find_java_home(explicit: str | None) -> Path:
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    env = os.environ.get("JAVA_HOME")
    if env:
        candidates.append(Path(env))
    # Android Studio's bundled JBR is a reliable JDK 17/21 on dev machines.
    for p in (
        Path("C:/Program Files/Android/Android Studio/jbr"),
        Path("C:/Program Files/Android/Android Studio/jre"),
        Path("/Applications/Android Studio.app/Contents/jbr/Contents/Home"),
        Path("/usr/lib/jvm/default-java"),
    ):
        candidates.append(p)
    for cand in candidates:
        if (cand / "bin" / ("javac.exe" if os.name == "nt" else "javac")).exists() or (
            cand / "bin" / "javac"
        ).exists():
            return cand
    raise SystemExit("JDK not found (need javac/keytool); pass --java-home")


def find_sdk(explicit: str | None) -> Path:
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    for key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(key):
            candidates.append(Path(os.environ[key]))
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "Android" / "Sdk")
    candidates.append(Path.home() / "Android" / "Sdk")
    candidates.append(Path("/opt/android-sdk"))
    for cand in candidates:
        if (cand / "platforms").is_dir():
            return cand
    raise SystemExit("Android SDK not found; pass --sdk")


def run(cmd, *, env=None, cwd=None, capture=False):
    print("+", " ".join(str(c) for c in cmd))
    kwargs = {"env": env, "cwd": cwd}
    if capture:
        kwargs["capture_output"] = True
        kwargs["text"] = True
    proc = subprocess.run([str(c) for c in cmd], **kwargs)
    if proc.returncode != 0:
        if capture:
            print(proc.stdout)
            print(proc.stderr, file=sys.stderr)
        raise SystemExit("command failed: %s" % cmd[0])
    return proc


def bat_tool(path: Path):
    if os.name == "nt":
        return ["cmd", "/c", str(path)]
    return [str(path)]


def pick_build_tools(sdk: Path) -> Path:
    base = sdk / "build-tools"
    versions = []
    for item in base.iterdir():
        if item.is_dir():
            parts = [int(x) for x in re.findall(r"\d+", item.name)]
            if parts:
                versions.append((parts, item))
    if not versions:
        raise SystemExit("no build-tools found in %s" % base)
    versions.sort(key=lambda pair: pair[0])
    return versions[-1][1]


def pick_platform(sdk: Path, wanted: int = 33) -> Path:
    platforms = sdk / "platforms"
    exact = platforms / ("android-%d" % wanted)
    if (exact / "android.jar").exists():
        return exact / "android.jar"
    for item in sorted(platforms.iterdir(), reverse=True):
        if (item / "android.jar").exists():
            return item / "android.jar"
    raise SystemExit("no platforms/android-*/android.jar found in %s" % platforms)


def project_version() -> str:
    try:
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
        if m:
            return m.group(1)
    except OSError:
        pass
    return "0.4.6"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build ProxGateAndroid.apk without Gradle")
    parser.add_argument("--go-binary", default=str(ANDROID / "libs" / "arm64-v8a" / "libproxgateapp.so"),
                        help="ARM64 Go engine binary (built with GOOS=android GOARCH=arm64)")
    parser.add_argument("--sdk", default=None, help="Android SDK path")
    parser.add_argument("--java-home", default=None, help="JDK path (javac/keytool)")
    parser.add_argument("--version", default=None, help="versionName (default: pyproject version)")
    parser.add_argument("--version-code", type=int, default=1)
    parser.add_argument("--min-sdk", type=int, default=26)
    parser.add_argument("--target-sdk", type=int, default=33)
    parser.add_argument("--out", default=str(DIST / "ProxGateAndroid.apk"))
    args = parser.parse_args(argv)

    go_binary = Path(args.go_binary)
    if not go_binary.is_file():
        raise SystemExit("Go Android binary not found: %s" % go_binary)
    sdk = find_sdk(args.sdk)
    java_home = find_java_home(args.java_home)
    build_tools = pick_build_tools(sdk)
    android_jar = pick_platform(sdk, args.target_sdk)
    version = args.version or project_version()

    bin_suffix = ".exe" if os.name == "nt" else ""
    javac = java_home / "bin" / ("javac" + bin_suffix)
    keytool = java_home / "bin" / ("keytool" + bin_suffix)
    aapt2 = build_tools / ("aapt2" + bin_suffix)
    d8 = build_tools / ("d8.bat" if os.name == "nt" else "d8")
    zipalign = build_tools / ("zipalign" + bin_suffix)
    apksigner = build_tools / ("apksigner.bat" if os.name == "nt" else "apksigner")
    for tool in (javac, keytool, aapt2, d8, zipalign, apksigner):
        if not tool.exists():
            raise SystemExit("required tool missing: %s" % tool)

    env = os.environ.copy()
    env["JAVA_HOME"] = str(java_home)
    env["PATH"] = str(java_home / "bin") + os.pathsep + env.get("PATH", "")

    if BUILD.exists():
        shutil.rmtree(BUILD)
    (BUILD / "classes").mkdir(parents=True)
    (BUILD / "dex").mkdir(parents=True)
    DIST.mkdir(parents=True, exist_ok=True)

    # 1) compile resources
    res_zip = BUILD / "res.zip"
    run([aapt2, "compile", "--dir", ANDROID / "res", "-o", res_zip], env=env)

    # 2) link resources + manifest into base APK and generate R.java
    base_apk = BUILD / "base.apk"
    gen_dir = BUILD / "gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    run([aapt2, "link", "-o", base_apk, "-I", android_jar,
         "--manifest", ANDROID / "AndroidManifest.xml",
         "--java", gen_dir,
         "--min-sdk-version", str(args.min_sdk),
         "--target-sdk-version", str(args.target_sdk),
         "--version-code", str(args.version_code),
         "--version-name", version, res_zip], env=env)

    # 3) compile Java sources (including generated R.java) against the platform jar
    java_files = sorted(str(p) for p in (ANDROID / "src").rglob("*.java"))
    java_files += sorted(str(p) for p in gen_dir.rglob("*.java"))
    run([javac, "-encoding", "UTF-8", "-source", "8", "-target", "8", "-Xlint:-options",
         "-classpath", android_jar, "-d", BUILD / "classes", *java_files], env=env)

    # 4) dex
    class_files = sorted(str(p) for p in (BUILD / "classes").rglob("*.class"))
    run(bat_tool(d8) + ["--min-api", str(args.min_sdk), "--lib", android_jar,
                        "--output", BUILD / "dex", *class_files], env=env)
    classes_dex = BUILD / "dex" / "classes.dex"
    if not classes_dex.is_file():
        raise SystemExit("d8 did not produce classes.dex")

    # 5) assemble final unsigned APK: base resources + dex + native Go lib
    unsigned = BUILD / "unsigned.apk"
    with zipfile.ZipFile(base_apk, "r") as zin, zipfile.ZipFile(unsigned, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info.filename))
        zout.write(classes_dex, "classes.dex", compress_type=zipfile.ZIP_DEFLATED)
        zout.write(go_binary, "lib/arm64-v8a/libproxgateapp.so", compress_type=zipfile.ZIP_DEFLATED)

    aligned = BUILD / "aligned.apk"
    run([zipalign, "-f", "-p", "4", unsigned, aligned], env=env)

    # 6) persistent signing key (generated once, kept for in-place updates)
    if not KEYSTORE.exists():
        print("generating signing keystore %s" % KEYSTORE)
        run([keytool, "-genkeypair", "-noprompt", "-keystore", KEYSTORE,
             "-alias", KS_ALIAS, "-keyalg", "RSA", "-keysize", "2048",
             "-validity", "10000", "-storepass", KS_PASS, "-keypass", KS_PASS,
             "-dname", "CN=ProxGate Local, O=ProxGate, C=IR"], env=env)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    signer = (bat_tool(apksigner) if os.name == "nt" else [str(apksigner)])
    run(signer + ["sign", "--ks", KEYSTORE, "--ks-key-alias", KS_ALIAS,
                  "--ks-pass", "pass:" + KS_PASS, "--key-pass", "pass:" + KS_PASS,
                  "--out", out, aligned], env=env)
    verify = (bat_tool(apksigner) if os.name == "nt" else [str(apksigner)])
    run(verify + ["verify", "--verbose", out], env=env)

    size = out.stat().st_size
    digest = sha256_file(out)
    print("\nbuilt %s" % out)
    print("size: %.2f MB (%d bytes)" % (size / (1024.0 * 1024.0), size))
    print("sha256: %s" % digest)
    print("version: %s (code %d)  minSdk=%d targetSdk=%d" % (
        version, args.version_code, args.min_sdk, args.target_sdk))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
