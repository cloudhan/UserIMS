# SPDX-License-Identifier: Apache-2.0
"""Bazel Starlark rules for packaging UserIms.apk and userims-magisk.zip."""

def _android_arm64_transition_impl(settings, attr):
    return {
        "//command_line_option:platforms": str(Label("//platforms:android_arm64")),
        "//command_line_option:compilation_mode": "opt",
    }

_android_arm64_transition = transition(
    implementation = _android_arm64_transition_impl,
    inputs = [],
    outputs = [
        "//command_line_option:platforms",
        "//command_line_option:compilation_mode",
    ],
)

def _userims_apk_impl(ctx):
    native_so_files = ctx.attr.native_so[0].files.to_list()
    if len(native_so_files) != 1:
        fail("native_so must produce exactly one .so file")
    native_so = native_so_files[0]

    out_apk = ctx.outputs.out
    stub_srcs = ctx.files.stub_srcs
    app_srcs = ctx.files.app_srcs
    res_srcs = ctx.files.res_srcs
    manifest = ctx.file.manifest

    res_flag = ""
    if res_srcs:
        first_res = res_srcs[0].path
        idx = first_res.rfind("/res/")
        if idx == -1:
            fail("res_srcs must reside under a res/ directory: " + first_res)
        res_dir = first_res[:idx + 4]
        res_flag = '-S "{}"'.format(res_dir)

    script = """set -euo pipefail
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

R8_JAR="${{R8_JAR:-/opt/build-tools/r8.jar}}"
FRAMEWORK_RES="${{FRAMEWORK_RES:-/usr/share/android-framework-res/framework-res.apk}}"
NDK_HOME="${{ANDROID_NDK_HOME:-/opt/android-ndk}}"
NDK_STRIP="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip"
KEY_ALIAS="${{USERIMS_KEY_ALIAS:-userims}}"
STORE_PASS="${{USERIMS_STORE_PASS:-${{USERIMS_KEY_PASS:-android}}}}"
KEY_PASS="${{USERIMS_KEY_PASS:-$STORE_PASS}}"
USER_HOME="${{HOME:-}}"
if [ -z "$USER_HOME" ]; then
    USER_HOME="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6 || true)"
fi
if [ -n "${{USERIMS_KEYSTORE:-}}" ]; then
    KEYSTORE="$USERIMS_KEYSTORE"
elif [ -n "$USER_HOME" ] && mkdir -p "$USER_HOME/.android" 2>/dev/null && [ -w "$USER_HOME/.android" ]; then
    KEYSTORE="$USER_HOME/.android/userims-debug.keystore"
else
    KEYSTORE="$WORK/debug.keystore"
fi

mkdir -p "$WORK/stubs" "$WORK/app" "$WORK/dex" "$WORK/jni/lib/arm64-v8a"
cp "{native_so}" "$WORK/jni/lib/arm64-v8a/libuims.so"
chmod 755 "$WORK/jni/lib/arm64-v8a/libuims.so"
if [ -x "$NDK_STRIP" ]; then
    "$NDK_STRIP" --strip-unneeded "$WORK/jni/lib/arm64-v8a/libuims.so"
fi

mapfile -t STUB_SRCS < "$WORK/stub_list.txt"
mapfile -t APP_SRCS < "$WORK/app_list.txt"

javac --release 11 -d "$WORK/stubs" "${{STUB_SRCS[@]}}"
jar cf "$WORK/stubs.jar" -C "$WORK/stubs" .

javac --release 11 -cp "$WORK/stubs.jar" -d "$WORK/app" "${{APP_SRCS[@]}}"

mapfile -t APP_CLASSES < <(find "$WORK/app" -name '*.class' | sort)
java -cp "$R8_JAR" com.android.tools.r8.D8 \\
    --min-api 29 \\
    --output "$WORK/dex" \\
    "${{APP_CLASSES[@]}}"

aapt package -f -M "{manifest}" \\
    {res_flag} \\
    -I "$FRAMEWORK_RES" \\
    -F "$WORK/unaligned.apk"

(cd "$WORK/dex" && zip -q "$WORK/unaligned.apk" classes.dex)
(cd "$WORK/jni" && zip -0 -q "$WORK/unaligned.apk" lib/arm64-v8a/libuims.so)
zipalign -p -f 4 "$WORK/unaligned.apk" "$WORK/aligned.apk"

if [ ! -f "$KEYSTORE" ]; then
    mkdir -p "$(dirname "$KEYSTORE")"
    TMP_KS="${{KEYSTORE}}.tmp.$$"
    keytool -genkeypair -noprompt \\
        -keystore "$TMP_KS" \\
        -storepass "$STORE_PASS" \\
        -keypass "$KEY_PASS" \\
        -alias "$KEY_ALIAS" \\
        -keyalg RSA -keysize 2048 -validity 10000 \\
        -dname "CN=UserIMS, OU=IMS, O=UserIMS" >/dev/null 2>&1
    mv -n "$TMP_KS" "$KEYSTORE" 2>/dev/null || true
    rm -f "$TMP_KS"
fi

apksigner sign \\
    --ks "$KEYSTORE" \\
    --ks-key-alias "$KEY_ALIAS" \\
    --ks-pass "pass:$STORE_PASS" \\
    --key-pass "pass:$KEY_PASS" \\
    --out "$WORK/signed.apk" \\
    "$WORK/aligned.apk"

zipalign -c -p 4 "$WORK/signed.apk"
apksigner verify "$WORK/signed.apk"
cp "$WORK/signed.apk" "{out_apk}"
""".format(
        native_so = native_so.path,
        manifest = manifest.path,
        res_flag = res_flag,
        out_apk = out_apk.path,
    )

    # Pass source file lists cleanly via Args/filelist or embedded sorted lists.
    stub_list = ctx.actions.declare_file(ctx.label.name + ".stubs.lst")
    app_list = ctx.actions.declare_file(ctx.label.name + ".app.lst")
    ctx.actions.write(
        output = stub_list,
        content = "\n".join(sorted([f.path for f in stub_srcs])) + "\n",
    )
    ctx.actions.write(
        output = app_list,
        content = "\n".join(sorted([f.path for f in app_srcs])) + "\n",
    )

    runner_script = script.replace('"$WORK/stub_list.txt"', '"' + stub_list.path + '"')
    runner_script = runner_script.replace('"$WORK/app_list.txt"', '"' + app_list.path + '"')

    ctx.actions.run_shell(
        inputs = [manifest, native_so, stub_list, app_list] + stub_srcs + app_srcs + res_srcs,
        outputs = [out_apk],
        command = runner_script,
        mnemonic = "UserImsApk",
        progress_message = "Packaging UserIms.apk via D8/aapt/zipalign/apksigner",
        use_default_shell_env = True,
        execution_requirements = {"local": "1"},
    )
    return [DefaultInfo(files = depset([out_apk]))]

userims_apk = rule(
    implementation = _userims_apk_impl,
    attrs = {
        "manifest": attr.label(allow_single_file = [".xml"], mandatory = True),
        "stub_srcs": attr.label_list(allow_files = [".java"], mandatory = True),
        "app_srcs": attr.label_list(allow_files = [".java"], mandatory = True),
        "res_srcs": attr.label_list(allow_files = True, default = []),
        "native_so": attr.label(
            cfg = _android_arm64_transition,
            mandatory = True,
        ),
        "out": attr.output(mandatory = True),
        "_allowlist_function_transition": attr.label(
            default = "@bazel_tools//tools/allowlists/function_transition_allowlist",
        ),
    },
)

def _magisk_module_zip_impl(ctx):
    out_zip = ctx.outputs.out
    script = """set -euo pipefail
STAGE="$(mktemp -d)"
STAGE_ZIP="$(mktemp -u --suffix=.zip)"
trap 'rm -rf "$STAGE" "$STAGE_ZIP"' EXIT

mkdir -p \\
    "$STAGE/META-INF/com/google/android" \\
    "$STAGE/system/system_ext/priv-app/UserIms" \\
    "$STAGE/system/system_ext/etc/permissions" \\
    "$STAGE/system/system_ext/etc/sysconfig"

cp "{module_prop}" "$STAGE/module.prop"
cp "{customize_sh}" "$STAGE/customize.sh"
cp "{service_sh}" "$STAGE/service.sh"
cp "{update_binary}" "$STAGE/META-INF/com/google/android/update-binary"
cp "{updater_script}" "$STAGE/META-INF/com/google/android/updater-script"
cp "{privapp_xml}" "$STAGE/system/system_ext/etc/permissions/privapp-permissions-userims.xml"
cp "{sysconfig_xml}" "$STAGE/system/system_ext/etc/sysconfig/userims-sysconfig.xml"
cp "{apk}" "$STAGE/system/system_ext/priv-app/UserIms/UserIms.apk"

sed -i 's/\\r$//' \\
    "$STAGE/module.prop" \\
    "$STAGE/customize.sh" \\
    "$STAGE/service.sh" \\
    "$STAGE/META-INF/com/google/android/update-binary" \\
    "$STAGE/META-INF/com/google/android/updater-script"

chmod 755 "$STAGE/service.sh" "$STAGE/META-INF/com/google/android/update-binary"
(cd "$STAGE" && zip -r -q "$STAGE_ZIP" .)
cp "$STAGE_ZIP" "{out_zip}"
""".format(
        apk = ctx.file.apk.path,
        module_prop = ctx.file.module_prop.path,
        customize_sh = ctx.file.customize_sh.path,
        service_sh = ctx.file.service_sh.path,
        update_binary = ctx.file.update_binary.path,
        updater_script = ctx.file.updater_script.path,
        privapp_xml = ctx.file.privapp_permissions_xml.path,
        sysconfig_xml = ctx.file.sysconfig_xml.path,
        out_zip = out_zip.path,
    )

    ctx.actions.run_shell(
        inputs = [
            ctx.file.apk,
            ctx.file.module_prop,
            ctx.file.customize_sh,
            ctx.file.service_sh,
            ctx.file.update_binary,
            ctx.file.updater_script,
            ctx.file.privapp_permissions_xml,
            ctx.file.sysconfig_xml,
        ],
        outputs = [out_zip],
        command = script,
        mnemonic = "MagiskModuleZip",
        progress_message = "Packaging userims-magisk.zip",
        use_default_shell_env = True,
        execution_requirements = {"local": "1"},
    )
    return [DefaultInfo(files = depset([out_zip]))]

magisk_module_zip = rule(
    implementation = _magisk_module_zip_impl,
    attrs = {
        "apk": attr.label(allow_single_file = [".apk"], mandatory = True),
        "module_prop": attr.label(allow_single_file = True, mandatory = True),
        "customize_sh": attr.label(allow_single_file = True, mandatory = True),
        "service_sh": attr.label(allow_single_file = True, mandatory = True),
        "update_binary": attr.label(allow_single_file = True, mandatory = True),
        "updater_script": attr.label(allow_single_file = True, mandatory = True),
        "privapp_permissions_xml": attr.label(allow_single_file = [".xml"], mandatory = True),
        "sysconfig_xml": attr.label(allow_single_file = [".xml"], mandatory = True),
        "out": attr.output(mandatory = True),
    },
)
