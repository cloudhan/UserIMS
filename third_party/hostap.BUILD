# SPDX-License-Identifier: Apache-2.0
load("@rules_cc//cc:defs.bzl", "cc_library")

cc_library(
    name = "hostap_eap_aka",
    srcs = [
        "src/crypto/fips_prf_internal.c",
        "src/crypto/sha1-internal.c",
        "src/crypto/sha1-prf.c",
        "src/crypto/sha256-kdf.c",
        "src/crypto/sha256-prf.c",
        "src/eap_common/eap_common.c",
        "src/eap_common/eap_sim_common.c",
        "src/eap_peer/eap_aka.c",
        "src/eap_peer/eap_methods.c",
        "src/utils/common.c",
        "src/utils/os_unix.c",
        "src/utils/wpa_debug.c",
        "src/utils/wpabuf.c",
    ],
    hdrs = glob(["src/**/*.h"]),
    copts = [
        "-UANDROID",
        "-Wall",
        "-Wno-unused-parameter",
        "-Wno-sign-compare",
        "-Wno-unused-function",
        "-Wno-deprecated-declarations",
    ],
    defines = [
        "EAP_AKA",
        "EAP_AKA_PRIME",
        "IEEE8021X_EAPOL",
        "PCSC_FUNCS",
        "CONFIG_NO_STDOUT_DEBUG",
        "CONFIG_SHA256",
    ],
    includes = [
        "src",
        "src/common",
        "src/crypto",
        "src/eap_common",
        "src/eap_peer",
        "src/utils",
    ],
    visibility = ["//visibility:public"],
    deps = ["@mbedtls//:mbedtls"],
)
