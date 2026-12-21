// SPDX-License-Identifier: Apache-2.0
#include "uims/engine.h"

#include <android/log.h>
#include <jni.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace {

constexpr const char* kLogTag = "UserImsNative";

std::mutex g_vm_mu;
JavaVM* g_vm = nullptr;

class JniEnvGuard {
public:
    JniEnvGuard() {
        std::lock_guard<std::mutex> lock(g_vm_mu);
        vm_ = g_vm;
        if (!vm_) {
            return;
        }
        const jint rc = vm_->GetEnv(reinterpret_cast<void**>(&env_), JNI_VERSION_1_6);
        if (rc == JNI_OK) {
            return;
        }
        if (rc == JNI_EDETACHED) {
            JavaVMAttachArgs args{};
            args.version = JNI_VERSION_1_6;
            args.name = "UserImsNative";
            if (vm_->AttachCurrentThread(&env_, &args) == JNI_OK) {
                attached_ = true;
            } else {
                env_ = nullptr;
            }
        }
    }

    ~JniEnvGuard() {
        if (attached_ && vm_) {
            vm_->DetachCurrentThread();
        }
    }

    JNIEnv* env() const { return env_; }

private:
    JavaVM* vm_ = nullptr;
    JNIEnv* env_ = nullptr;
    bool attached_ = false;
};

jbyteArray StringToJByteArray(JNIEnv* env, std::string_view sv) {
    const jsize len = static_cast<jsize>(sv.size());
    jbyteArray arr = env->NewByteArray(len);
    if (arr && len > 0) {
        env->SetByteArrayRegion(arr, 0, len, reinterpret_cast<const jbyte*>(sv.data()));
    }
    return arr;
}

jbyteArray SpanToJByteArray(JNIEnv* env, std::span<const uint8_t> sp) {
    const jsize len = static_cast<jsize>(sp.size());
    jbyteArray arr = env->NewByteArray(len);
    if (arr && len > 0) {
        env->SetByteArrayRegion(arr, 0, len, reinterpret_cast<const jbyte*>(sp.data()));
    }
    return arr;
}

std::string JByteArrayToString(JNIEnv* env, jbyteArray arr) {
    if (!arr) {
        return {};
    }
    const jsize len = env->GetArrayLength(arr);
    if (len <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(len), '\0');
    env->GetByteArrayRegion(arr, 0, len, reinterpret_cast<jbyte*>(out.data()));
    return out;
}

class JniHostBridge final : public uims::HostBridge {
public:
    JniHostBridge(jobject global_ref, jmethodID on_host_call, jmethodID on_engine_event)
        : bridge_ref_(global_ref), on_host_call_(on_host_call), on_engine_event_(on_engine_event) {}

    ~JniHostBridge() override {
        Release();
    }

    void Release() {
        std::lock_guard<std::mutex> lock(mu_);
        if (!bridge_ref_) {
            return;
        }
        JniEnvGuard guard;
        if (JNIEnv* env = guard.env()) {
            env->DeleteGlobalRef(bridge_ref_);
        }
        bridge_ref_ = nullptr;
        on_host_call_ = nullptr;
        on_engine_event_ = nullptr;
    }

    bool Call(std::string_view path,
              std::span<const uint8_t> req_body,
              std::vector<uint8_t>* out_resp,
              std::string* out_error) override {
        if (out_resp) out_resp->clear();
        if (out_error) out_error->clear();

        JniEnvGuard guard;
        JNIEnv* env = guard.env();
        if (!env) {
            if (out_error) *out_error = "JNIEnv unavailable";
            return false;
        }

        jobject local_bridge = nullptr;
        jmethodID mid = nullptr;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (bridge_ref_ && on_host_call_) {
                local_bridge = env->NewLocalRef(bridge_ref_);
                mid = on_host_call_;
            }
        }
        if (!local_bridge || !mid) {
            if (local_bridge) env->DeleteLocalRef(local_bridge);
            if (out_error) *out_error = "JNI HostBridge not initialized";
            return false;
        }

        std::string path_str(path);
        jstring j_path = env->NewStringUTF(path_str.c_str());
        jbyteArray j_req = SpanToJByteArray(env, req_body);
        if (!j_path || !j_req) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (j_req) env->DeleteLocalRef(j_req);
            if (j_path) env->DeleteLocalRef(j_path);
            env->DeleteLocalRef(local_bridge);
            if (out_error) *out_error = "JNI allocation failed";
            return false;
        }

        auto j_resp = static_cast<jbyteArray>(
            env->CallObjectMethod(local_bridge, mid, j_path, j_req));
        bool ok = false;
        if (env->ExceptionCheck()) {
            env->ExceptionDescribe();
            env->ExceptionClear();
            if (out_error) *out_error = "HostBridge.onHostCall threw Java exception";
        } else {
            ok = true;
            if (j_resp && out_resp) {
                const jsize len = env->GetArrayLength(j_resp);
                if (len > 0) {
                    out_resp->resize(static_cast<size_t>(len));
                    env->GetByteArrayRegion(
                        j_resp, 0, len, reinterpret_cast<jbyte*>(out_resp->data()));
                }
            }
        }
        if (j_resp) env->DeleteLocalRef(j_resp);
        env->DeleteLocalRef(j_req);
        env->DeleteLocalRef(j_path);
        env->DeleteLocalRef(local_bridge);
        return ok;
    }

    void OnEvent(std::string_view event_type, std::span<const uint8_t> payload_utf8) override {
        JniEnvGuard guard;
        JNIEnv* env = guard.env();
        if (!env) {
            return;
        }
        jobject local_bridge = nullptr;
        jmethodID mid = nullptr;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (bridge_ref_ && on_engine_event_) {
                local_bridge = env->NewLocalRef(bridge_ref_);
                mid = on_engine_event_;
            }
        }
        if (!local_bridge || !mid) {
            if (local_bridge) env->DeleteLocalRef(local_bridge);
            return;
        }
        std::string evt_str(event_type);
        jstring j_evt = env->NewStringUTF(evt_str.c_str());
        jbyteArray j_payload = SpanToJByteArray(env, payload_utf8);
        if (j_evt && j_payload) {
            env->CallVoidMethod(local_bridge, mid, j_evt, j_payload);
            if (env->ExceptionCheck()) {
                env->ExceptionDescribe();
                env->ExceptionClear();
            }
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        if (j_payload) env->DeleteLocalRef(j_payload);
        if (j_evt) env->DeleteLocalRef(j_evt);
        env->DeleteLocalRef(local_bridge);
    }

private:
    std::mutex mu_;
    jobject bridge_ref_ = nullptr;
    jmethodID on_host_call_ = nullptr;
    jmethodID on_engine_event_ = nullptr;
};

std::mutex g_engine_mu;
uims::Engine g_engine;
std::shared_ptr<JniHostBridge> g_bridge;

}  // namespace

extern "C" {

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    JNIEnv* env = nullptr;
    if (!vm || vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    {
        std::lock_guard<std::mutex> lock(g_vm_mu);
        g_vm = vm;
    }
    __android_log_write(ANDROID_LOG_INFO, kLogTag, "libuims.so (C++ native) loaded");
    return JNI_VERSION_1_6;
}

JNIEXPORT jbyteArray JNICALL
Java_org_userims_ims_NativeEngine_nativeStart(JNIEnv* env,
                                                 jclass /*clazz*/,
                                                 jobject bridge,
                                                 jbyteArray config_json) {
    if (!bridge) {
        return StringToJByteArray(env, "{\"error\":\"HostBridge is null\"}");
    }

    jclass cls = env->GetObjectClass(bridge);
    if (!cls) {
        return StringToJByteArray(env, "{\"error\":\"GetObjectClass failed\"}");
    }
    jmethodID on_host_call = env->GetMethodID(cls, "onHostCall", "(Ljava/lang/String;[B)[B");
    jmethodID on_engine_event = env->GetMethodID(cls, "onEngineEvent", "(Ljava/lang/String;[B)V");
    env->DeleteLocalRef(cls);

    if (env->ExceptionCheck()) {
        env->ExceptionDescribe();
        env->ExceptionClear();
        return StringToJByteArray(env, "{\"error\":\"HostBridge callback lookup threw exception\"}");
    }
    if (!on_host_call || !on_engine_event) {
        return StringToJByteArray(env, "{\"error\":\"HostBridge missing required methods\"}");
    }

    jobject new_ref = env->NewGlobalRef(bridge);
    if (!new_ref) {
        return StringToJByteArray(env, "{\"error\":\"NewGlobalRef failed\"}");
    }

    auto jni_bridge = std::make_shared<JniHostBridge>(new_ref, on_host_call, on_engine_event);
    const std::string cfg = JByteArrayToString(env, config_json);

    std::shared_ptr<JniHostBridge> old_bridge;
    std::string err;
    {
        std::lock_guard<std::mutex> lock(g_engine_mu);
        g_engine.Stop();
        old_bridge = std::move(g_bridge);
        g_bridge = jni_bridge;
        err = g_engine.Start(jni_bridge, cfg);
        if (!err.empty()) {
            g_engine.Stop();
            g_bridge.reset();
        }
    }
    if (old_bridge) {
        old_bridge->Release();
    }
    if (!err.empty()) {
        jni_bridge->Release();
        return StringToJByteArray(env, err);
    }
    return env->NewByteArray(0);
}

JNIEXPORT void JNICALL
Java_org_userims_ims_NativeEngine_nativeStop(JNIEnv* /*env*/, jclass /*clazz*/) {
    std::shared_ptr<JniHostBridge> old_bridge;
    {
        std::lock_guard<std::mutex> lock(g_engine_mu);
        g_engine.Stop();
        old_bridge = std::move(g_bridge);
    }
    if (old_bridge) {
        old_bridge->Release();
    }
}

JNIEXPORT jbyteArray JNICALL
Java_org_userims_ims_NativeEngine_nativeGetStateJson(JNIEnv* env, jclass /*clazz*/) {
    return StringToJByteArray(env, g_engine.GetStateJson());
}

JNIEXPORT void JNICALL
Java_org_userims_ims_NativeEngine_nativeTriggerReconnect(JNIEnv* /*env*/, jclass /*clazz*/) {
    g_engine.TriggerReconnect();
}

JNIEXPORT jbyteArray JNICALL
Java_org_userims_ims_NativeEngine_nativeSendRawSms(JNIEnv* env,
                                                      jclass /*clazz*/,
                                                      jbyteArray req_json) {
    const std::string req = JByteArrayToString(env, req_json);
    return StringToJByteArray(env, g_engine.SendRawSms(req));
}

JNIEXPORT void JNICALL
Java_org_userims_ims_NativeEngine_nativeAckSms(JNIEnv* /*env*/,
                                                  jclass /*clazz*/,
                                                  jint token,
                                                  jint message_ref,
                                                  jint result) {
    g_engine.AckSms(static_cast<int>(token), static_cast<int>(message_ref), static_cast<int>(result));
}

JNIEXPORT jbyteArray JNICALL
Java_org_userims_ims_NativeEngine_nativeDialCall(JNIEnv* env,
                                                    jclass /*clazz*/,
                                                    jbyteArray number_utf8) {
    return StringToJByteArray(env, g_engine.DialCall(JByteArrayToString(env, number_utf8)));
}

JNIEXPORT jbyteArray JNICALL
Java_org_userims_ims_NativeEngine_nativeAnswerCall(JNIEnv* env,
                                                      jclass /*clazz*/,
                                                      jbyteArray call_id_utf8) {
    return StringToJByteArray(env, g_engine.AnswerCall(JByteArrayToString(env, call_id_utf8)));
}

JNIEXPORT jbyteArray JNICALL
Java_org_userims_ims_NativeEngine_nativeHangupCall(JNIEnv* env,
                                                      jclass /*clazz*/,
                                                      jbyteArray call_id_utf8) {
    return StringToJByteArray(env, g_engine.HangupCall(JByteArrayToString(env, call_id_utf8)));
}

JNIEXPORT jbyteArray JNICALL
Java_org_userims_ims_NativeEngine_nativeSendDtmf(JNIEnv* env,
                                                    jclass /*clazz*/,
                                                    jbyteArray call_id_utf8,
                                                    jint digit) {
    return StringToJByteArray(
        env, g_engine.SendDtmf(JByteArrayToString(env, call_id_utf8), static_cast<int>(digit)));
}

JNIEXPORT jbyteArray JNICALL
Java_org_userims_ims_NativeEngine_nativeOpenCallMedia(JNIEnv* env,
                                                         jclass /*clazz*/,
                                                         jbyteArray call_id_utf8) {
    return StringToJByteArray(env, g_engine.OpenCallMedia(JByteArrayToString(env, call_id_utf8)));
}

JNIEXPORT jint JNICALL
Java_org_userims_ims_NativeEngine_nativeReadCallPcm(JNIEnv* env,
                                                       jclass /*clazz*/,
                                                       jlong handle,
                                                       jbyteArray buf,
                                                       jint max_len) {
    if (!buf || max_len <= 0) {
        return -1;
    }
    const jsize cap = env->GetArrayLength(buf);
    const int want = std::min<int>(static_cast<int>(max_len), static_cast<int>(cap));
    if (want <= 0) {
        return -1;
    }
    std::vector<uint8_t> tmp(static_cast<size_t>(want));
    const int n = g_engine.ReadCallPcm(static_cast<int64_t>(handle), tmp);
    if (n > 0) {
        env->SetByteArrayRegion(buf, 0, static_cast<jsize>(n), reinterpret_cast<const jbyte*>(tmp.data()));
    }
    return static_cast<jint>(n);
}

JNIEXPORT jint JNICALL
Java_org_userims_ims_NativeEngine_nativeWriteCallPcm(JNIEnv* env,
                                                        jclass /*clazz*/,
                                                        jlong handle,
                                                        jbyteArray buf,
                                                        jint len) {
    if (!buf || len < 0) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }
    const jsize cap = env->GetArrayLength(buf);
    const int actual = std::min<int>(static_cast<int>(len), static_cast<int>(cap));
    std::vector<uint8_t> tmp(static_cast<size_t>(actual));
    env->GetByteArrayRegion(buf, 0, static_cast<jsize>(actual), reinterpret_cast<jbyte*>(tmp.data()));
    return static_cast<jint>(g_engine.WriteCallPcm(static_cast<int64_t>(handle), tmp));
}

JNIEXPORT void JNICALL
Java_org_userims_ims_NativeEngine_nativeCloseCallMedia(JNIEnv* /*env*/,
                                                          jclass /*clazz*/,
                                                          jlong handle) {
    g_engine.CloseCallMedia(static_cast<int64_t>(handle));
}

}  // extern "C"
