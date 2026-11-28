// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.util.Log;
import java.nio.charset.StandardCharsets;

public final class NativeEngine {
    private static final String TAG = "UserIms";
    private static final boolean LOADED;
    private static final String LOAD_ERROR;

    static {
        boolean ok = false;
        String err = "";
        try {
            System.loadLibrary("uims");
            ok = true;
            Log.i(TAG, "libuims.so loaded via JNI");
        } catch (Throwable t) {
            err = t.getClass().getSimpleName() + ": " + t.getMessage();
            Log.e(TAG, "Failed to load libuims.so: " + err);
        }
        LOADED = ok;
        LOAD_ERROR = err;
    }

    public interface HostBridge {
        byte[] onHostCall(String path, byte[] bodyUtf8);
        void onEngineEvent(String eventType, byte[] payloadUtf8);
    }

    private NativeEngine() {}

    public static boolean isLoaded() {
        return LOADED;
    }

    public static String getLoadError() {
        return LOAD_ERROR;
    }

    public static String start(HostBridge bridge, String configJson) {
        if (!LOADED) {
            return "{\"error\":\"libuims.so not loaded: " + LOAD_ERROR + "\"}";
        }
        return fromUtf8(nativeStart(bridge, toUtf8(configJson)));
    }

    public static void stop() {
        if (LOADED) {
            nativeStop();
        }
    }

    public static String getStateJson() {
        if (!LOADED) {
            return "{}";
        }
        return fromUtf8(nativeGetStateJson());
    }

    public static void triggerReconnect() {
        if (LOADED) {
            nativeTriggerReconnect();
        }
    }

    public static String sendRawSms(String reqJson) {
        if (!LOADED) {
            return "{\"accepted\":false,\"error\":\"native library not loaded\"}";
        }
        return fromUtf8(nativeSendRawSms(toUtf8(reqJson)));
    }

    public static void ackSms(int token, int messageRef, int result) {
        if (LOADED) {
            nativeAckSms(token, messageRef, result);
        }
    }

    public static String dialCall(String number) {
        if (!LOADED) {
            return "{\"error\":\"native library not loaded\"}";
        }
        return fromUtf8(nativeDialCall(toUtf8(number)));
    }

    public static String answerCall(String callId) {
        if (!LOADED) {
            return "{\"error\":\"native library not loaded\"}";
        }
        return fromUtf8(nativeAnswerCall(toUtf8(callId)));
    }

    public static String hangupCall(String callId) {
        if (!LOADED) {
            return "{\"error\":\"native library not loaded\"}";
        }
        return fromUtf8(nativeHangupCall(toUtf8(callId)));
    }

    public static String sendDtmf(String callId, char digit) {
        if (!LOADED) {
            return "{\"error\":\"native library not loaded\"}";
        }
        return fromUtf8(nativeSendDtmf(toUtf8(callId), (int) digit));
    }

    public static String openCallMedia(String callId) {
        if (!LOADED) {
            return "{\"error\":\"native library not loaded\"}";
        }
        return fromUtf8(nativeOpenCallMedia(toUtf8(callId)));
    }

    public static int readCallPcm(long handle, byte[] buf, int maxLen) {
        if (!LOADED || handle <= 0 || buf == null || maxLen <= 0) {
            return -1;
        }
        return nativeReadCallPcm(handle, buf, maxLen);
    }

    public static int writeCallPcm(long handle, byte[] buf, int len) {
        if (!LOADED || handle <= 0 || buf == null || len < 0) {
            return -1;
        }
        return nativeWriteCallPcm(handle, buf, len);
    }

    public static void closeCallMedia(long handle) {
        if (LOADED && handle > 0) {
            nativeCloseCallMedia(handle);
        }
    }

    private static byte[] toUtf8(String s) {
        return s != null ? s.getBytes(StandardCharsets.UTF_8) : new byte[0];
    }

    private static String fromUtf8(byte[] data) {
        return data != null && data.length > 0 ? new String(data, StandardCharsets.UTF_8) : "";
    }

    private static native byte[] nativeStart(HostBridge bridge, byte[] configJson);
    private static native void nativeStop();
    private static native byte[] nativeGetStateJson();
    private static native void nativeTriggerReconnect();
    private static native byte[] nativeSendRawSms(byte[] reqJson);
    private static native void nativeAckSms(int token, int messageRef, int result);
    private static native byte[] nativeDialCall(byte[] numberUtf8);
    private static native byte[] nativeAnswerCall(byte[] callIdUtf8);
    private static native byte[] nativeHangupCall(byte[] callIdUtf8);
    private static native byte[] nativeSendDtmf(byte[] callIdUtf8, int digit);
    private static native byte[] nativeOpenCallMedia(byte[] callIdUtf8);
    private static native int nativeReadCallPcm(long handle, byte[] buf, int maxLen);
    private static native int nativeWriteCallPcm(long handle, byte[] buf, int len);
    private static native void nativeCloseCallMedia(long handle);
}
