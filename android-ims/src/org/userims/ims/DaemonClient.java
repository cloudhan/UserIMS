// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.content.Context;
import android.util.Log;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONObject;

public final class DaemonClient {
    private static final String TAG = "UserIms";
    private static final int MAX_RECENT_LOGS = 60;

    public static final class DaemonState {
        public final boolean daemonConnected;
        public final String phase;
        public final boolean registered;
        public final boolean imsReady;
        public final boolean smsReady;
        public final boolean voiceReady;
        public final String msisdn;
        public final String imsi;
        public final String iccid;
        public final String epdg;
        public final String tunnel;
        public final String dataplane;
        public final String lastError;
        public final long sequence;

        public DaemonState(
                boolean daemonConnected,
                String phase,
                boolean registered,
                boolean imsReady,
                boolean smsReady,
                boolean voiceReady,
                String msisdn,
                String imsi,
                String iccid,
                String epdg,
                String tunnel,
                String dataplane,
                String lastError,
                long sequence) {
            this.daemonConnected = daemonConnected;
            this.phase = phase;
            this.registered = registered;
            this.imsReady = imsReady;
            this.smsReady = smsReady;
            this.voiceReady = voiceReady;
            this.msisdn = msisdn;
            this.imsi = imsi;
            this.iccid = iccid;
            this.epdg = epdg;
            this.tunnel = tunnel;
            this.dataplane = dataplane != null ? dataplane : "";
            this.lastError = lastError;
            this.sequence = sequence;
        }

        public static DaemonState disconnected(String err) {
            return new DaemonState(false, "disconnected", false, false, false, false,
                    "", "", "", "", "", "", err != null ? err : "", 0L);
        }
    }

    public static final class SmsEvent {
        public final boolean isStatusReport;
        public final int token;
        public final String format;
        public final byte[] pdu;
        public final String from;
        public final String text;
        public final int ref;

        public SmsEvent(boolean isStatusReport, int token, String format, byte[] pdu, String from, String text, int ref) {
            this.isStatusReport = isStatusReport;
            this.token = token;
            this.format = format;
            this.pdu = pdu;
            this.from = from;
            this.text = text;
            this.ref = ref;
        }
    }

    public static final class SendRawResult {
        public final boolean accepted;
        public final int messageRef;
        public final int sipCode;
        public final String error;

        public SendRawResult(boolean accepted, int messageRef, int sipCode, String error) {
            this.accepted = accepted;
            this.messageRef = messageRef;
            this.sipCode = sipCode;
            this.error = error;
        }
    }

    public static final class CallInfo {
        public final String id;
        public final String number;
        public final String direction;
        public final String state;
        public final int sipCode;
        public final String reason;
        public final boolean mediaReady;
        public final String codec;

        public CallInfo(
                String id,
                String number,
                String direction,
                String state,
                int sipCode,
                String reason,
                boolean mediaReady,
                String codec) {
            this.id = id != null ? id : "";
            this.number = number != null ? number : "";
            this.direction = direction != null ? direction : "";
            this.state = state != null ? state : "";
            this.sipCode = sipCode;
            this.reason = reason != null ? reason : "";
            this.mediaReady = mediaReady;
            this.codec = codec != null ? codec : "";
        }
    }

    public static final class CallActionResult {
        public final boolean ok;
        public final CallInfo call;
        public final String error;

        public CallActionResult(boolean ok, CallInfo call, String error) {
            this.ok = ok;
            this.call = call;
            this.error = error != null ? error : "";
        }
    }

    public static final class MediaHandle {
        public final boolean ok;
        public final long handle;
        public final String codec;
        public final String error;

        public MediaHandle(boolean ok, long handle, String codec, String error) {
            this.ok = ok;
            this.handle = handle;
            this.codec = codec != null ? codec : "";
            this.error = error != null ? error : "";
        }
    }

    public interface Listener {
        void onStateChanged(DaemonState state);
        void onSmsEvent(SmsEvent event);
        default void onCallIncoming(CallInfo call) {}
        default void onCallStateChanged(CallInfo call) {}
        default void onConfigChanged() {}
    }

    private static final DaemonClient INSTANCE = new DaemonClient();

    public static DaemonClient getInstance() {
        return INSTANCE;
    }

    private final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();
    private final Object initLock = new Object();
    private final Object lifecycleLock = new Object();
    private final Object pendingEventsLock = new Object();
    private final Object logLock = new Object();
    private final ArrayDeque<String> recentLogs = new ArrayDeque<>(MAX_RECENT_LOGS);
    private final Map<Integer, SmsEvent> pendingEvents = new LinkedHashMap<>();
    private final ExecutorService controlExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "UserImsControl");
        t.setDaemon(true);
        return t;
    });
    private final ExecutorService eventExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "UserImsEventDispatch");
        t.setDaemon(true);
        return t;
    });

    private volatile DaemonState latestState = DaemonState.disconnected("not started");
    private volatile Context appContext;
    private volatile UserImsPrefs prefs;
    private volatile LocalSimBridge simBridge;
    private volatile boolean startupPoliciesApplied = false;
    private volatile boolean started = false;
    private String lastLoggedPhase = "";
    private String lastLoggedError = "";

    private final NativeEngine.HostBridge jniBridge = new NativeEngine.HostBridge() {
        @Override
        public byte[] onHostCall(String path, byte[] bodyUtf8) {
            LocalSimBridge bridge = simBridge;
            if (bridge == null) {
                return "{\"status\":\"error\",\"error\":\"LocalSimBridge not initialized\"}".getBytes(StandardCharsets.UTF_8);
            }
            String req = bodyUtf8 != null && bodyUtf8.length > 0
                    ? new String(bodyUtf8, StandardCharsets.UTF_8)
                    : "";
            String resp = bridge.handleCall(path, req);
            return resp.getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public void onEngineEvent(String eventType, byte[] payloadUtf8) {
            String json = payloadUtf8 != null && payloadUtf8.length > 0
                    ? new String(payloadUtf8, StandardCharsets.UTF_8)
                    : "{}";
            handleEngineEvent(eventType, json);
        }
    };

    private DaemonClient() {}

    private void ensureBridgeInitialized(Context context) {
        if (context == null) {
            return;
        }
        synchronized (initLock) {
            Context ctx = context.getApplicationContext();
            if (appContext == null) {
                appContext = ctx != null ? ctx : context;
            }
            if (prefs == null) {
                prefs = new UserImsPrefs(appContext);
            }
            if (simBridge == null) {
                LocalSimBridge bridge = new LocalSimBridge(appContext);
                int savedSlot = prefs.getTargetSlot();
                if (savedSlot >= 0) {
                    bridge.setTargetSlot(savedSlot);
                } else {
                    // Trigger initial deterministic slot binding when a SIM is present.
                    bridge.getTargetSubId();
                }
                simBridge = bridge;
            }
        }
    }

    private void applyStartupPoliciesOnceLocked() {
        if (startupPoliciesApplied) {
            return;
        }
        LocalSimBridge bridge = simBridge;
        UserImsPrefs p = prefs;
        if (bridge == null || p == null) {
            return;
        }
        startupPoliciesApplied = true;
        String ccErr = bridge.applyCarrierConfigForTargetSlot();
        if (ccErr.isEmpty()) {
            appendLog("Synced CarrierConfig for Slot " + (bridge.getTargetSlot() + 1));
        } else {
            appendLog("CarrierConfig sync deferred: " + ccErr);
        }
        if (p.isRadioSilenceEnabled() && bridge.getTargetSlot() >= 0) {
            LocalSimBridge.RadioSilenceResult res =
                    bridge.setSlotRadioSilence(bridge.getTargetSlot(), true);
            appendLog("Boot radio silence (" + (res.ok ? "ok" : "warn") + "): " + res.detail);
        }
    }

    public void initializeBridgeOnly(Context context) {
        ensureBridgeInitialized(context);
    }

    public void runControlAsync(Runnable task) {
        if (task != null) {
            controlExecutor.execute(task);
        }
    }

    public void startAsync(Context context) {
        final Context ctx = context != null && context.getApplicationContext() != null
                ? context.getApplicationContext()
                : context;
        controlExecutor.execute(() -> start(ctx));
    }

    public void start(Context context) {
        if (context == null) {
            start();
            return;
        }
        boolean shouldFetchState;
        synchronized (lifecycleLock) {
            shouldFetchState = startLocked(context);
        }
        if (shouldFetchState) {
            fetchState();
        }
    }

    private boolean startLocked(Context context) {
        ensureBridgeInitialized(context);
        applyStartupPoliciesOnceLocked();
        UserImsPrefs p = prefs;
        if (p != null && !p.isVoWifiEnabled()) {
            if (!started) {
                DaemonState paused = DaemonState.disconnected("paused by user");
                latestState = paused;
                dispatchStateAsync(paused);
            }
            return false;
        }
        if (started) {
            return false;
        }
        if (!NativeEngine.isLoaded()) {
            DaemonState err = DaemonState.disconnected("native library failed: " + NativeEngine.getLoadError());
            latestState = err;
            appendLog("Native library error: " + NativeEngine.getLoadError());
            dispatchStateAsync(err);
            return false;
        }

        try {
            JSONObject cfg = new JSONObject();
            cfg.put("device_id", "android-ims");
            cfg.put("dataplane", "netstack");
            cfg.put("verbose", true);
            String epdg = p != null ? p.getEpdgOverride() : "";
            if (!epdg.isEmpty()) {
                cfg.put("epdg", epdg);
            }
            String socks5 = p != null ? p.getSocks5Proxy() : "";
            if (!socks5.isEmpty()) {
                cfg.put("socks5", socks5);
            }

            started = true;
            String startErr = NativeEngine.start(jniBridge, cfg.toString());
            if (startErr != null && !startErr.isEmpty()) {
                started = false;
                String errMsg = startErr;
                try {
                    JSONObject errObj = new JSONObject(startErr);
                    String parsed = errObj.optString("error", "");
                    if (!parsed.isEmpty()) {
                        errMsg = parsed;
                    }
                } catch (Throwable ignored) {}
                DaemonState err = DaemonState.disconnected(errMsg);
                latestState = err;
                appendLog("Engine start failed: " + errMsg);
                dispatchStateAsync(err);
                Log.e(TAG, "NativeEngine.start failed: " + errMsg);
                return false;
            }
        } catch (Throwable t) {
            started = false;
            DaemonState err = DaemonState.disconnected(t.getMessage());
            latestState = err;
            appendLog("Engine start exception: " + t.getMessage());
            dispatchStateAsync(err);
            Log.e(TAG, "DaemonClient.start exception: " + t.getMessage());
            return false;
        }
        appendLog("Native JNI engine started (slot " + (getTargetSlot() + 1) + ")");
        Log.i(TAG, "UserIMS in-process native JNI engine started");
        return true;
    }

    public void start() {
        if (started) {
            return;
        }
        Context ctx = appContext;
        if (ctx != null) {
            start(ctx);
        } else {
            Log.w(TAG, "DaemonClient.start() called without Context before initialization");
        }
    }

    public void stop() {
        synchronized (lifecycleLock) {
            stopLocked();
        }
    }

    private void stopLocked() {
        if (!started) {
            return;
        }
        started = false;
        NativeEngine.stop();
        appendLog("Native JNI engine stopped");
        UserImsPrefs p = prefs;
        updateState(DaemonState.disconnected(
                p != null && !p.isVoWifiEnabled() ? "paused by user" : "stopped"));
    }

    public boolean isStarted() {
        return started;
    }

    public boolean isEngineEnabled() {
        UserImsPrefs p = prefs;
        return p == null || p.isVoWifiEnabled();
    }

    public void setEngineEnabled(Context context, boolean enabled) {
        boolean shouldFetchState = false;
        synchronized (lifecycleLock) {
            ensureBridgeInitialized(context);
            UserImsPrefs p = prefs;
            if (p != null) {
                p.setVoWifiEnabled(enabled);
            }
            if (enabled) {
                appendLog("VoWiFi enabled by user");
                shouldFetchState = startLocked(context != null ? context : appContext);
            } else {
                appendLog("VoWiFi paused by user");
                stopLocked();
            }
        }
        if (shouldFetchState) {
            fetchState();
        }
        dispatchConfigChangedAsync();
    }

    public int getTargetSlot() {
        LocalSimBridge b = simBridge;
        if (b != null) {
            return b.getTargetSlot();
        }
        UserImsPrefs p = prefs;
        return p != null ? p.getTargetSlot() : -1;
    }

    public int getTargetSubId() {
        LocalSimBridge b = simBridge;
        return b != null ? b.getTargetSubId() : -1;
    }

    public List<LocalSimBridge.SimSlotInfo> getSimSlots() {
        LocalSimBridge b = simBridge;
        return b != null ? b.listSimSlots() : new ArrayList<>();
    }

    public boolean isAirplaneModeOn() {
        LocalSimBridge b = simBridge;
        return b != null && b.isAirplaneModeOn();
    }

    public boolean isRadioSilenceEnabled() {
        UserImsPrefs p = prefs;
        return p != null && p.isRadioSilenceEnabled();
    }

    public LocalSimBridge.RadioSilenceResult setTargetRadioSilence(Context context, boolean silence) {
        ensureBridgeInitialized(context);
        LocalSimBridge bridge = simBridge;
        int targetSlot = bridge != null ? bridge.getTargetSlot() : -1;
        if (bridge == null || targetSlot < 0) {
            return new LocalSimBridge.RadioSilenceResult(false, "none", "No target SIM slot selected", 2, false);
        }
        LocalSimBridge.RadioSilenceResult res = bridge.setSlotRadioSilence(targetSlot, silence);
        UserImsPrefs p = prefs;
        if (res.ok && p != null) {
            p.setRadioSilenceEnabled(silence);
        }
        appendLog("Radio silence Slot " + (targetSlot + 1) + " -> " + silence
                + " (" + (res.ok ? res.method : "failed") + ": " + res.detail + ")");
        dispatchConfigChangedAsync();
        return res;
    }

    public String selectTargetSlot(Context context, int newSlotId) {
        boolean shouldFetchState = false;
        String ccErr;
        synchronized (lifecycleLock) {
            ensureBridgeInitialized(context);
            LocalSimBridge bridge = simBridge;
            int oldSlot = bridge != null ? bridge.getTargetSlot() : -1;
            if (bridge == null) {
                return "LocalSimBridge unavailable";
            }
            if (newSlotId < 0) {
                return "Invalid SIM slot index";
            }
            if (oldSlot == newSlotId) {
                return "";
            }

            int oldSubId = -1;
            for (LocalSimBridge.SimSlotInfo info : bridge.listSimSlots()) {
                if (info.slotId == oldSlot) {
                    oldSubId = info.subId;
                    break;
                }
            }

            if (started) {
                stopLocked();
            }

            UserImsPrefs p = prefs;
            if (oldSlot >= 0) {
                if (p != null && p.isRadioSilenceEnabled()) {
                    LocalSimBridge.RadioSilenceResult restoreRes = bridge.setSlotRadioSilence(oldSlot, false);
                    appendLog("Restored cellular radio on previous Slot " + (oldSlot + 1) + ": " + restoreRes.detail);
                    p.setRadioSilenceEnabled(false);
                }
                if (oldSubId > 0) {
                    bridge.clearCarrierConfig(oldSubId);
                    appendLog("Cleared CarrierConfig on previous Slot " + (oldSlot + 1) + " (subId=" + oldSubId + ")");
                }
            }

            bridge.setTargetSlot(newSlotId);
            if (p != null) {
                p.setTargetIccid("");
            }
            ccErr = bridge.applyCarrierConfigForTargetSlot();
            if (ccErr.isEmpty()) {
                appendLog("Switched UserIMS target to Slot " + (newSlotId + 1));
            } else {
                appendLog("Switched to Slot " + (newSlotId + 1) + " (CarrierConfig warn: " + ccErr + ")");
            }

            if (isEngineEnabled()) {
                shouldFetchState = startLocked(context != null ? context : appContext);
            }
        }
        if (shouldFetchState) {
            fetchState();
        }
        dispatchConfigChangedAsync();
        return ccErr;
    }

    public String applyCarrierConfigSync(Context context) {
        ensureBridgeInitialized(context);
        LocalSimBridge bridge = simBridge;
        if (bridge == null) {
            return "LocalSimBridge unavailable";
        }
        String err = bridge.applyCarrierConfigForTargetSlot();
        if (err.isEmpty()) {
            appendLog("CarrierConfig synced for Slot " + (bridge.getTargetSlot() + 1));
        } else {
            appendLog("CarrierConfig sync failed: " + err);
        }
        dispatchConfigChangedAsync();
        return err;
    }

    public String getEpdgOverride() {
        UserImsPrefs p = prefs;
        return p != null ? p.getEpdgOverride() : "";
    }

    public String getSocks5Proxy() {
        UserImsPrefs p = prefs;
        return p != null ? p.getSocks5Proxy() : "";
    }

    public boolean isSensitiveRevealed() {
        UserImsPrefs p = prefs;
        return p != null && p.isSensitiveRevealed();
    }

    public void setSensitiveRevealed(Context context, boolean revealed) {
        ensureBridgeInitialized(context);
        UserImsPrefs p = prefs;
        if (p != null) {
            p.setSensitiveRevealed(revealed);
        }
        dispatchConfigChangedAsync();
    }

    public void updateAdvancedConfig(Context context, String epdg, String socks5) {
        boolean shouldFetchState = false;
        synchronized (lifecycleLock) {
            ensureBridgeInitialized(context);
            UserImsPrefs p = prefs;
            if (p != null) {
                p.setEpdgOverride(epdg);
                p.setSocks5Proxy(socks5);
            }
            appendLog("Updated config (epdg=" + (epdg == null || epdg.trim().isEmpty() ? "auto" : epdg.trim())
                    + ", socks5=" + (socks5 == null || socks5.trim().isEmpty() ? "direct" : socks5.trim()) + ")");
            if (started) {
                stopLocked();
            }
            if (isEngineEnabled()) {
                shouldFetchState = startLocked(context != null ? context : appContext);
            }
        }
        if (shouldFetchState) {
            fetchState();
        }
        dispatchConfigChangedAsync();
    }

    public List<String> getRecentLogs() {
        synchronized (logLock) {
            return new ArrayList<>(recentLogs);
        }
    }

    public void appendLog(String msg) {
        if (msg == null || msg.trim().isEmpty()) {
            return;
        }
        String ts = new SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(new Date());
        String line = ts + " " + msg.trim();
        synchronized (logLock) {
            if (recentLogs.size() >= MAX_RECENT_LOGS) {
                recentLogs.removeFirst();
            }
            recentLogs.addLast(line);
        }
    }

    public String getSimCallManagerStatus() {
        LocalSimBridge b = simBridge;
        return b != null ? b.getLastSimCallManagerStatus() : "uninitialized";
    }

    public void addListener(Listener l) {
        if (l != null) {
            listeners.addIfAbsent(l);
        }
    }

    public void removeListener(Listener l) {
        listeners.remove(l);
    }

    public DaemonState getLatestState() {
        return latestState;
    }

    public List<SmsEvent> snapshotPendingEvents() {
        synchronized (pendingEventsLock) {
            return new ArrayList<>(pendingEvents.values());
        }
    }

    public void markEventDelivered(int token) {
        synchronized (pendingEventsLock) {
            pendingEvents.remove(token);
        }
    }

    private void handleEngineEvent(String eventType, String data) {
        try {
            JSONObject obj = new JSONObject(data);
            if ("state".equals(eventType)) {
                boolean active = started && !"idle".equals(obj.optString("phase", ""));
                DaemonState st = parseState(obj, active);
                recordStateTransitionLog(st);
                updateState(st);
            } else if ("sms_received".equals(eventType) || "sms_status_report".equals(eventType)) {
                boolean isStatus = "sms_status_report".equals(eventType);
                int token = obj.optInt("token", 0);
                String format = obj.optString("format", "3gpp");
                String pduHex = obj.optString("pdu_hex", "");
                byte[] pdu = hexDecode(pduHex);
                if (token <= 0 || pdu == null || pdu.length == 0) {
                    Log.w(TAG, "Ignoring malformed " + eventType + " token=" + token + " pduLen=" + (pdu == null ? 0 : pdu.length));
                    return;
                }
                int ref = isStatus ? obj.optInt("message_ref", 0) : obj.optInt("rp_ref", 0);
                SmsEvent evt = new SmsEvent(
                        isStatus,
                        token,
                        format,
                        pdu,
                        obj.optString("from", ""),
                        obj.optString("text", ""),
                        ref);
                synchronized (pendingEventsLock) {
                    if (!pendingEvents.containsKey(token)) {
                        pendingEvents.put(token, evt);
                    }
                }
                appendLog((isStatus ? "SMS status report ref=" : "Inbound SMS ref=") + ref);
                eventExecutor.execute(() -> {
                    for (Listener l : listeners) {
                        l.onSmsEvent(evt);
                    }
                });
            } else if ("call_incoming".equals(eventType)) {
                CallInfo call = parseCallInfo(obj);
                if (!call.id.isEmpty()) {
                    appendLog("Incoming call id=" + call.id);
                    eventExecutor.execute(() -> {
                        for (Listener l : listeners) {
                            l.onCallIncoming(call);
                        }
                    });
                }
            } else if ("call_state".equals(eventType)) {
                CallInfo call = parseCallInfo(obj);
                if (!call.id.isEmpty()) {
                    appendLog("Call " + call.id + " state=" + call.state + " sip=" + call.sipCode);
                    eventExecutor.execute(() -> {
                        for (Listener l : listeners) {
                            l.onCallStateChanged(call);
                        }
                    });
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "Failed to handle engine event type=" + eventType + ": " + t.getMessage());
        }
    }

    private void recordStateTransitionLog(DaemonState st) {
        if (st == null) {
            return;
        }
        String phase = st.phase != null ? st.phase : "";
        String err = st.lastError != null ? st.lastError : "";
        if (!phase.equals(lastLoggedPhase)) {
            lastLoggedPhase = phase;
            String extra = st.registered ? (" tunnel=" + st.tunnel + " epdg=" + st.epdg) : "";
            appendLog("Phase -> " + phase + (st.registered ? " (IWLAN ready)" : "") + extra);
        }
        if (!err.isEmpty() && !err.equals(lastLoggedError)) {
            lastLoggedError = err;
            appendLog("Error: " + err);
        } else if (err.isEmpty()) {
            lastLoggedError = "";
        }
    }

    private void updateState(DaemonState st) {
        latestState = st;
        dispatchStateAsync(st);
    }

    private void dispatchStateAsync(DaemonState st) {
        eventExecutor.execute(() -> {
            for (Listener l : listeners) {
                l.onStateChanged(st);
            }
        });
    }

    private void dispatchConfigChangedAsync() {
        eventExecutor.execute(() -> {
            for (Listener l : listeners) {
                l.onConfigChanged();
            }
        });
    }

    public DaemonState fetchState() {
        try {
            if (!isStarted()) {
                String msg = !isEngineEnabled()
                        ? "paused by user"
                        : (NativeEngine.isLoaded() ? "not started" : NativeEngine.getLoadError());
                DaemonState st = DaemonState.disconnected(msg);
                latestState = st;
                return st;
            }
            String resp = NativeEngine.getStateJson();
            DaemonState st = parseState(new JSONObject(resp), true);
            updateState(st);
            return st;
        } catch (Throwable t) {
            DaemonState err = DaemonState.disconnected(t.getMessage());
            latestState = err;
            return err;
        }
    }

    public boolean triggerReconnect() {
        if (!isStarted()) {
            return false;
        }
        appendLog("Manual tunnel reconnect requested");
        NativeEngine.triggerReconnect();
        return true;
    }

    public SendRawResult sendRawSms(int token, int messageRef, String format, String smsc, boolean isRetry, byte[] pdu) {
        try {
            JSONObject req = new JSONObject();
            req.put("token", token);
            req.put("message_ref", messageRef);
            req.put("format", format != null ? format : "3gpp");
            req.put("smsc", smsc != null ? smsc : "");
            req.put("is_retry", isRetry);
            req.put("pdu_hex", hexEncode(pdu));

            String resp = NativeEngine.sendRawSms(req.toString());
            JSONObject obj = new JSONObject(resp);
            return new SendRawResult(
                    obj.optBoolean("accepted", false),
                    obj.optInt("message_ref", messageRef),
                    obj.optInt("sip_code", 0),
                    obj.optString("error", ""));
        } catch (Throwable t) {
            return new SendRawResult(false, messageRef, 0, t.getMessage());
        }
    }

    public void sendAck(int token, int messageRef, int result) {
        NativeEngine.ackSms(token, messageRef, result);
    }

    public CallActionResult dialCall(String number) {
        try {
            return parseCallActionResponse(NativeEngine.dialCall(number != null ? number : ""));
        } catch (Throwable t) {
            return new CallActionResult(false, null, t.getMessage());
        }
    }

    public CallActionResult answerCall(String callId) {
        try {
            return parseCallActionResponse(NativeEngine.answerCall(callId != null ? callId : ""));
        } catch (Throwable t) {
            return new CallActionResult(false, null, t.getMessage());
        }
    }

    public CallActionResult hangupCall(String callId) {
        try {
            return parseCallActionResponse(NativeEngine.hangupCall(callId != null ? callId : ""));
        } catch (Throwable t) {
            return new CallActionResult(false, null, t.getMessage());
        }
    }

    public CallActionResult sendDtmf(String callId, char digit) {
        try {
            return parseCallActionResponse(NativeEngine.sendDtmf(callId != null ? callId : "", digit));
        } catch (Throwable t) {
            return new CallActionResult(false, null, t.getMessage());
        }
    }

    public MediaHandle openCallMedia(String callId) {
        try {
            String resp = NativeEngine.openCallMedia(callId != null ? callId : "");
            if (resp == null || resp.trim().isEmpty()) {
                return new MediaHandle(false, 0L, "", "empty media response");
            }
            JSONObject obj = new JSONObject(resp);
            String err = obj.optString("error", "");
            long handle = obj.optLong("handle");
            String codec = obj.optString("codec", "");
            if (!err.isEmpty() || handle <= 0L) {
                return new MediaHandle(false, 0L, "", !err.isEmpty() ? err : "invalid media handle");
            }
            return new MediaHandle(true, handle, codec, "");
        } catch (Throwable t) {
            return new MediaHandle(false, 0L, "", t.getMessage());
        }
    }

    public int readCallPcm(long handle, byte[] buf, int maxLen) {
        return NativeEngine.readCallPcm(handle, buf, maxLen);
    }

    public int writeCallPcm(long handle, byte[] buf, int len) {
        return NativeEngine.writeCallPcm(handle, buf, len);
    }

    public void closeCallMedia(long handle) {
        NativeEngine.closeCallMedia(handle);
    }

    private static CallActionResult parseCallActionResponse(String resp) throws Exception {
        if (resp == null || resp.trim().isEmpty()) {
            return new CallActionResult(false, null, "empty response");
        }
        JSONObject obj = new JSONObject(resp);
        String err = obj.optString("error", "");
        if (!err.isEmpty()) {
            return new CallActionResult(false, null, err);
        }
        JSONObject callObj = obj.optJSONObject("call");
        CallInfo call = callObj != null ? parseCallInfo(callObj) : null;
        return new CallActionResult(true, call, "");
    }

    private static CallInfo parseCallInfo(JSONObject obj) {
        return new CallInfo(
                obj.optString("id", ""),
                obj.optString("number", ""),
                obj.optString("direction", ""),
                obj.optString("state", ""),
                obj.optInt("sip_code", 0),
                obj.optString("reason", ""),
                obj.optBoolean("media_ready", false),
                obj.optString("codec", ""));
    }

    private static DaemonState parseState(JSONObject obj, boolean running) {
        return new DaemonState(
                running,
                obj.optString("phase", ""),
                obj.optBoolean("registered", false),
                obj.optBoolean("ims_ready", false),
                obj.optBoolean("sms_ready", false),
                obj.optBoolean("voice_ready", false),
                obj.optString("msisdn", ""),
                obj.optString("imsi", ""),
                obj.optString("iccid", ""),
                obj.optString("epdg", ""),
                obj.optString("tunnel", ""),
                obj.optString("dataplane", ""),
                obj.optString("last_error", ""),
                obj.optLong("sequence"));
    }

    private static byte[] hexDecode(String hex) {
        if (hex == null) {
            return null;
        }
        String clean = hex.trim();
        if (clean.isEmpty() || (clean.length() % 2) != 0) {
            return null;
        }
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(clean.charAt(i * 2), 16);
            int lo = Character.digit(clean.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String hexEncode(byte[] data) {
        if (data == null || data.length == 0) {
            return "";
        }
        final char[] digits = "0123456789ABCDEF".toCharArray();
        char[] out = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int v = data[i] & 0xFF;
            out[i * 2] = digits[v >>> 4];
            out[i * 2 + 1] = digits[v & 0x0F];
        }
        return new String(out);
    }
}
