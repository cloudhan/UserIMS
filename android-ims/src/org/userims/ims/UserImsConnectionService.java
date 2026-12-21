// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.content.ComponentName;
import android.content.Context;
import android.net.Uri;
import android.os.Bundle;
import android.telecom.Connection;
import android.telecom.ConnectionRequest;
import android.telecom.ConnectionService;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.util.Log;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

public final class UserImsConnectionService extends ConnectionService {
    private static final String TAG = "UserIms";

    public static final String EXTRA_CALL_ID = "org.userims.ims.extra.CALL_ID";
    public static final String EXTRA_CALLER = "org.userims.ims.extra.CALLER";

    private static final ConcurrentHashMap<String, UserImsConnection> activeConnections = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, DaemonClient.CallInfo> earlyStates = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, DaemonClient.CallInfo> pendingIncoming = new ConcurrentHashMap<>();

    private final DaemonClient daemonClient = DaemonClient.getInstance();

    @Override
    public void onCreate() {
        super.onCreate();
        daemonClient.startAsync(this);
        Log.i(TAG, "UserImsConnectionService onCreate()");
    }

    @Override
    public Connection onCreateOutgoingConnection(
            PhoneAccountHandle connectionManagerPhoneAccount, ConnectionRequest request) {
        DaemonClient.DaemonState st = daemonClient.getLatestState();
        if (st == null || !st.registered || !st.voiceReady) {
            Log.w(TAG, "onCreateOutgoingConnection fallback: daemon not registered/voiceReady");
            return Connection.createFailedConnection(
                    new DisconnectCause(DisconnectCause.CONNECTION_MANAGER_NOT_SUPPORTED));
        }

        PhoneAccountHandle requestedHandle = request != null ? request.getAccountHandle() : null;
        if (requestedHandle != null
                && requestedHandle.getComponentName() != null
                && "com.android.phone".equals(requestedHandle.getComponentName().getPackageName())) {
            int targetSubId = daemonClient.getTargetSubId();
            String handleId = requestedHandle.getId() != null ? requestedHandle.getId().trim() : "";
            String targetIccid = st.iccid != null ? st.iccid.trim() : "";
            boolean matchesTarget = false;
            if (targetSubId > 0 && handleId.equals(String.valueOf(targetSubId))) {
                matchesTarget = true;
            } else if (!targetIccid.isEmpty() && !handleId.isEmpty() && handleId.startsWith(targetIccid)) {
                matchesTarget = true;
            } else if (targetSubId <= 0 && targetIccid.isEmpty()) {
                matchesTarget = true;
            }
            if (!matchesTarget) {
                Log.i(TAG, "onCreateOutgoingConnection ignoring non-target SIM accountId=" + handleId
                        + " (targetSubId=" + targetSubId + "); falling back to cellular");
                return Connection.createFailedConnection(
                        new DisconnectCause(DisconnectCause.CONNECTION_MANAGER_NOT_SUPPORTED));
            }
        }

        Uri address = request != null ? request.getAddress() : null;
        String ssp = address != null ? address.getSchemeSpecificPart() : "";
        String dialNumber = normalizeDialString(ssp);
        if (dialNumber.isEmpty()) {
            Log.w(TAG, "onCreateOutgoingConnection failed: empty destination");
            return Connection.createFailedConnection(
                    new DisconnectCause(DisconnectCause.ERROR, "empty destination"));
        }

        Log.i(TAG, "onCreateOutgoingConnection destination=" + dialNumber);
        UserImsConnection conn = new UserImsConnection(daemonClient, false, "", dialNumber);
        conn.startOutgoing(dialNumber);
        return conn;
    }

    @Override
    public Connection onCreateIncomingConnection(
            PhoneAccountHandle connectionManagerPhoneAccount, ConnectionRequest request) {
        Bundle extras = request != null ? request.getExtras() : null;
        String callId = extras != null ? extras.getString(EXTRA_CALL_ID) : "";
        String caller = extras != null ? extras.getString(EXTRA_CALLER) : "";

        DaemonClient.CallInfo pending = (callId != null && !callId.isEmpty())
                ? pendingIncoming.remove(callId)
                : null;
        if ((caller == null || caller.isEmpty()) && pending != null) {
            caller = pending.number;
        }
        if ((caller == null || caller.isEmpty()) && request != null && request.getAddress() != null) {
            caller = normalizeDialString(request.getAddress().getSchemeSpecificPart());
        } else {
            caller = normalizeDialString(caller);
        }

        if (callId == null || callId.isEmpty()) {
            Log.w(TAG, "onCreateIncomingConnection canceled: missing EXTRA_CALL_ID");
            return Connection.createCanceledConnection();
        }

        Log.i(TAG, "onCreateIncomingConnection id=" + callId + " caller=" + caller);
        UserImsConnection conn = new UserImsConnection(daemonClient, true, callId, caller);
        conn.startIncoming();
        DaemonClient.CallInfo early = registerConnection(callId, conn);
        if (early != null) {
            conn.onDaemonCallState(early);
        }
        return conn;
    }

    @Override
    public void onCreateOutgoingConnectionFailed(
            PhoneAccountHandle connectionManagerPhoneAccount, ConnectionRequest request) {
        Log.w(TAG, "onCreateOutgoingConnectionFailed account=" + connectionManagerPhoneAccount);
    }

    @Override
    public void onCreateIncomingConnectionFailed(
            PhoneAccountHandle connectionManagerPhoneAccount, ConnectionRequest request) {
        Bundle extras = request != null ? request.getExtras() : null;
        String callId = extras != null ? extras.getString(EXTRA_CALL_ID) : "";
        if (callId != null && !callId.isEmpty()) {
            pendingIncoming.remove(callId);
        }
        Log.w(TAG, "onCreateIncomingConnectionFailed callId=" + callId);
    }

    public static void notifyIncomingCall(Context context, DaemonClient.CallInfo call) {
        if (context == null || call == null || call.id.isEmpty()) {
            return;
        }
        if (activeConnections.containsKey(call.id) || pendingIncoming.containsKey(call.id)) {
            Log.d(TAG, "ignoring duplicate incoming call id=" + call.id);
            return;
        }
        TelecomManager tm = (TelecomManager) context.getSystemService(Context.TELECOM_SERVICE);
        if (tm == null) {
            Log.e(TAG, "TelecomManager unavailable for MT call id=" + call.id);
            return;
        }

        PhoneAccountHandle pstnHandle = resolvePstnSimHandle(tm);
        Bundle extras = new Bundle();
        String normalizedCaller = normalizeDialString(call.number);
        if (!normalizedCaller.isEmpty()) {
            extras.putParcelable(
                    TelecomManager.EXTRA_INCOMING_CALL_ADDRESS,
                    Uri.fromParts("tel", normalizedCaller, null));
        }
        extras.putString(EXTRA_CALL_ID, call.id);
        extras.putString(EXTRA_CALLER, normalizedCaller);

        pendingIncoming.put(call.id, call);
        try {
            tm.addNewIncomingCall(pstnHandle, extras);
            Log.i(TAG, "TelecomManager.addNewIncomingCall dispatched id=" + call.id
                    + " caller=" + normalizedCaller + " handle=" + pstnHandle);
        } catch (Throwable t) {
            pendingIncoming.remove(call.id);
            Log.e(TAG, "TelecomManager.addNewIncomingCall failed id=" + call.id + ": " + t.getMessage());
        }
    }

    public static void dispatchCallState(DaemonClient.CallInfo call) {
        if (call == null || call.id.isEmpty()) {
            return;
        }
        UserImsConnection conn = activeConnections.get(call.id);
        if (conn != null) {
            conn.onDaemonCallState(call);
            return;
        }
        if ("ended".equals(call.state) || "failed".equals(call.state)) {
            pendingIncoming.remove(call.id);
        }
        if (earlyStates.size() > 32) {
            earlyStates.clear();
        }
        earlyStates.put(call.id, call);
        UserImsConnection race = activeConnections.get(call.id);
        if (race != null) {
            DaemonClient.CallInfo popped = earlyStates.remove(call.id);
            if (popped != null) {
                race.onDaemonCallState(popped);
            }
        }
    }

    public static DaemonClient.CallInfo registerConnection(String daemonCallId, UserImsConnection conn) {
        if (daemonCallId == null || daemonCallId.isEmpty() || conn == null) {
            return null;
        }
        activeConnections.put(daemonCallId, conn);
        return earlyStates.remove(daemonCallId);
    }

    public static void unregisterConnection(String daemonCallId, UserImsConnection conn) {
        if (daemonCallId == null || daemonCallId.isEmpty()) {
            return;
        }
        if (conn != null) {
            activeConnections.remove(daemonCallId, conn);
        } else {
            activeConnections.remove(daemonCallId);
        }
        earlyStates.remove(daemonCallId);
        pendingIncoming.remove(daemonCallId);
    }

    public static void shutdownAll() {
        for (UserImsConnection conn : new ArrayList<>(activeConnections.values())) {
            conn.finishDisconnected(new DisconnectCause(DisconnectCause.LOCAL));
        }
        activeConnections.clear();
        pendingIncoming.clear();
        earlyStates.clear();
    }

    private static PhoneAccountHandle resolvePstnSimHandle(TelecomManager tm) {
        DaemonClient dc = DaemonClient.getInstance();
        int targetSubId = dc.getTargetSubId();
        DaemonClient.DaemonState st = dc.getLatestState();
        String targetIccid = st != null && st.iccid != null ? st.iccid.trim() : "";
        String subIdStr = targetSubId > 0 ? String.valueOf(targetSubId) : "";

        PhoneAccountHandle firstPstnHandle = null;
        try {
            List<PhoneAccountHandle> accounts = tm.getCallCapablePhoneAccounts();
            if (accounts != null) {
                for (PhoneAccountHandle handle : accounts) {
                    if (handle != null
                            && handle.getComponentName() != null
                            && "com.android.phone".equals(handle.getComponentName().getPackageName())) {
                        if (firstPstnHandle == null) {
                            firstPstnHandle = handle;
                        }
                        String id = handle.getId() != null ? handle.getId().trim() : "";
                        if (!subIdStr.isEmpty() && id.equals(subIdStr)) {
                            return handle;
                        }
                        if (!targetIccid.isEmpty() && !id.isEmpty() && id.startsWith(targetIccid)) {
                            return handle;
                        }
                    }
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "getCallCapablePhoneAccounts failed (using fallback handle): " + t.getMessage());
        }
        if (firstPstnHandle != null && targetSubId <= 0) {
            return firstPstnHandle;
        }
        return new PhoneAccountHandle(
                new ComponentName("com.android.phone", "com.android.services.telephony.TelephonyConnectionService"),
                !subIdStr.isEmpty() ? subIdStr : "1");
    }

    public static String normalizeDialString(String raw) {
        if (raw == null) {
            return "";
        }
        String s = raw.trim();
        if (s.regionMatches(true, 0, "tel:", 0, 4)) {
            s = s.substring(4);
        } else if (s.regionMatches(true, 0, "sip:", 0, 4)) {
            s = s.substring(4);
        }
        int semi = s.indexOf(';');
        if (semi >= 0) {
            s = s.substring(0, semi);
        }
        int at = s.indexOf('@');
        if (at >= 0) {
            s = s.substring(0, at);
        }
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= '0' && c <= '9') || c == '*' || c == '#' || (c == '+' && sb.length() == 0)) {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
