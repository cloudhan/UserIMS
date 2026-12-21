// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.telephony.ims.ImsService;
import android.telephony.ims.feature.ImsFeature;
import android.telephony.ims.feature.MmTelFeature;
import android.telephony.ims.stub.ImsConfigImplBase;
import android.telephony.ims.stub.ImsFeatureConfiguration;
import android.telephony.ims.stub.ImsRegistrationImplBase;
import android.util.Log;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class UserImsService extends ImsService implements DaemonClient.Listener {
    private static final String TAG = "UserIms";
    private static final String ACTION_KEEPALIVE_TICK = "org.userims.ims.action.KEEPALIVE_TICK";
    private static final long KEEPALIVE_ALARM_INTERVAL_MS = 25_000L;
    private static final long KEEPALIVE_WAKELOCK_MS = 2_500L;

    private static final class SlotController {
        final int slotId;
        final UserImsRegistration registration;
        final UserImsConfig config;
        final UserImsSmsImpl smsImpl;
        final UserImsMmTelFeature feature;

        SlotController(int slotId, DaemonClient client) {
            this.slotId = slotId;
            this.registration = new UserImsRegistration(slotId);
            this.config = new UserImsConfig(slotId);
            this.smsImpl = new UserImsSmsImpl(slotId, client);
            this.feature = new UserImsMmTelFeature(slotId, registration, smsImpl, client);
        }
    }

    private final DaemonClient daemonClient = DaemonClient.getInstance();
    private final ConcurrentHashMap<Integer, SlotController> slots = new ConcurrentHashMap<>();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Runnable networkReconnectRunnable = () -> {
        Log.i(TAG, "Network changed; triggering VoWiFi reconnect");
        new Thread(daemonClient::triggerReconnect, "UserIMSNetReconnect").start();
    };
    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback networkCallback;
    private volatile long activeNetHandle = -1L;
    private AlarmManager alarmManager;
    private PowerManager powerManager;
    private PowerManager.WakeLock keepaliveWakeLock;
    private PendingIntent keepalivePendingIntent;
    private BroadcastReceiver keepaliveReceiver;
    private boolean keepaliveAlarmScheduled = false;

    @Override
    public void onCreate() {
        super.onCreate();
        daemonClient.addListener(this);
        daemonClient.startAsync(this);
        registerNetworkMonitor();
        initKeepaliveWakeup();
        Log.i(TAG, "UserImsService onCreate()");
    }

    @Override
    public void onDestroy() {
        mainHandler.removeCallbacks(networkReconnectRunnable);
        shutdownKeepaliveWakeup();
        unregisterNetworkMonitor();
        daemonClient.removeListener(this);
        UserImsConnectionService.shutdownAll();
        for (SlotController sc : slots.values()) {
            sc.smsImpl.shutdown();
        }
        slots.clear();
        super.onDestroy();
        Log.i(TAG, "UserImsService onDestroy()");
    }

    private void registerNetworkMonitor() {
        try {
            connectivityManager = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (connectivityManager == null) {
                return;
            }
            Network current = connectivityManager.getActiveNetwork();
            activeNetHandle = current != null ? current.getNetworkHandle() : -1L;
            networkCallback = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    long handle = network != null ? network.getNetworkHandle() : -1L;
                    if (handle == -1L) {
                        return;
                    }
                    long prev = activeNetHandle;
                    activeNetHandle = handle;
                    DaemonClient.DaemonState st = daemonClient.getLatestState();
                    boolean networkSwitched = (prev != -1L && prev != handle);
                    boolean cameOnlineWhileUnregistered = (prev == -1L && st != null && !st.registered);
                    if (networkSwitched || cameOnlineWhileUnregistered) {
                        mainHandler.removeCallbacks(networkReconnectRunnable);
                        mainHandler.postDelayed(networkReconnectRunnable, 1500L);
                    }
                }

                @Override
                public void onLost(Network network) {
                    long handle = network != null ? network.getNetworkHandle() : -1L;
                    if (handle != -1L && activeNetHandle == handle) {
                        activeNetHandle = -1L;
                    }
                }
            };
            connectivityManager.registerDefaultNetworkCallback(networkCallback);
        } catch (Throwable t) {
            Log.w(TAG, "ConnectivityManager network monitor unavailable: " + t.getMessage());
        }
    }

    private void unregisterNetworkMonitor() {
        if (connectivityManager != null && networkCallback != null) {
            try {
                connectivityManager.unregisterNetworkCallback(networkCallback);
            } catch (Throwable ignored) {}
        }
        networkCallback = null;
        connectivityManager = null;
    }

    @Override
    public ImsFeatureConfiguration querySupportedImsFeatures() {
        Log.i(TAG, "querySupportedImsFeatures()");
        return new ImsFeatureConfiguration.Builder()
                .addFeature(0, ImsFeature.FEATURE_MMTEL)
                .addFeature(1, ImsFeature.FEATURE_MMTEL)
                .build();
    }

    @Override
    public long getImsServiceCapabilities() {
        return 0L;
    }

    @Override
    public void readyForFeatureCreation() {
        Log.i(TAG, "readyForFeatureCreation()");
        daemonClient.startAsync(this);
    }

    @Override
    public MmTelFeature createMmTelFeature(int slotId) {
        Log.i(TAG, "createMmTelFeature slot=" + slotId);
        return getOrCreateSlot(slotId).feature;
    }

    @Override
    public MmTelFeature createMmTelFeatureForSubscription(int slotId, int subscriptionId) {
        Log.i(TAG, "createMmTelFeatureForSubscription slot=" + slotId + " subId=" + subscriptionId);
        return getOrCreateSlot(slotId).feature;
    }

    @Override
    public ImsRegistrationImplBase getRegistration(int slotId) {
        return getOrCreateSlot(slotId).registration;
    }

    @Override
    public ImsRegistrationImplBase getRegistrationForSubscription(int slotId, int subscriptionId) {
        return getOrCreateSlot(slotId).registration;
    }

    @Override
    public ImsConfigImplBase getConfig(int slotId) {
        return getOrCreateSlot(slotId).config;
    }

    @Override
    public ImsConfigImplBase getConfigForSubscription(int slotId, int subscriptionId) {
        return getOrCreateSlot(slotId).config;
    }

    @Override
    public void enableIms(int slotId) {
        Log.i(TAG, "enableIms slot=" + slotId);
        getOrCreateSlot(slotId).feature.setImsEnabled(true);
    }

    @Override
    public void enableImsForSubscription(int slotId, int subscriptionId) {
        Log.i(TAG, "enableImsForSubscription slot=" + slotId + " subId=" + subscriptionId);
        getOrCreateSlot(slotId).feature.setImsEnabled(true);
    }

    @Override
    public void disableIms(int slotId) {
        Log.i(TAG, "disableIms slot=" + slotId);
        getOrCreateSlot(slotId).feature.setImsEnabled(false);
    }

    @Override
    public void disableImsForSubscription(int slotId, int subscriptionId) {
        Log.i(TAG, "disableImsForSubscription slot=" + slotId + " subId=" + subscriptionId);
        getOrCreateSlot(slotId).feature.setImsEnabled(false);
    }

    @Override
    public void onStateChanged(DaemonClient.DaemonState state) {
        syncAllSlots(state, false);
        updateKeepaliveSchedule(state);
    }

    @Override
    public void onConfigChanged() {
        syncAllSlots(daemonClient.getLatestState(), true);
    }

    private void syncAllSlots(DaemonClient.DaemonState state, boolean force) {
        int targetSlot = daemonClient.getTargetSlot();
        for (Map.Entry<Integer, SlotController> entry : slots.entrySet()) {
            int slotId = entry.getKey();
            if (targetSlot < 0 || slotId == targetSlot) {
                entry.getValue().feature.syncState(state, force);
            } else {
                entry.getValue().feature.syncState(null, force);
            }
        }
    }

    @Override
    public void onSmsEvent(DaemonClient.SmsEvent event) {
        int targetSlot = daemonClient.getTargetSlot();
        if (targetSlot >= 0) {
            SlotController sc = slots.get(targetSlot);
            if (sc != null && sc.smsImpl.isReady() && sc.smsImpl.deliverEvent(event)) {
                return;
            }
            Log.w(TAG, "Target slot " + targetSlot + " UserImsSmsImpl not ready for token="
                    + event.token + "; buffered until onReady()");
            return;
        }
        for (SlotController sc : slots.values()) {
            if (sc.smsImpl.isReady() && sc.smsImpl.deliverEvent(event)) {
                return;
            }
        }
        Log.w(TAG, "No ready UserImsSmsImpl yet for token=" + event.token + "; buffered until onReady()");
    }

    @Override
    public void onCallIncoming(DaemonClient.CallInfo call) {
        UserImsConnectionService.notifyIncomingCall(this, call);
    }

    @Override
    public void onCallStateChanged(DaemonClient.CallInfo call) {
        UserImsConnectionService.dispatchCallState(call);
    }

    private SlotController getOrCreateSlot(int slotId) {
        return slots.computeIfAbsent(slotId, id -> new SlotController(id, daemonClient));
    }

    private void initKeepaliveWakeup() {
        try {
            alarmManager = (AlarmManager) getSystemService(Context.ALARM_SERVICE);
            powerManager = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (powerManager != null) {
                keepaliveWakeLock = powerManager.newWakeLock(
                        PowerManager.PARTIAL_WAKE_LOCK, "UserIMS:Keepalive");
                keepaliveWakeLock.setReferenceCounted(false);
            }
            Intent intent = new Intent(ACTION_KEEPALIVE_TICK).setPackage(getPackageName());
            keepalivePendingIntent = PendingIntent.getBroadcast(
                    this,
                    0,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            keepaliveReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent rxIntent) {
                    DaemonClient.DaemonState st = daemonClient.getLatestState();
                    if (st != null && st.registered) {
                        if (powerManager != null && !powerManager.isInteractive() && keepaliveWakeLock != null) {
                            keepaliveWakeLock.acquire(KEEPALIVE_WAKELOCK_MS);
                        }
                        scheduleNextKeepaliveAlarm();
                    } else {
                        cancelKeepaliveAlarm();
                    }
                }
            };
            registerReceiver(keepaliveReceiver, new IntentFilter(ACTION_KEEPALIVE_TICK),
                    Context.RECEIVER_NOT_EXPORTED);
        } catch (Throwable t) {
            Log.w(TAG, "Keepalive wakeup init failed: " + t.getMessage());
        }
    }

    private void shutdownKeepaliveWakeup() {
        cancelKeepaliveAlarm();
        if (keepaliveReceiver != null) {
            try {
                unregisterReceiver(keepaliveReceiver);
            } catch (Throwable ignored) {}
            keepaliveReceiver = null;
        }
        if (keepaliveWakeLock != null && keepaliveWakeLock.isHeld()) {
            try {
                keepaliveWakeLock.release();
            } catch (Throwable ignored) {}
        }
        keepaliveWakeLock = null;
        keepalivePendingIntent = null;
        alarmManager = null;
        powerManager = null;
    }

    private void updateKeepaliveSchedule(DaemonClient.DaemonState state) {
        if (state != null && state.registered) {
            if (!keepaliveAlarmScheduled) {
                scheduleNextKeepaliveAlarm();
            }
        } else {
            cancelKeepaliveAlarm();
        }
    }

    private void scheduleNextKeepaliveAlarm() {
        if (alarmManager == null || keepalivePendingIntent == null) {
            return;
        }
        long triggerAt = SystemClock.elapsedRealtime() + KEEPALIVE_ALARM_INTERVAL_MS;
        try {
            alarmManager.setExactAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, keepalivePendingIntent);
            keepaliveAlarmScheduled = true;
        } catch (SecurityException se) {
            try {
                alarmManager.setAndAllowWhileIdle(
                        AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, keepalivePendingIntent);
                keepaliveAlarmScheduled = true;
            } catch (Throwable t) {
                keepaliveAlarmScheduled = false;
                Log.w(TAG, "Failed to schedule keepalive alarm: " + t.getMessage());
            }
        } catch (Throwable t) {
            keepaliveAlarmScheduled = false;
            Log.w(TAG, "Failed to schedule keepalive alarm: " + t.getMessage());
        }
    }

    private void cancelKeepaliveAlarm() {
        keepaliveAlarmScheduled = false;
        if (alarmManager != null && keepalivePendingIntent != null) {
            try {
                alarmManager.cancel(keepalivePendingIntent);
            } catch (Throwable ignored) {}
        }
        if (keepaliveWakeLock != null && keepaliveWakeLock.isHeld()) {
            try {
                keepaliveWakeLock.release();
            } catch (Throwable ignored) {}
        }
    }
}
