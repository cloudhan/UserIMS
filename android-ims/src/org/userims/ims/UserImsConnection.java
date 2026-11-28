// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.telecom.CallAudioState;
import android.telecom.Connection;
import android.telecom.DisconnectCause;
import android.telecom.TelecomManager;
import android.util.Log;
import java.util.concurrent.atomic.AtomicBoolean;

public final class UserImsConnection extends Connection {
    private static final String TAG = "UserIms";

    private final DaemonClient daemonClient;
    private final UserImsCallAudio callAudio = new UserImsCallAudio();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final boolean incoming;
    private final String remoteNumber;

    private final AtomicBoolean terminal = new AtomicBoolean(false);
    private final AtomicBoolean audioStarted = new AtomicBoolean(false);
    private final AtomicBoolean answered = new AtomicBoolean(false);
    private final AtomicBoolean hangupRequested = new AtomicBoolean(false);

    private volatile String daemonCallId = "";

    public UserImsConnection(
            DaemonClient daemonClient,
            boolean incoming,
            String daemonCallId,
            String remoteNumber) {
        this.daemonClient = daemonClient;
        this.incoming = incoming;
        this.daemonCallId = daemonCallId != null ? daemonCallId : "";
        this.remoteNumber = remoteNumber != null ? remoteNumber : "";

        setAudioModeIsVoip(true);
        setConnectionCapabilities(CAPABILITY_MUTE);
        if (!this.remoteNumber.isEmpty()) {
            setAddress(Uri.fromParts("tel", this.remoteNumber, null), TelecomManager.PRESENTATION_ALLOWED);
        } else {
            setAddress(null, TelecomManager.PRESENTATION_UNKNOWN);
        }
    }

    public String getDaemonCallId() {
        return daemonCallId;
    }

    public void startOutgoing(String rawNumber) {
        final String dialNumber = UserImsConnectionService.normalizeDialString(rawNumber);
        setDialing();
        Log.i(TAG, "connection startOutgoing number=" + dialNumber);

        Thread t = new Thread(() -> {
            DaemonClient.CallActionResult res = daemonClient.dialCall(dialNumber);
            if (!res.ok || res.call == null || res.call.id.isEmpty()) {
                Log.w(TAG, "dialCall failed number=" + dialNumber + " err=" + res.error);
                finishDisconnected(new DisconnectCause(DisconnectCause.ERROR, res.error));
                return;
            }
            daemonCallId = res.call.id;
            Log.i(TAG, "dialCall assigned daemonCallId=" + daemonCallId);

            if (hangupRequested.get() || terminal.get()) {
                daemonClient.hangupCall(daemonCallId);
                return;
            }

            DaemonClient.CallInfo early = UserImsConnectionService.registerConnection(daemonCallId, UserImsConnection.this);
            if (hangupRequested.get() || terminal.get()) {
                UserImsConnectionService.unregisterConnection(daemonCallId, UserImsConnection.this);
                daemonClient.hangupCall(daemonCallId);
                return;
            }

            onDaemonCallState(res.call);
            if (early != null) {
                onDaemonCallState(early);
            }
        }, "UserIMSCallDial");
        t.setDaemon(true);
        t.start();
    }

    public void startIncoming() {
        setRinging();
        Log.i(TAG, "connection startIncoming daemonCallId=" + daemonCallId + " from=" + remoteNumber);
    }

    @Override
    public void onAnswer(int videoState) {
        if (terminal.get() || !answered.compareAndSet(false, true)) {
            return;
        }
        final String id = this.daemonCallId;
        Log.i(TAG, "connection onAnswer daemonCallId=" + id);
        if (id.isEmpty()) {
            finishDisconnected(new DisconnectCause(DisconnectCause.ERROR, "missing daemon call id"));
            return;
        }
        Thread t = new Thread(() -> {
            DaemonClient.CallActionResult res = daemonClient.answerCall(id);
            if (!res.ok) {
                Log.w(TAG, "answerCall failed id=" + id + " err=" + res.error);
                finishDisconnected(new DisconnectCause(DisconnectCause.ERROR, res.error));
                return;
            }
            if (hangupRequested.get() || terminal.get()) {
                daemonClient.hangupCall(id);
                return;
            }
            ensureAudioStarted(id);
            mainHandler.post(() -> {
                if (!terminal.get()) {
                    setActive();
                }
            });
        }, "UserIMSCallAnswer");
        t.setDaemon(true);
        t.start();
    }

    @Override
    public void onAnswer() {
        onAnswer(0);
    }

    @Override
    public void onReject() {
        Log.i(TAG, "connection onReject daemonCallId=" + daemonCallId);
        hangupAndFinish(new DisconnectCause(DisconnectCause.REJECTED));
    }

    @Override
    public void onReject(int rejectReason) {
        onReject();
    }

    @Override
    public void onReject(String replyMessage) {
        onReject();
    }

    @Override
    public void onDisconnect() {
        Log.i(TAG, "connection onDisconnect daemonCallId=" + daemonCallId);
        hangupAndFinish(new DisconnectCause(DisconnectCause.LOCAL));
    }

    @Override
    public void onAbort() {
        Log.i(TAG, "connection onAbort daemonCallId=" + daemonCallId);
        hangupAndFinish(new DisconnectCause(DisconnectCause.LOCAL));
    }

    @Override
    public void onPlayDtmfTone(char c) {
        final String id = this.daemonCallId;
        if (terminal.get() || id.isEmpty()) {
            return;
        }
        Log.i(TAG, "connection onPlayDtmfTone digit=" + c + " daemonCallId=" + id);
        Thread t = new Thread(() -> {
            DaemonClient.CallActionResult res = daemonClient.sendDtmf(id, c);
            if (!res.ok) {
                Log.w(TAG, "sendDtmf failed id=" + id + " err=" + res.error);
            }
        }, "UserIMSDtmf");
        t.setDaemon(true);
        t.start();
    }

    @Override
    public void onStopDtmfTone() {
    }

    @Override
    public void onCallAudioStateChanged(CallAudioState state) {
        if (state != null) {
            callAudio.setMuted(state.isMuted());
        }
    }

    public void onDaemonCallState(DaemonClient.CallInfo call) {
        if (call == null || terminal.get()) {
            return;
        }
        Log.d(TAG, "connection onDaemonCallState id=" + call.id + " state=" + call.state
                + " sip=" + call.sipCode + " mediaReady=" + call.mediaReady + " codec=" + call.codec);
        switch (call.state) {
            case "ringing":
                if (!incoming) {
                    if (call.mediaReady) {
                        mainHandler.post(() -> {
                            if (!terminal.get()) {
                                setRingbackRequested(false);
                            }
                        });
                        ensureAudioStarted(call.id);
                    } else {
                        mainHandler.post(() -> {
                            if (!terminal.get()) {
                                setRingbackRequested(true);
                            }
                        });
                    }
                }
                break;

            case "early_media":
                mainHandler.post(() -> {
                    if (!terminal.get()) {
                        setRingbackRequested(false);
                    }
                });
                ensureAudioStarted(call.id);
                break;

            case "active":
                ensureAudioStarted(call.id);
                mainHandler.post(() -> {
                    if (!terminal.get()) {
                        setRingbackRequested(false);
                        if (getState() != STATE_ACTIVE) {
                            setActive();
                        }
                    }
                });
                break;

            case "ended":
            case "failed":
                finishDisconnected(mapDisconnectCause(call));
                break;

            default:
                break;
        }
    }

    private void ensureAudioStarted(String id) {
        if (terminal.get() || id == null || id.isEmpty()) {
            return;
        }
        if (audioStarted.compareAndSet(false, true)) {
            CallAudioState audioState = getCallAudioState();
            if (audioState != null && audioState.isMuted()) {
                callAudio.setMuted(true);
            }
            callAudio.start(id);
        }
    }

    private void hangupAndFinish(DisconnectCause cause) {
        hangupRequested.set(true);
        final String id = this.daemonCallId;
        finishDisconnected(cause);
        if (id != null && !id.isEmpty()) {
            Thread t = new Thread(() -> daemonClient.hangupCall(id), "UserIMSCallHangup");
            t.setDaemon(true);
            t.start();
        }
    }

    public void finishDisconnected(DisconnectCause cause) {
        if (!terminal.compareAndSet(false, true)) {
            return;
        }
        callAudio.stop();
        UserImsConnectionService.unregisterConnection(daemonCallId, this);
        mainHandler.post(() -> {
            setDisconnected(cause);
            destroy();
        });
    }

    private DisconnectCause mapDisconnectCause(DaemonClient.CallInfo call) {
        switch (call.sipCode) {
            case 486:
            case 600:
                return new DisconnectCause(DisconnectCause.BUSY, call.reason);
            case 487:
                return new DisconnectCause(
                        (incoming && !answered.get()) ? DisconnectCause.MISSED : DisconnectCause.CANCELED,
                        call.reason);
            case 603:
                return new DisconnectCause(DisconnectCause.REJECTED, call.reason);
            case 403:
                return new DisconnectCause(DisconnectCause.RESTRICTED, call.reason);
            default:
                if ("ended".equals(call.state)) {
                    return new DisconnectCause(DisconnectCause.REMOTE, call.reason);
                }
                return new DisconnectCause(DisconnectCause.ERROR, call.reason);
        }
    }
}
