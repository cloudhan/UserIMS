// SPDX-License-Identifier: Apache-2.0
package android.telecom;

import android.net.Uri;

public abstract class Connection {
    public static final int STATE_INITIALIZING = 0;
    public static final int STATE_NEW = 1;
    public static final int STATE_RINGING = 2;
    public static final int STATE_DIALING = 3;
    public static final int STATE_ACTIVE = 4;
    public static final int STATE_HOLDING = 5;
    public static final int STATE_DISCONNECTED = 6;

    public static final int CAPABILITY_MUTE = 0x00000040;

    public final int getState() { return STATE_NEW; }
    public final void setAddress(Uri address, int presentation) {}
    public final void setCallerDisplayName(String callerDisplayName, int presentation) {}
    public final void setInitializing() {}
    public final void setRinging() {}
    public final void setDialing() {}
    public final void setActive() {}
    public final void setDisconnected(DisconnectCause disconnectCause) {}
    public final void destroy() {}
    public final void setAudioModeIsVoip(boolean isVoip) {}
    public final void setRingbackRequested(boolean ringback) {}
    public final void setConnectionCapabilities(int connectionCapabilities) {}
    public final CallAudioState getCallAudioState() { return null; }

    public static Connection createFailedConnection(DisconnectCause disconnectCause) { return null; }
    public static Connection createCanceledConnection() { return null; }

    public void onCallAudioStateChanged(CallAudioState state) {}
    public void onPlayDtmfTone(char c) {}
    public void onStopDtmfTone() {}
    public void onDisconnect() {}
    public void onAbort() {}
    public void onAnswer(int videoState) {}
    public void onAnswer() {}
    public void onReject() {}
    public void onReject(int rejectReason) {}
    public void onReject(String replyMessage) {}
    public void onStateChanged(int state) {}
}
