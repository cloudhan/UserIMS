// SPDX-License-Identifier: Apache-2.0
package android.telecom;

import android.os.Parcel;
import android.os.Parcelable;

public final class CallAudioState implements Parcelable {
    public static final int ROUTE_EARPIECE = 0x00000001;
    public static final int ROUTE_BLUETOOTH = 0x00000002;
    public static final int ROUTE_WIRED_HEADSET = 0x00000004;
    public static final int ROUTE_SPEAKER = 0x00000008;

    public CallAudioState(boolean muted, int route, int supportedRouteMask) {}
    public boolean isMuted() { return false; }
    public int getRoute() { return ROUTE_EARPIECE; }
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
