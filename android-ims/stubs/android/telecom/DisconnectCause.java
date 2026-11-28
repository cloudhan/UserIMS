// SPDX-License-Identifier: Apache-2.0
package android.telecom;

import android.os.Parcel;
import android.os.Parcelable;

public final class DisconnectCause implements Parcelable {
    public static final int UNKNOWN = 0;
    public static final int ERROR = 1;
    public static final int LOCAL = 2;
    public static final int REMOTE = 3;
    public static final int CANCELED = 4;
    public static final int MISSED = 5;
    public static final int REJECTED = 6;
    public static final int BUSY = 7;
    public static final int RESTRICTED = 8;
    public static final int OTHER = 9;
    public static final int CONNECTION_MANAGER_NOT_SUPPORTED = 10;

    public DisconnectCause(int code) {}
    public DisconnectCause(int code, String reason) {}
    public DisconnectCause(int code, CharSequence label, CharSequence description, String reason) {}
    public int getCode() { return UNKNOWN; }
    public String getReason() { return ""; }
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
