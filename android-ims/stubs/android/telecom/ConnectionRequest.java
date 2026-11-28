// SPDX-License-Identifier: Apache-2.0
package android.telecom;

import android.net.Uri;
import android.os.Bundle;
import android.os.Parcel;
import android.os.Parcelable;

public final class ConnectionRequest implements Parcelable {
    public PhoneAccountHandle getAccountHandle() { return null; }
    public Uri getAddress() { return null; }
    public Bundle getExtras() { return null; }
    public int getVideoState() { return 0; }
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
