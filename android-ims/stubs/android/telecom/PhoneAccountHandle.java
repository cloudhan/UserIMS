// SPDX-License-Identifier: Apache-2.0
package android.telecom;

import android.content.ComponentName;
import android.os.Parcel;
import android.os.Parcelable;

public final class PhoneAccountHandle implements Parcelable {
    public PhoneAccountHandle(ComponentName componentName, String id) {}
    public ComponentName getComponentName() { return null; }
    public String getId() { return ""; }
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
