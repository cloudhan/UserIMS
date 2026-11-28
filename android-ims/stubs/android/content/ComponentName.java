// SPDX-License-Identifier: Apache-2.0
package android.content;

import android.os.Parcel;
import android.os.Parcelable;

public final class ComponentName implements Parcelable {
    public ComponentName(String pkg, String cls) {}
    public String getPackageName() { return ""; }
    public String getClassName() { return ""; }
    public String flattenToString() { return ""; }
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
