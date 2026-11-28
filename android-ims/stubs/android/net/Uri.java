// SPDX-License-Identifier: Apache-2.0
package android.net;

import android.os.Parcel;
import android.os.Parcelable;

public abstract class Uri implements Parcelable {
    public static Uri parse(String uriString) { return null; }
    public static Uri fromParts(String scheme, String ssp, String fragment) { return null; }
    public abstract String getScheme();
    public abstract String getSchemeSpecificPart();
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
