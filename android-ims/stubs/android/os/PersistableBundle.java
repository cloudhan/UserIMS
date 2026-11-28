// SPDX-License-Identifier: Apache-2.0
package android.os;

public final class PersistableBundle extends BaseBundle implements Parcelable {
    public PersistableBundle() {}
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
