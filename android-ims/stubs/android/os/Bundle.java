// SPDX-License-Identifier: Apache-2.0
package android.os;

public final class Bundle extends BaseBundle implements Parcelable {
    public Bundle() {}
    public void putParcelable(String key, Parcelable value) {}
    public <T extends Parcelable> T getParcelable(String key) { return null; }
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
