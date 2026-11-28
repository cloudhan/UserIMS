// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims;

import android.os.Parcel;
import android.os.Parcelable;
import java.util.Set;

public final class ImsRegistrationAttributes implements Parcelable {
    public static final int ATTR_EPDG_OVER_CELL_INTERNET = 1;

    public static final class Builder {
        public Builder(int registrationTech) {}
        public Builder setFeatureTags(Set<String> tags) { return this; }
        public Builder setSipDetails(SipDetails details) { return this; }
        public ImsRegistrationAttributes build() { return null; }
    }

    public ImsRegistrationAttributes(int registrationTech, int transportType, int imsAttributeFlags, Set<String> featureTags) {}
    public int getRegistrationTechnology() { return -1; }
    public int getTransportType() { return -1; }
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
