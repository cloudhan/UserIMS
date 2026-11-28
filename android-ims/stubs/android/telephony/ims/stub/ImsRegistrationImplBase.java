// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims.stub;

import android.net.Uri;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.ImsRegistrationAttributes;

public class ImsRegistrationImplBase {
    public static final int REGISTRATION_TECH_NONE = -1;
    public static final int REGISTRATION_TECH_LTE = 0;
    public static final int REGISTRATION_TECH_IWLAN = 1;
    public static final int REGISTRATION_TECH_CROSS_SIM = 2;
    public static final int REGISTRATION_TECH_NR = 3;
    public static final int REGISTRATION_TECH_3G = 4;

    public ImsRegistrationImplBase() {}
    public final void onRegistered(int imsRadioTech) {}
    public final void onRegistered(ImsRegistrationAttributes attributes) {}
    public final void onRegistering(int imsRadioTech) {}
    public final void onRegistering(ImsRegistrationAttributes attributes) {}
    public final void onDeregistered(ImsReasonInfo info) {}
    public final void onSubscriberAssociatedUriChanged(Uri[] uris) {}
}
