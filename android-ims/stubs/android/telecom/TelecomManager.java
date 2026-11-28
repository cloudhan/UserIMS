// SPDX-License-Identifier: Apache-2.0
package android.telecom;

import android.os.Bundle;
import java.util.Collections;
import java.util.List;

public class TelecomManager {
    public static final int PRESENTATION_ALLOWED = 1;
    public static final int PRESENTATION_RESTRICTED = 2;
    public static final int PRESENTATION_UNKNOWN = 3;
    public static final String EXTRA_INCOMING_CALL_ADDRESS = "android.telecom.extra.INCOMING_CALL_ADDRESS";

    public List<PhoneAccountHandle> getCallCapablePhoneAccounts() {
        return Collections.emptyList();
    }

    public void addNewIncomingCall(PhoneAccountHandle phoneAccount, Bundle extras) {}

    public PhoneAccountHandle getSimCallManager() {
        return null;
    }
}
