// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.net.Uri;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.ImsRegistrationAttributes;
import android.telephony.ims.stub.ImsRegistrationImplBase;
import android.util.Log;

public final class UserImsRegistration extends ImsRegistrationImplBase {
    private static final String TAG = "UserIms";

    private enum RegState {
        UNKNOWN,
        REGISTERED,
        DEREGISTERED
    }

    private final int slotId;
    private RegState state = RegState.UNKNOWN;
    private String lastMsisdn = "";

    public UserImsRegistration(int slotId) {
        this.slotId = slotId;
    }

    public synchronized void notifyRegisteredIWLAN(String msisdn, boolean force) {
        String normalized = normalizeTelNumber(msisdn);
        if (!force && state == RegState.REGISTERED && normalized.equals(lastMsisdn)) {
            return;
        }
        ImsRegistrationAttributes attrs = new ImsRegistrationAttributes.Builder(REGISTRATION_TECH_IWLAN).build();
        onRegistered(attrs);
        if (!normalized.isEmpty()) {
            onSubscriberAssociatedUriChanged(new Uri[]{Uri.parse("tel:" + normalized)});
        }
        state = RegState.REGISTERED;
        lastMsisdn = normalized;
        Log.i(TAG, "slot " + slotId + " reported onRegistered(IWLAN) msisdn=" + normalized);
    }

    public synchronized void notifyDeregisteredReason(String reason, boolean force) {
        if (!force && state == RegState.DEREGISTERED) {
            return;
        }
        String msg = reason != null ? reason : "";
        onDeregistered(new ImsReasonInfo(ImsReasonInfo.CODE_LOCAL_NETWORK_NO_SERVICE, 0, msg));
        state = RegState.DEREGISTERED;
        lastMsisdn = "";
        Log.i(TAG, "slot " + slotId + " reported onDeregistered reason=" + msg);
    }

    private static String normalizeTelNumber(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        return trimmed;
    }
}
