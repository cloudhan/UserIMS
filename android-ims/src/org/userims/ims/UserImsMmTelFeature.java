// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.telephony.ims.feature.CapabilityChangeRequest;
import android.telephony.ims.feature.MmTelFeature;
import android.telephony.ims.stub.ImsRegistrationImplBase;
import android.telephony.ims.stub.ImsSmsImplBase;
import android.util.Log;

public final class UserImsMmTelFeature extends MmTelFeature {
    private static final String TAG = "UserIms";

    private final int slotId;
    private final UserImsRegistration registration;
    private final UserImsSmsImpl smsImpl;
    private final DaemonClient daemonClient;

    private boolean featureReady = false;
    private boolean imsEnabled = true;
    private int lastPublishedMask = -1;

    public UserImsMmTelFeature(
            int slotId,
            UserImsRegistration registration,
            UserImsSmsImpl smsImpl,
            DaemonClient daemonClient) {
        this.slotId = slotId;
        this.registration = registration;
        this.smsImpl = smsImpl;
        this.daemonClient = daemonClient;
        setFeatureState(STATE_READY);
    }

    @Override
    public synchronized void onFeatureReady() {
        super.onFeatureReady();
        featureReady = true;
        setFeatureState(STATE_READY);
        Log.i(TAG, "slot " + slotId + " MmTelFeature.onFeatureReady() -> STATE_READY");
        syncState(daemonClient.getLatestState(), true);
    }

    @Override
    public synchronized void onFeatureRemoved() {
        featureReady = false;
        lastPublishedMask = -1;
        super.onFeatureRemoved();
        Log.i(TAG, "slot " + slotId + " MmTelFeature.onFeatureRemoved()");
    }

    public synchronized boolean isFeatureReady() {
        return featureReady;
    }

    @Override
    public boolean queryCapabilityConfiguration(int capability, int radioTech) {
        boolean supported = (radioTech == ImsRegistrationImplBase.REGISTRATION_TECH_IWLAN)
                && (capability == MmTelCapabilities.CAPABILITY_TYPE_SMS);
        Log.d(TAG, "slot " + slotId + " queryCapabilityConfiguration cap=" + capability
                + " tech=" + radioTech + " -> " + supported);
        return supported;
    }

    @Override
    public void changeEnabledCapabilities(CapabilityChangeRequest request, CapabilityCallbackProxy callback) {
        if (request == null) {
            return;
        }
        for (CapabilityChangeRequest.CapabilityPair pair : request.getCapabilitiesToEnable()) {
            boolean supported = pair.getRadioTech() == ImsRegistrationImplBase.REGISTRATION_TECH_IWLAN
                    && pair.getCapability() == MmTelCapabilities.CAPABILITY_TYPE_SMS;
            if (!supported && callback != null) {
                callback.onChangeCapabilityConfigurationError(
                        pair.getCapability(), pair.getRadioTech(), CAPABILITY_ERROR_GENERIC);
            }
        }
        syncState(daemonClient.getLatestState(), true);
    }

    @Override
    public ImsSmsImplBase getSmsImplementation() {
        return smsImpl;
    }

    public synchronized void setImsEnabled(boolean enabled) {
        this.imsEnabled = enabled;
        if (enabled) {
            setFeatureState(STATE_READY);
        }
        syncState(daemonClient.getLatestState(), true);
    }

    public synchronized void syncState(DaemonClient.DaemonState state, boolean force) {
        if (!featureReady) {
            return;
        }
        if (state == null || !state.daemonConnected || !imsEnabled) {
            publishCapabilities(0, force);
            registration.notifyDeregisteredReason(!imsEnabled ? "disabled" : "daemon disconnected", force);
            return;
        }
        if (state.registered) {
            registration.notifyRegisteredIWLAN(state.msisdn, force);
            int mask = state.smsReady ? MmTelCapabilities.CAPABILITY_TYPE_SMS : 0;
            publishCapabilities(mask, force);
        } else {
            publishCapabilities(0, force);
            registration.notifyDeregisteredReason(state.lastError, force);
        }
    }

    private void publishCapabilities(int mask, boolean force) {
        if (!force && lastPublishedMask == mask) {
            return;
        }
        MmTelCapabilities caps = new MmTelCapabilities(mask);
        notifyCapabilitiesStatusChanged(caps);
        lastPublishedMask = mask;
        Log.i(TAG, "slot " + slotId + " published MmTelCapabilities mask=" + mask);
    }
}
