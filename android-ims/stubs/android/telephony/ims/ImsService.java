// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.telephony.ims.feature.MmTelFeature;
import android.telephony.ims.stub.ImsConfigImplBase;
import android.telephony.ims.stub.ImsFeatureConfiguration;
import android.telephony.ims.stub.ImsRegistrationImplBase;

public class ImsService extends Service {
    public static final String SERVICE_INTERFACE = "android.telephony.ims.ImsService";
    public static final long CAPABILITY_EMERGENCY_OVER_MMTEL = 1L;
    public static final long CAPABILITY_SIP_DELEGATE_CREATION = 2L;

    public ImsService() {}

    @Override
    public IBinder onBind(Intent intent) { return null; }

    public ImsFeatureConfiguration querySupportedImsFeatures() { return new ImsFeatureConfiguration(); }
    public long getImsServiceCapabilities() { return 0L; }
    public void readyForFeatureCreation() {}

    public MmTelFeature createMmTelFeature(int slotId) { return null; }
    public MmTelFeature createMmTelFeatureForSubscription(int slotId, int subscriptionId) { return null; }

    public ImsRegistrationImplBase getRegistration(int slotId) { return null; }
    public ImsRegistrationImplBase getRegistrationForSubscription(int slotId, int subscriptionId) { return null; }

    public ImsConfigImplBase getConfig(int slotId) { return null; }
    public ImsConfigImplBase getConfigForSubscription(int slotId, int subscriptionId) { return null; }

    public void enableIms(int slotId) {}
    public void enableImsForSubscription(int slotId, int subscriptionId) {}

    public void disableIms(int slotId) {}
    public void disableImsForSubscription(int slotId, int subscriptionId) {}

    public void resetIms(int slotId) {}
}
