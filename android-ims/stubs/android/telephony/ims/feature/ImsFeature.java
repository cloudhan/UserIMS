// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims.feature;

public abstract class ImsFeature {
    public static final int FEATURE_EMERGENCY_MMTEL = 0;
    public static final int FEATURE_MMTEL = 1;
    public static final int FEATURE_RCS = 2;

    public static final int STATE_UNAVAILABLE = 0;
    public static final int STATE_INITIALIZING = 1;
    public static final int STATE_READY = 2;

    public static final int CAPABILITY_SUCCESS = 0;
    public static final int CAPABILITY_ERROR_GENERIC = -1;

    public static class Capabilities {
        public Capabilities() {}
        protected Capabilities(int capabilities) {}
        public void addCapabilities(int capabilities) {}
        public void removeCapabilities(int capabilities) {}
        public boolean isCapable(int capabilities) { return false; }
        public int getMask() { return 0; }
    }

    protected static class CapabilityCallbackProxy {
        public void onChangeCapabilityConfigurationError(int capability, int radioTech, int reason) {}
    }

    public final int getSlotIndex() { return -1; }
    public int getFeatureState() { return STATE_UNAVAILABLE; }
    public final void setFeatureState(int state) {}
    protected final void notifyCapabilitiesStatusChanged(Capabilities c) {}
    public void changeEnabledCapabilities(CapabilityChangeRequest request, CapabilityCallbackProxy c) {}
    public boolean queryCapabilityConfiguration(int capability, int radioTech) { return false; }
    public Capabilities queryCapabilityStatus() { return new Capabilities(); }
    public void onFeatureReady() {}
    public void onFeatureRemoved() {}
}
