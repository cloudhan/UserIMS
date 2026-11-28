// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims.feature;

import android.telephony.ims.stub.ImsSmsImplBase;

public class MmTelFeature extends ImsFeature {
    public static final int AUDIO_HANDLER_ANDROID = 0;
    public static final int AUDIO_HANDLER_BASEBAND = 1;
    public static final int PROCESS_CALL_IMS = 0;
    public static final int PROCESS_CALL_CSFB = 1;
    public static final String EXTRA_IS_UNKNOWN_CALL = "android.telephony.ims.feature.extra.IS_UNKNOWN_CALL";
    public static final String EXTRA_IS_USSD = "android.telephony.ims.feature.extra.IS_USSD";

    public static class MmTelCapabilities extends ImsFeature.Capabilities {
        public static final int CAPABILITY_TYPE_NONE = 0;
        public static final int CAPABILITY_TYPE_VOICE = 1;
        public static final int CAPABILITY_TYPE_VIDEO = 2;
        public static final int CAPABILITY_TYPE_UT = 4;
        public static final int CAPABILITY_TYPE_SMS = 8;

        public MmTelCapabilities() {}
        public MmTelCapabilities(int capabilities) {}
        public MmTelCapabilities(ImsFeature.Capabilities c) {}
    }

    public MmTelFeature() {}
    public final void setCallAudioHandler(int audioHandler) {}
    public final void notifyCapabilitiesStatusChanged(MmTelCapabilities c) {}
    @Override public final MmTelCapabilities queryCapabilityStatus() { return new MmTelCapabilities(); }
    @Override public boolean queryCapabilityConfiguration(int capability, int radioTech) { return false; }
    @Override public void changeEnabledCapabilities(CapabilityChangeRequest request, CapabilityCallbackProxy c) {}
    public int shouldProcessCall(String[] numbers) { return PROCESS_CALL_IMS; }
    public ImsSmsImplBase getSmsImplementation() { return null; }
    @Override public void onFeatureReady() {}
    @Override public void onFeatureRemoved() {}
}
