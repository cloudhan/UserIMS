// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims.feature;

import java.util.ArrayList;
import java.util.List;

public final class CapabilityChangeRequest {
    public static class CapabilityPair {
        public CapabilityPair(int capability, int radioTech) {}
        public int getCapability() { return 0; }
        public int getRadioTech() { return 0; }
    }

    public List<CapabilityPair> getCapabilitiesToEnable() { return new ArrayList<>(); }
    public List<CapabilityPair> getCapabilitiesToDisable() { return new ArrayList<>(); }
}
