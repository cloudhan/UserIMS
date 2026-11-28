// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims.stub;

import java.util.HashSet;
import java.util.Set;

public final class ImsFeatureConfiguration {
    public static final class FeatureSlotPair {
        public FeatureSlotPair(int slotId, int featureType) {}
    }

    public static class Builder {
        public Builder() {}
        public Builder addFeature(int slotId, int featureType) { return this; }
        public ImsFeatureConfiguration build() { return new ImsFeatureConfiguration(); }
    }

    public ImsFeatureConfiguration() {}
    public ImsFeatureConfiguration(Set<FeatureSlotPair> features) {}
    public Set<FeatureSlotPair> getServiceFeatures() { return new HashSet<>(); }
}
