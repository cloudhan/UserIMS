// SPDX-License-Identifier: Apache-2.0
package android.telephony;

import java.util.List;

public class SubscriptionManager {
    public static final int INVALID_SUBSCRIPTION_ID = -1;
    public static final int INVALID_SIM_SLOT_INDEX = -1;
    public List<SubscriptionInfo> getActiveSubscriptionInfoList() { return null; }
    public static int getSubscriptionId(int slotIndex) { return -1; }
    public static int getSlotIndex(int subscriptionId) { return -1; }
    public static int getDefaultSmsSubscriptionId() { return -1; }
    public static boolean isValidSubscriptionId(int subscriptionId) { return false; }
}
