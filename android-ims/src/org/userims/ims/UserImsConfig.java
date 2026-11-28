// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.telephony.ims.stub.ImsConfigImplBase;
import android.util.Log;

public final class UserImsConfig extends ImsConfigImplBase {
    private static final String TAG = "UserIms";
    private final int slotId;

    public UserImsConfig(int slotId) {
        this.slotId = slotId;
    }

    @Override
    public int setConfig(int item, int value) {
        Log.d(TAG, "slot " + slotId + " setConfig(int " + item + "=" + value + ")");
        return CONFIG_RESULT_SUCCESS;
    }

    @Override
    public int setConfig(int item, String value) {
        Log.d(TAG, "slot " + slotId + " setConfig(str " + item + "=" + value + ")");
        return CONFIG_RESULT_SUCCESS;
    }

    @Override
    public int getConfigInt(int item) {
        return CONFIG_RESULT_UNKNOWN;
    }

    @Override
    public String getConfigString(int item) {
        return null;
    }
}
