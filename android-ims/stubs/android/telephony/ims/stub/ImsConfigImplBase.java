// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims.stub;

public class ImsConfigImplBase {
    public static final int CONFIG_RESULT_FAILED = 1;
    public static final int CONFIG_RESULT_SUCCESS = 0;
    public static final int CONFIG_RESULT_UNKNOWN = -1;

    public ImsConfigImplBase() {}
    public int getConfigInt(int item) { return CONFIG_RESULT_UNKNOWN; }
    public String getConfigString(int item) { return null; }
    public int setConfig(int item, int value) { return CONFIG_RESULT_FAILED; }
    public int setConfig(int item, String value) { return CONFIG_RESULT_FAILED; }
}
