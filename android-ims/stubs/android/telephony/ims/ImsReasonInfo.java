// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims;

import android.os.Parcel;
import android.os.Parcelable;

public final class ImsReasonInfo implements Parcelable {
    public static final int CODE_UNSPECIFIED = 0;
    public static final int CODE_LOCAL_INTERNAL_ERROR = 103;
    public static final int CODE_LOCAL_NETWORK_NO_SERVICE = 121;
    public static final int CODE_LOCAL_CALL_DECLINE = 143;
    public static final int CODE_LOCAL_CALL_TERMINATED = 148;
    public static final int CODE_SIP_BAD_REQUEST = 331;
    public static final int CODE_SIP_FORBIDDEN = 332;
    public static final int CODE_SIP_NOT_FOUND = 333;
    public static final int CODE_SIP_TEMPRARILY_UNAVAILABLE = 336;
    public static final int CODE_SIP_BUSY = 338;
    public static final int CODE_SIP_REQUEST_CANCELLED = 339;
    public static final int CODE_SIP_SERVER_INTERNAL_ERROR = 351;
    public static final int CODE_SIP_SERVICE_UNAVAILABLE = 352;
    public static final int CODE_USER_TERMINATED = 501;
    public static final int CODE_USER_DECLINE = 504;
    public static final int CODE_USER_TERMINATED_BY_REMOTE = 510;
    public ImsReasonInfo() {}
    public ImsReasonInfo(int code, int extraCode) {}
    public ImsReasonInfo(int code, int extraCode, String extraMessage) {}
    public int getCode() { return 0; }
    public int getExtraCode() { return 0; }
    public String getExtraMessage() { return null; }
    @Override public int describeContents() { return 0; }
    @Override public void writeToParcel(Parcel dest, int flags) {}
}
