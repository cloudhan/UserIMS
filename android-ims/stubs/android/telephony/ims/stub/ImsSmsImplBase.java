// SPDX-License-Identifier: Apache-2.0
package android.telephony.ims.stub;

public class ImsSmsImplBase {
    public static final int DELIVER_STATUS_OK = 1;
    public static final int DELIVER_STATUS_ERROR_GENERIC = 2;
    public static final int DELIVER_STATUS_ERROR_NO_MEMORY = 3;
    public static final int DELIVER_STATUS_ERROR_REQUEST_NOT_SUPPORTED = 4;

    public static final int SEND_STATUS_OK = 1;
    public static final int SEND_STATUS_ERROR = 2;
    public static final int SEND_STATUS_ERROR_RETRY = 3;
    public static final int SEND_STATUS_ERROR_FALLBACK = 4;

    public static final int STATUS_REPORT_STATUS_OK = 1;
    public static final int STATUS_REPORT_STATUS_ERROR = 2;

    public static final int RESULT_NO_NETWORK_ERROR = -1;

    public ImsSmsImplBase() {}

    public void sendSms(int token, int messageRef, String format, String smsc, boolean isRetry, byte[] pdu) {}
    public void acknowledgeSms(int token, int messageRef, int result) {}
    public void acknowledgeSmsReport(int token, int messageRef, int result) {}
    public String getSmsFormat() { return "3gpp"; }
    public void onReady() {}

    public final void onSendSmsResultSuccess(int token, int messageRef) throws RuntimeException {}
    public final void onSendSmsResultError(int token, int messageRef, int status, int reason, int networkReasonCode) throws RuntimeException {}
    public final void onSmsReceived(int token, String format, byte[] pdu) throws RuntimeException {}
    public final void onSmsStatusReportReceived(int token, String format, byte[] pdu) throws RuntimeException {}
}
