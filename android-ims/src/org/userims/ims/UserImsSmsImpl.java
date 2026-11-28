// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.telephony.ims.stub.ImsSmsImplBase;
import android.util.Log;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class UserImsSmsImpl extends ImsSmsImplBase {
    private static final String TAG = "UserIms";
    private static final int RESULT_ERROR_GENERIC_FAILURE = 1;

    private final int slotId;
    private final DaemonClient daemonClient;
    private final ExecutorService ioExecutor = Executors.newSingleThreadExecutor();
    private volatile boolean ready = false;

    public UserImsSmsImpl(int slotId, DaemonClient daemonClient) {
        this.slotId = slotId;
        this.daemonClient = daemonClient;
    }

    @Override
    public String getSmsFormat() {
        return "3gpp";
    }

    @Override
    public void onReady() {
        Log.i(TAG, "slot " + slotId + " ImsSmsImplBase.onReady()");
        ready = true;
        flushPendingEvents();
    }

    public boolean isReady() {
        return ready;
    }

    public void flushPendingEvents() {
        if (!ready) {
            return;
        }
        for (DaemonClient.SmsEvent evt : daemonClient.snapshotPendingEvents()) {
            deliverEvent(evt);
        }
    }

    public boolean deliverEvent(DaemonClient.SmsEvent evt) {
        int targetSlot = daemonClient.getTargetSlot();
        if (!ready || evt == null || (targetSlot >= 0 && slotId != targetSlot)) {
            return false;
        }
        try {
            if (evt.isStatusReport) {
                onSmsStatusReportReceived(evt.token, evt.format, evt.pdu);
                Log.i(TAG, "slot " + slotId + " delivered status report token=" + evt.token + " len=" + evt.pdu.length);
            } else {
                onSmsReceived(evt.token, evt.format, evt.pdu);
                Log.i(TAG, "slot " + slotId + " delivered MT SMS token=" + evt.token + " from=" + evt.from + " len=" + evt.pdu.length);
            }
            daemonClient.markEventDelivered(evt.token);
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "slot " + slotId + " failed to deliver SMS event token=" + evt.token + ": " + e.getMessage());
            return false;
        }
    }

    @Override
    public void sendSms(int token, int messageRef, String format, String smsc, boolean isRetry, byte[] pdu) {
        Log.i(TAG, "slot " + slotId + " sendSms token=" + token + " ref=" + messageRef
                + " format=" + format + " retry=" + isRetry + " len=" + (pdu == null ? 0 : pdu.length));
        int targetSlot = daemonClient.getTargetSlot();
        if (targetSlot >= 0 && slotId != targetSlot) {
            Log.w(TAG, "slot " + slotId + " sendSms rejected: non-target slot (target=" + targetSlot + ")");
            onSendSmsResultError(token, messageRef, SEND_STATUS_ERROR, RESULT_ERROR_GENERIC_FAILURE, RESULT_NO_NETWORK_ERROR);
            return;
        }
        if (pdu == null || pdu.length < 2 || (!"3gpp".equalsIgnoreCase(format) && format != null && !format.isEmpty())) {
            onSendSmsResultError(token, messageRef, SEND_STATUS_ERROR, RESULT_ERROR_GENERIC_FAILURE, RESULT_NO_NETWORK_ERROR);
            return;
        }
        final byte[] pduCopy = pdu.clone();
        ioExecutor.execute(() -> {
            DaemonClient.SendRawResult res = daemonClient.sendRawSms(token, messageRef, format, smsc, isRetry, pduCopy);
            try {
                if (res.accepted) {
                    Log.i(TAG, "slot " + slotId + " sendSms succeeded token=" + token
                            + " ref=" + res.messageRef + " sip=" + res.sipCode);
                    onSendSmsResultSuccess(token, res.messageRef);
                } else {
                    Log.w(TAG, "slot " + slotId + " sendSms failed token=" + token
                            + " sip=" + res.sipCode + " err=" + res.error);
                    onSendSmsResultError(token, messageRef, SEND_STATUS_ERROR, RESULT_ERROR_GENERIC_FAILURE, RESULT_NO_NETWORK_ERROR);
                }
            } catch (RuntimeException e) {
                Log.w(TAG, "slot " + slotId + " sendSms callback failed token=" + token + ": " + e.getMessage());
            }
        });
    }

    @Override
    public void acknowledgeSms(int token, int messageRef, int result) {
        Log.i(TAG, "slot " + slotId + " acknowledgeSms token=" + token + " ref=" + messageRef + " result=" + result);
        ioExecutor.execute(() -> daemonClient.sendAck(token, messageRef, result));
    }

    @Override
    public void acknowledgeSmsReport(int token, int messageRef, int result) {
        Log.i(TAG, "slot " + slotId + " acknowledgeSmsReport token=" + token + " ref=" + messageRef + " result=" + result);
        ioExecutor.execute(() -> daemonClient.sendAck(token, messageRef, result));
    }

    public void shutdown() {
        ioExecutor.shutdownNow();
    }
}
