// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * Re-applies persisted per-SIM CarrierConfig, per-SIM cellular radio silence,
 * and VoWiFi engine startup cleanly across direct-boot and normal boot.
 */
public final class BootReceiver extends BroadcastReceiver {
    private static final String TAG = "UserIms";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        String action = intent.getAction();
        if (!Intent.ACTION_LOCKED_BOOT_COMPLETED.equals(action)
                && !Intent.ACTION_BOOT_COMPLETED.equals(action)) {
            return;
        }

        final Context appCtx = context.getApplicationContext() != null
                ? context.getApplicationContext()
                : context;
        final PendingResult pending = goAsync();
        new Thread(() -> {
            try {
                DaemonClient dc = DaemonClient.getInstance();
                dc.start(appCtx);

                // Re-apply after SIM readiness settles (especially on LOCKED_BOOT_COMPLETED).
                for (int attempt = 0; attempt < 6; attempt++) {
                    int subId = dc.getTargetSubId();
                    if (subId > 0) {
                        dc.applyCarrierConfigSync(appCtx);
                        if (dc.isRadioSilenceEnabled()) {
                            dc.setTargetRadioSilence(appCtx, true);
                        }
                        break;
                    }
                    try {
                        Thread.sleep(2000L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                Log.i(TAG, "BootReceiver completed action=" + action);
            } catch (Throwable t) {
                Log.w(TAG, "BootReceiver error: " + t.getMessage());
            } finally {
                if (pending != null) {
                    pending.finish();
                }
            }
        }, "UserImsBootSync").start();
    }
}
