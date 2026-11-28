// SPDX-License-Identifier: Apache-2.0
package android.content;

public abstract class BroadcastReceiver {
    public static final class PendingResult {
        public final void finish() {}
    }

    public abstract void onReceive(Context context, Intent intent);

    public final PendingResult goAsync() {
        return new PendingResult();
    }
}
