// SPDX-License-Identifier: Apache-2.0
package android.app;

public class AlarmManager {
    public static final int ELAPSED_REALTIME_WAKEUP = 2;

    public void setExactAndAllowWhileIdle(int type, long triggerAtMillis, PendingIntent operation) {}

    public void setAndAllowWhileIdle(int type, long triggerAtMillis, PendingIntent operation) {}

    public void cancel(PendingIntent operation) {}
}
