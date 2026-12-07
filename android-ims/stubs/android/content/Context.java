// SPDX-License-Identifier: Apache-2.0
package android.content;

import android.content.res.Resources;
import java.util.concurrent.Executor;

public abstract class Context {
    public static final int MODE_PRIVATE = 0;
    public static final String ALARM_SERVICE = "alarm";
    public static final String CARRIER_CONFIG_SERVICE = "carrier_config";
    public static final String CLIPBOARD_SERVICE = "clipboard";
    public static final String CONNECTIVITY_SERVICE = "connectivity";
    public static final String POWER_SERVICE = "power";
    public static final String TELECOM_SERVICE = "telecom";
    public static final String TELEPHONY_SUBSCRIPTION_SERVICE = "telephony_subscription_service";
    public static final int RECEIVER_NOT_EXPORTED = 4;

    public abstract Object getSystemService(String name);
    public final <T> T getSystemService(Class<T> serviceClass) { return null; }
    public Executor getMainExecutor() { return null; }
    public int checkSelfPermission(String permission) { return 0; }
    public String getPackageName() { return null; }
    public Context getApplicationContext() { return this; }
    public Context createDeviceProtectedStorageContext() { return this; }
    public SharedPreferences getSharedPreferences(String name, int mode) { return null; }
    public ContentResolver getContentResolver() { return null; }
    public Resources getResources() { return new Resources(); }
    public void setTheme(int resid) {}
    public Intent registerReceiver(BroadcastReceiver receiver, IntentFilter filter, int flags) { return null; }
    public void unregisterReceiver(BroadcastReceiver receiver) {}
}
