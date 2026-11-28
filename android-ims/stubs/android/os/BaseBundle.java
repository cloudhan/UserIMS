// SPDX-License-Identifier: Apache-2.0
package android.os;

public class BaseBundle {
    public void putBoolean(String key, boolean value) {}
    public void putInt(String key, int value) {}
    public void putString(String key, String value) {}
    public void putIntArray(String key, int[] value) {}
    public boolean getBoolean(String key) { return false; }
    public int getInt(String key) { return 0; }
    public String getString(String key) { return null; }
}
