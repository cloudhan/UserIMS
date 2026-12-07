// SPDX-License-Identifier: Apache-2.0
package android.content;

public class Intent {
    public static final String ACTION_LOCKED_BOOT_COMPLETED = "android.intent.action.LOCKED_BOOT_COMPLETED";
    public static final String ACTION_BOOT_COMPLETED = "android.intent.action.BOOT_COMPLETED";

    public Intent() {}

    public Intent(String action) {}

    public Intent setPackage(String packageName) {
        return this;
    }

    public String getAction() {
        return null;
    }
}
