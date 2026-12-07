// SPDX-License-Identifier: Apache-2.0
package android.os;

public final class PowerManager {
    public static final int PARTIAL_WAKE_LOCK = 1;

    public boolean isInteractive() {
        return true;
    }

    public WakeLock newWakeLock(int levelAndFlags, String tag) {
        return new WakeLock();
    }

    public final class WakeLock {
        public void setReferenceCounted(boolean value) {}

        public void acquire(long timeout) {}

        public boolean isHeld() {
            return false;
        }

        public void release() {}
    }
}
