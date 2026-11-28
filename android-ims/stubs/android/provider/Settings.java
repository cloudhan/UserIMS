// SPDX-License-Identifier: Apache-2.0
package android.provider;

import android.content.ContentResolver;

public final class Settings {
    public static final class Global {
        public static final String AIRPLANE_MODE_ON = "airplane_mode_on";

        public static int getInt(ContentResolver cr, String name, int def) {
            return def;
        }
    }
}
