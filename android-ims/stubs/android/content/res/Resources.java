// SPDX-License-Identifier: Apache-2.0
package android.content.res;

import android.util.DisplayMetrics;

public class Resources {
    public Configuration getConfiguration() {
        return new Configuration();
    }

    public DisplayMetrics getDisplayMetrics() {
        return new DisplayMetrics();
    }

    public int getIdentifier(String name, String defType, String defPackage) {
        return 0;
    }
}
