// SPDX-License-Identifier: Apache-2.0
package android.graphics;

public class Color {
    public static int argb(int alpha, int red, int green, int blue) {
        return (alpha << 24) | (red << 16) | (green << 8) | blue;
    }

    public static int rgb(int red, int green, int blue) {
        return 0xFF000000 | (red << 16) | (green << 8) | blue;
    }

    public static int parseColor(String colorString) {
        return 0;
    }
}
