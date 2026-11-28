// SPDX-License-Identifier: Apache-2.0
package android.view;

public abstract class Window {
    public static final int FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS = 0x80000000;

    public void addFlags(int flags) {}
    public void setStatusBarColor(int color) {}
    public void setNavigationBarColor(int color) {}
    public View getDecorView() { return null; }
}
