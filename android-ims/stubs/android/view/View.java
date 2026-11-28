// SPDX-License-Identifier: Apache-2.0
package android.view;

import android.content.Context;
import android.graphics.drawable.Drawable;

public class View {
    public static final int VISIBLE = 0;
    public static final int INVISIBLE = 4;
    public static final int GONE = 8;
    public static final int SYSTEM_UI_FLAG_LIGHT_STATUS_BAR = 0x00002000;
    public static final int SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR = 0x00000010;

    public interface OnClickListener {
        void onClick(View v);
    }

    public View(Context context) {}
    public void setPadding(int left, int top, int right, int bottom) {}
    public void setOnClickListener(OnClickListener l) {}
    public void setBackground(Drawable background) {}
    public void setBackgroundColor(int color) {}
    public void setVisibility(int visibility) {}
    public int getVisibility() { return VISIBLE; }
    public void setEnabled(boolean enabled) {}
    public void setAlpha(float alpha) {}
    public void setClickable(boolean clickable) {}
    public void setLayoutParams(ViewGroup.LayoutParams params) {}
    public ViewGroup.LayoutParams getLayoutParams() { return null; }
    public int getSystemUiVisibility() { return 0; }
    public void setSystemUiVisibility(int visibility) {}
}
