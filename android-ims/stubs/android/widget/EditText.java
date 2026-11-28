// SPDX-License-Identifier: Apache-2.0
package android.widget;

import android.content.Context;

public class EditText extends TextView {
    public EditText(Context context) {
        super(context);
    }

    public void setHint(CharSequence hint) {}
    public void setHintTextColor(int color) {}
    public void setInputType(int type) {}
    public CharSequence getText() { return ""; }
    public void setSelection(int index) {}
}
