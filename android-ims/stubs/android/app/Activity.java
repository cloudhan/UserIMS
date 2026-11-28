// SPDX-License-Identifier: Apache-2.0
package android.app;

import android.content.Context;
import android.os.Bundle;
import android.view.View;
import android.view.Window;

public class Activity extends Context {
    protected void onCreate(Bundle savedInstanceState) {}
    protected void onResume() {}
    protected void onDestroy() {}
    public void setContentView(View view) {}
    public final void runOnUiThread(Runnable action) {}
    public void setTitle(CharSequence title) {}
    public final void requestPermissions(String[] permissions, int requestCode) {}
    public Window getWindow() { return null; }
    @Override public Object getSystemService(String name) { return null; }
}
