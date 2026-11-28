// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.content.Context;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Adaptive Light/Dark design tokens and lightweight view builders for StatusActivity.
 */
final class UiTheme {
    final boolean dark;
    final int bg;
    final int card;
    final int cardAlt;
    final int border;
    final int textPrimary;
    final int textSecondary;
    final int accent;
    final int accentSoft;
    final int success;
    final int successSoft;
    final int warning;
    final int warningSoft;
    final int danger;
    final int dangerSoft;
    final int muted;
    final int mutedSoft;
    final int onAccent;

    private UiTheme(boolean dark) {
        this.dark = dark;
        if (dark) {
            bg = Color.rgb(15, 20, 26);
            card = Color.rgb(24, 31, 40);
            cardAlt = Color.rgb(31, 40, 51);
            border = Color.rgb(45, 56, 70);
            textPrimary = Color.rgb(240, 244, 248);
            textSecondary = Color.rgb(148, 163, 184);
            accent = Color.rgb(59, 130, 246);
            accentSoft = Color.argb(46, 59, 130, 246);
            success = Color.rgb(52, 211, 153);
            successSoft = Color.argb(40, 16, 185, 129);
            warning = Color.rgb(251, 191, 36);
            warningSoft = Color.argb(40, 245, 158, 11);
            danger = Color.rgb(248, 113, 113);
            dangerSoft = Color.argb(40, 239, 68, 68);
            muted = Color.rgb(148, 163, 184);
            mutedSoft = Color.rgb(41, 51, 65);
            onAccent = Color.rgb(255, 255, 255);
        } else {
            bg = Color.rgb(243, 246, 250);
            card = Color.rgb(255, 255, 255);
            cardAlt = Color.rgb(248, 250, 252);
            border = Color.rgb(226, 232, 240);
            textPrimary = Color.rgb(15, 23, 42);
            textSecondary = Color.rgb(100, 116, 139);
            accent = Color.rgb(37, 99, 235);
            accentSoft = Color.argb(26, 37, 99, 235);
            success = Color.rgb(5, 150, 105);
            successSoft = Color.argb(26, 16, 185, 129);
            warning = Color.rgb(217, 119, 6);
            warningSoft = Color.argb(28, 245, 158, 11);
            danger = Color.rgb(220, 38, 38);
            dangerSoft = Color.argb(26, 239, 68, 68);
            muted = Color.rgb(100, 116, 139);
            mutedSoft = Color.rgb(226, 232, 240);
            onAccent = Color.rgb(255, 255, 255);
        }
    }

    static UiTheme of(Context context) {
        int night = context.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
        return new UiTheme(night == Configuration.UI_MODE_NIGHT_YES);
    }

    static int dp(Context context, int dp) {
        float density = context.getResources().getDisplayMetrics().density;
        if (density <= 0f) {
            density = 1f;
        }
        return Math.round(dp * density);
    }

    GradientDrawable roundedRect(int fillColor, int strokeColor, int radiusDp, int strokeDp, Context ctx) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.RECTANGLE);
        d.setColor(fillColor);
        d.setCornerRadius(dp(ctx, radiusDp));
        if (strokeDp > 0) {
            d.setStroke(Math.max(1, dp(ctx, strokeDp)), strokeColor);
        }
        return d;
    }

    GradientDrawable circle(int fillColor) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.OVAL);
        d.setColor(fillColor);
        return d;
    }

    LinearLayout cardContainer(Context ctx) {
        LinearLayout cardView = new LinearLayout(ctx);
        cardView.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(ctx, 16);
        cardView.setPadding(pad, pad, pad, pad);
        cardView.setBackground(roundedRect(card, border, 16, 1, ctx));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(ctx, 12);
        cardView.setLayoutParams(lp);
        return cardView;
    }

    TextView sectionTitle(Context ctx, String text) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextSize(13f);
        tv.setTextColor(textSecondary);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(ctx, 10);
        tv.setLayoutParams(lp);
        return tv;
    }

    TextView pill(Context ctx, String text, int bgColor, int fgColor) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextSize(11.5f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setTextColor(fgColor);
        tv.setGravity(Gravity.CENTER);
        tv.setPadding(dp(ctx, 10), dp(ctx, 4), dp(ctx, 10), dp(ctx, 4));
        tv.setBackground(roundedRect(bgColor, 0, 12, 0, ctx));
        return tv;
    }

    Button styledButton(Context ctx, String text, boolean primary) {
        Button btn = new Button(ctx);
        btn.setText(text);
        btn.setAllCaps(false);
        btn.setTextSize(13f);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setGravity(Gravity.CENTER);
        btn.setPadding(dp(ctx, 14), dp(ctx, 10), dp(ctx, 14), dp(ctx, 10));
        if (primary) {
            btn.setTextColor(onAccent);
            btn.setBackground(roundedRect(accent, 0, 12, 0, ctx));
        } else {
            btn.setTextColor(textPrimary);
            btn.setBackground(roundedRect(cardAlt, border, 12, 1, ctx));
        }
        return btn;
    }

    View divider(Context ctx) {
        View v = new View(ctx);
        v.setBackgroundColor(border);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.max(1, dp(ctx, 1)));
        lp.topMargin = dp(ctx, 8);
        lp.bottomMargin = dp(ctx, 8);
        v.setLayoutParams(lp);
        return v;
    }
}
