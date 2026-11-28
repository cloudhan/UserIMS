// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Direct-boot-safe configuration store backed by device-protected SharedPreferences.
 */
public final class UserImsPrefs {
    private static final String PREF_NAME = "userims_prefs";
    private static final String KEY_TARGET_SLOT = "target_slot";
    private static final String KEY_TARGET_ICCID = "target_iccid";
    private static final String KEY_VOWIFI_ENABLED = "vowifi_enabled";
    private static final String KEY_RADIO_SILENCE_ENABLED = "radio_silence_enabled";
    private static final String KEY_EPDG_OVERRIDE = "epdg_override";
    private static final String KEY_SOCKS5_PROXY = "socks5_proxy";
    private static final String KEY_SENSITIVE_REVEALED = "sensitive_revealed";

    private final SharedPreferences prefs;

    public UserImsPrefs(Context context) {
        Context app = context.getApplicationContext();
        Context base = app != null ? app : context;
        Context storageCtx = base;
        try {
            Context deCtx = base.createDeviceProtectedStorageContext();
            if (deCtx != null) {
                storageCtx = deCtx;
            }
        } catch (Throwable ignored) {
        }
        SharedPreferences sp = null;
        try {
            sp = storageCtx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        } catch (Throwable ignored) {
        }
        if (sp == null && storageCtx != base) {
            try {
                sp = base.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
            } catch (Throwable ignored) {
            }
        }
        this.prefs = sp;
    }

    public int getTargetSlot() {
        return prefs != null ? prefs.getInt(KEY_TARGET_SLOT, -1) : -1;
    }

    public void setTargetSlot(int slotId) {
        if (prefs != null) {
            prefs.edit().putInt(KEY_TARGET_SLOT, slotId).commit();
        }
    }

    public String getTargetIccid() {
        String v = prefs != null ? prefs.getString(KEY_TARGET_ICCID, "") : "";
        return v != null ? v.trim() : "";
    }

    public void setTargetIccid(String iccid) {
        if (prefs != null) {
            prefs.edit().putString(KEY_TARGET_ICCID, iccid != null ? iccid.trim() : "").commit();
        }
    }

    public boolean isVoWifiEnabled() {
        return prefs == null || prefs.getBoolean(KEY_VOWIFI_ENABLED, true);
    }

    public void setVoWifiEnabled(boolean enabled) {
        if (prefs != null) {
            prefs.edit().putBoolean(KEY_VOWIFI_ENABLED, enabled).commit();
        }
    }

    public boolean isRadioSilenceEnabled() {
        return prefs != null && prefs.getBoolean(KEY_RADIO_SILENCE_ENABLED, false);
    }

    public void setRadioSilenceEnabled(boolean enabled) {
        if (prefs != null) {
            prefs.edit().putBoolean(KEY_RADIO_SILENCE_ENABLED, enabled).commit();
        }
    }

    public String getEpdgOverride() {
        String v = prefs != null ? prefs.getString(KEY_EPDG_OVERRIDE, "") : "";
        return v != null ? v.trim() : "";
    }

    public void setEpdgOverride(String epdg) {
        if (prefs != null) {
            prefs.edit().putString(KEY_EPDG_OVERRIDE, epdg != null ? epdg.trim() : "").commit();
        }
    }

    public String getSocks5Proxy() {
        String v = prefs != null ? prefs.getString(KEY_SOCKS5_PROXY, "") : "";
        return v != null ? v.trim() : "";
    }

    public void setSocks5Proxy(String socks5) {
        if (prefs != null) {
            prefs.edit().putString(KEY_SOCKS5_PROXY, socks5 != null ? socks5.trim() : "").commit();
        }
    }

    public boolean isSensitiveRevealed() {
        return prefs != null && prefs.getBoolean(KEY_SENSITIVE_REVEALED, false);
    }

    public void setSensitiveRevealed(boolean revealed) {
        if (prefs != null) {
            prefs.edit().putBoolean(KEY_SENSITIVE_REVEALED, revealed).commit();
        }
    }
}
