# SPDX-License-Identifier: Apache-2.0
ui_print "- Installing UserIMS Native VoWiFi IMS (Single-Process)"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/system/system_ext/priv-app/UserIms/UserIms.apk" 0 0 0644

# Invalidate Android PackageCacher & ART caches so upgraded system_ext APKs
# (manifest, versionCode, adaptive icon) are re-parsed on the next boot.
ui_print "- Clearing stale UserIMS package and ART caches"
rm -rf \
    /data/system/package_cache/*/*UserIms* \
    /data/system/package_cache/*/*org.userims.ims* \
    /data/dalvik-cache/*/*UserIms* \
    /data/resource-cache/*UserIms* \
    2>/dev/null || true
