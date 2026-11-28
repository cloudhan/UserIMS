# SPDX-License-Identifier: Apache-2.0
ui_print "- Installing UserIMS Native VoWiFi IMS (Single-Process)"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/system/system_ext/priv-app/UserIms/UserIms.apk" 0 0 0644
