#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
MODDIR=${0%/*}

while [ "$(getprop sys.boot_completed)" != "1" ]; do
    sleep 2
done

# Give telephony services a brief moment after boot_completed to settle.
sleep 5

pm grant org.userims.ims android.permission.RECORD_AUDIO >/dev/null 2>&1 || true
pm grant org.userims.ims android.permission.READ_PHONE_STATE >/dev/null 2>&1 || true

# Legacy optional static slot override file (only used if explicitly created).
if [ -f "$MODDIR/slot.conf" ]; then
    SLOT=$(tr -d ' \r\n' < "$MODDIR/slot.conf" 2>/dev/null)
    if [ -n "$SLOT" ]; then
        for i in 1 2 3 4 5; do
            if cmd phone ims set-ims-service -s "$SLOT" -c -f 1 org.userims.ims >/dev/null 2>&1; then
                cmd phone ims enable -s "$SLOT" >/dev/null 2>&1 || true
                break
            fi
            sleep 5
        done
    fi
fi
