// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.content.Context;
import android.os.PersistableBundle;
import android.provider.Settings;
import android.telephony.CarrierConfigManager;
import android.util.Log;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.json.JSONObject;

/**
 * In-process Telephony and Telecom Binder bridge running inside UserIms
 * with privileged permissions and sysconfig hidden-API exemption. Supports
 * strict per-SIM slot isolation, unified CarrierConfig overrides, and
 * per-SIM cellular radio silence without enabling global Airplane Mode.
 */
public final class LocalSimBridge {
    private static final String TAG = "UserIms";
    private static final int APPTYPE_USIM = 2;
    private static final int APPTYPE_ISIM = 5;
    private static final int AUTHTYPE_EAP_AKA = 129;
    private static final int RADIO_POWER_OFF = 0;
    private static final int RADIO_POWER_ON = 1;
    private static final int RADIO_POWER_UNAVAILABLE = 2;
    private static final int RADIO_POWER_REASON_CARRIER = 2;
    private static final int FEATURE_MMTEL = 1;

    private static volatile boolean hiddenApiExempted = false;

    public static final class SimSlotInfo {
        public final int slotId;
        public final int subId;
        public final String simState;
        public final boolean loaded;
        public final String carrierName;
        public final String displayName;
        public final String msisdn;
        public final String mcc;
        public final String mnc;
        public final String countryIso;
        public final String iccid;
        public final String imsi;
        public final int radioPowerState;
        public final List<Integer> radioPowerOffReasons;
        public final boolean carrierRadioSilenced;
        public final String boundCarrierIms;
        public final String boundDeviceIms;
        public final boolean isTargetSlot;

        public SimSlotInfo(
                int slotId,
                int subId,
                String simState,
                boolean loaded,
                String carrierName,
                String displayName,
                String msisdn,
                String mcc,
                String mnc,
                String countryIso,
                String iccid,
                String imsi,
                int radioPowerState,
                List<Integer> radioPowerOffReasons,
                boolean carrierRadioSilenced,
                String boundCarrierIms,
                String boundDeviceIms,
                boolean isTargetSlot) {
            this.slotId = slotId;
            this.subId = subId;
            this.simState = safe(simState);
            this.loaded = loaded;
            this.carrierName = safe(carrierName);
            this.displayName = safe(displayName);
            this.msisdn = safe(msisdn);
            this.mcc = safe(mcc);
            this.mnc = safe(mnc);
            this.countryIso = safe(countryIso);
            this.iccid = safe(iccid);
            this.imsi = safe(imsi);
            this.radioPowerState = radioPowerState;
            this.radioPowerOffReasons = radioPowerOffReasons != null
                    ? Collections.unmodifiableList(new ArrayList<>(radioPowerOffReasons))
                    : Collections.emptyList();
            this.carrierRadioSilenced = carrierRadioSilenced;
            this.boundCarrierIms = safe(boundCarrierIms);
            this.boundDeviceIms = safe(boundDeviceIms);
            this.isTargetSlot = isTargetSlot;
        }
    }

    public static final class RadioSilenceResult {
        public final boolean ok;
        public final String method;
        public final String detail;
        public final int radioPowerState;
        public final boolean carrierSilenced;

        public RadioSilenceResult(
                boolean ok,
                String method,
                String detail,
                int radioPowerState,
                boolean carrierSilenced) {
            this.ok = ok;
            this.method = safe(method);
            this.detail = safe(detail);
            this.radioPowerState = radioPowerState;
            this.carrierSilenced = carrierSilenced;
        }
    }

    private static final class SubscriptionSelection {
        int subId = -1;
        int slotId = -1;
        Object subInfo;
    }

    private final Context appContext;
    private final String callingPackage;
    private final String callingFeatureId;
    private final Method sysPropGet;
    private final UserImsPrefs prefs;

    private final Object serviceLock = new Object();
    private final Object carrierConfigLock = new Object();
    private volatile Object isub;
    private volatile Object phoneSubInfo;
    private volatile Object telephony;
    private volatile Object isms;
    private volatile Object carrierConfig;
    private volatile Object telecom;

    private volatile int targetSlot = -1;
    private volatile int lastConfiguredSubId = -1;
    private volatile String lastSimCallManagerComponent = "";
    private volatile String lastSimCallManagerStatus = "not synced";

    public LocalSimBridge(Context context) {
        ensureHiddenApiExemptions();
        Context ctx = context.getApplicationContext();
        this.appContext = ctx != null ? ctx : context;
        this.prefs = new UserImsPrefs(this.appContext);
        this.targetSlot = prefs.getTargetSlot();
        String pkg = this.appContext.getPackageName();
        this.callingPackage = !isEmpty(pkg) ? pkg : "org.userims.ims";
        this.callingFeatureId = null;

        Method propMethod = null;
        try {
            Class<?> sysProps = Class.forName("android.os.SystemProperties");
            propMethod = sysProps.getMethod("get", String.class, String.class);
        } catch (Throwable t) {
            Log.w(TAG, "SystemProperties.get unavailable: " + t.getMessage());
        }
        this.sysPropGet = propMethod;

        refreshMissingServices();
        Log.i(TAG, "LocalSimBridge initialized pkg=" + callingPackage
                + " targetSlot=" + targetSlot
                + " isub=" + (isub != null)
                + " iphonesubinfo=" + (phoneSubInfo != null)
                + " phone=" + (telephony != null)
                + " isms=" + (isms != null)
                + " carrierConfig=" + (carrierConfig != null)
                + " telecom=" + (telecom != null));
    }

    public int getTargetSlot() {
        return targetSlot;
    }

    public void setTargetSlot(int slotId) {
        this.targetSlot = slotId;
        if (slotId >= 0) {
            prefs.setTargetSlot(slotId);
        }
    }

    public int getTargetSubId() {
        refreshMissingServices();
        SubscriptionSelection sel = resolveActiveSubscription(null);
        return sel.subId;
    }

    public String getCallingPackage() {
        return callingPackage;
    }

    public boolean isAirplaneModeOn() {
        return readAirplaneMode();
    }

    public String getLastSimCallManagerStatus() {
        return lastSimCallManagerStatus;
    }

    private static void ensureHiddenApiExemptions() {
        if (hiddenApiExempted) {
            return;
        }
        synchronized (LocalSimBridge.class) {
            if (hiddenApiExempted) {
                return;
            }
            try {
                Class<?> vmRuntimeClass = Class.forName("dalvik.system.VMRuntime");
                Object runtime = vmRuntimeClass.getMethod("getRuntime").invoke(null);
                vmRuntimeClass.getMethod("setHiddenApiExemptions", String[].class)
                        .invoke(runtime, (Object) new String[]{"L"});
                hiddenApiExempted = true;
            } catch (Throwable t) {
                Log.w(TAG, "setHiddenApiExemptions failed: " + t.getMessage());
            }
        }
    }

    private void refreshMissingServices() {
        synchronized (serviceLock) {
            if (isub == null) {
                isub = getServiceProxy("isub", "com.android.internal.telephony.ISub$Stub");
            }
            if (phoneSubInfo == null) {
                phoneSubInfo = getServiceProxy("iphonesubinfo", "com.android.internal.telephony.IPhoneSubInfo$Stub");
            }
            if (telephony == null) {
                telephony = getServiceProxy("phone", "com.android.internal.telephony.ITelephony$Stub");
            }
            if (isms == null) {
                isms = getServiceProxy("isms", "com.android.internal.telephony.ISms$Stub");
            }
            if (carrierConfig == null) {
                carrierConfig = getServiceProxy("carrier_config", "com.android.internal.telephony.ICarrierConfigLoader$Stub");
            }
            if (telecom == null) {
                telecom = getServiceProxy("telecom", "com.android.internal.telecom.ITelecomService$Stub");
            }
        }
    }

    private static Object getServiceProxy(String serviceName, String stubClassName) {
        try {
            Class<?> sm = Class.forName("android.os.ServiceManager");
            Object binder = sm.getMethod("getService", String.class).invoke(null, serviceName);
            if (binder == null) {
                Log.w(TAG, "LocalSimBridge binder null for " + serviceName);
                return null;
            }
            Class<?> ibinder = Class.forName("android.os.IBinder");
            Class<?> stub = Class.forName(stubClassName);
            return stub.getMethod("asInterface", ibinder).invoke(null, binder);
        } catch (Throwable t) {
            Log.w(TAG, "LocalSimBridge service " + serviceName + " load failed: " + unwrapError(t));
            return null;
        }
    }

    public String handleCall(String path, String body) {
        try {
            refreshMissingServices();
            if ("/identity".equals(path)) {
                return toJson(handleIdentity());
            }
            if ("/aka".equals(path)) {
                return toJson(handleAka(body));
            }
            if ("/radio".equals(path)) {
                return toJson(handleRadio(body));
            }
            if ("/telecom/sim-call-manager".equals(path)) {
                Map<String, Object> res = handleSimCallManager(body);
                if ("ok".equals(res.get("status"))) {
                    lastSimCallManagerStatus = Boolean.TRUE.equals(res.get("unregistered"))
                            ? "unregistered"
                            : "available=" + res.get("available") + " subId=" + res.get("subId");
                } else {
                    lastSimCallManagerStatus = "error: " + res.get("error");
                }
                return toJson(res);
            }
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("status", "error");
            err.put("error", "unknown bridge path: " + path);
            return toJson(err);
        } catch (Throwable t) {
            String msg = unwrapError(t);
            if ("/telecom/sim-call-manager".equals(path)) {
                lastSimCallManagerStatus = "error: " + msg;
            }
            Log.w(TAG, "LocalSimBridge " + path + " error: " + msg);
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("status", "error");
            err.put("error", msg);
            return toJson(err);
        }
    }

    private String getSysProp(String key) {
        if (sysPropGet == null) {
            return "";
        }
        try {
            Object v = sysPropGet.invoke(null, key, "");
            return v != null ? v.toString().trim() : "";
        } catch (Throwable t) {
            return "";
        }
    }

    private static String pickSlotProp(String raw, int slotId) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String[] parts = raw.split(",", -1);
        if (slotId >= 0 && slotId < parts.length) {
            return parts[slotId].trim();
        }
        return "";
    }

    private static boolean isSimLoadedState(String simState) {
        if (simState == null) {
            return false;
        }
        String s = simState.trim();
        return "LOADED".equalsIgnoreCase(s) || "READY".equalsIgnoreCase(s);
    }

    private List<?> queryActiveSubInfoList(Map<String, String> diagErrors) {
        Object subSvc = isub;
        Object subInfoList = tryInvoke(subSvc, new String[]{"getActiveSubscriptionInfoList"}, diagErrors,
                new Object[]{callingPackage, callingFeatureId, Boolean.FALSE},
                new Object[]{callingPackage, callingFeatureId},
                new Object[]{callingPackage, Boolean.FALSE},
                new Object[]{callingPackage},
                new Object[]{});
        if (subInfoList instanceof List<?>) {
            return (List<?>) subInfoList;
        }
        return Collections.emptyList();
    }

    private SubscriptionSelection resolveSubscriptionForSlot(int slotId, Map<String, String> diagErrors) {
        SubscriptionSelection sel = new SubscriptionSelection();
        sel.slotId = slotId;
        if (slotId < 0) {
            return sel;
        }
        List<?> list = queryActiveSubInfoList(diagErrors);
        for (Object info : list) {
            int s = callIntNoArg(info, "getSimSlotIndex", -1);
            if (s == slotId) {
                sel.subInfo = info;
                sel.subId = callIntNoArg(info, "getSubscriptionId", -1);
                return sel;
            }
        }
        String slotSimState = pickSlotProp(getSysProp("gsm.sim.state"), slotId);
        if (isSimLoadedState(slotSimState) && isub != null) {
            Object subIds = tryInvokeExact(isub, "getSubId", slotId);
            if (subIds instanceof int[] && ((int[]) subIds).length > 0 && ((int[]) subIds)[0] > 0) {
                sel.subId = ((int[]) subIds)[0];
                sel.subInfo = tryInvoke(isub, new String[]{"getActiveSubscriptionInfo"}, null,
                        new Object[]{sel.subId, callingPackage, callingFeatureId},
                        new Object[]{sel.subId, callingPackage},
                        new Object[]{sel.subId});
            }
        }
        return sel;
    }

    private SubscriptionSelection resolveActiveSubscription(Map<String, String> diagErrors) {
        int pinnedSlot = this.targetSlot;
        if (pinnedSlot >= 0) {
            return resolveSubscriptionForSlot(pinnedSlot, diagErrors);
        }

        // First-boot / unset target slot: prefer an active slot already bound to UserIMS
        // (via CarrierConfig or package override), otherwise select the first loaded SIM slot
        // and persist it so we never drift onto a different SIM later.
        SubscriptionSelection sel = new SubscriptionSelection();
        List<?> list = queryActiveSubInfoList(diagErrors);
        Object chosen = null;
        for (Object info : list) {
            int s = callIntNoArg(info, "getSimSlotIndex", -1);
            if (s >= 0 && callingPackage.equals(queryBoundImsPackage(s, true))) {
                chosen = info;
                break;
            }
        }
        if (chosen == null && !list.isEmpty()) {
            chosen = list.get(0);
        }
        if (chosen != null) {
            sel.subInfo = chosen;
            sel.subId = callIntNoArg(chosen, "getSubscriptionId", -1);
            sel.slotId = callIntNoArg(chosen, "getSimSlotIndex", -1);
            if (sel.slotId >= 0) {
                setTargetSlot(sel.slotId);
            }
            return sel;
        }

        String simStateRaw = getSysProp("gsm.sim.state");
        String[] parts = simStateRaw.split(",", -1);
        for (int i = 0; i < parts.length; i++) {
            if (isSimLoadedState(parts[i])) {
                SubscriptionSelection fallback = resolveSubscriptionForSlot(i, diagErrors);
                if (fallback.subId > 0) {
                    setTargetSlot(i);
                }
                return fallback;
            }
        }
        return sel;
    }

    public List<SimSlotInfo> listSimSlots() {
        refreshMissingServices();
        int activeTarget = getTargetSlot();
        int slotCount = 2;
        if (telephony != null) {
            Object countObj = tryInvokeExact(telephony, "getActiveModemCount");
            if (countObj instanceof Integer && ((Integer) countObj) > slotCount) {
                slotCount = Math.min((Integer) countObj, 4);
            }
        }

        List<?> activeSubs = queryActiveSubInfoList(null);
        String simStateRaw = getSysProp("gsm.sim.state");
        String plmnRaw = getSysProp("gsm.sim.operator.numeric");
        String spnRaw = getSysProp("gsm.sim.operator.alpha");
        String isoRaw = getSysProp("gsm.sim.operator.iso-country");

        List<SimSlotInfo> result = new ArrayList<>(slotCount);
        for (int slotId = 0; slotId < slotCount; slotId++) {
            Object matchedInfo = null;
            for (Object info : activeSubs) {
                if (callIntNoArg(info, "getSimSlotIndex", -1) == slotId) {
                    matchedInfo = info;
                    break;
                }
            }

            int subId = matchedInfo != null ? callIntNoArg(matchedInfo, "getSubscriptionId", -1) : -1;
            String simState = pickSlotProp(simStateRaw, slotId);
            boolean loaded = isSimLoadedState(simState) || subId > 0;
            if (subId <= 0 && loaded && isub != null) {
                Object subIds = tryInvokeExact(isub, "getSubId", slotId);
                if (subIds instanceof int[] && ((int[]) subIds).length > 0) {
                    subId = ((int[]) subIds)[0];
                }
            }
            if (isEmpty(simState)) {
                simState = subId > 0 ? "LOADED" : "ABSENT";
            }

            String displayName = "";
            String carrierName = "";
            String msisdn = "";
            String mcc = "";
            String mnc = "";
            String countryIso = pickSlotProp(isoRaw, slotId);
            String iccid = "";
            String imsi = "";

            if (matchedInfo != null) {
                Object dn = tryInvokeExact(matchedInfo, "getDisplayName");
                if (dn != null) {
                    displayName = dn.toString().trim();
                }
                Object cn = tryInvokeExact(matchedInfo, "getCarrierName");
                if (cn != null) {
                    carrierName = cn.toString().trim();
                }
                msisdn = callStringNoArg(matchedInfo, "getNumber");
                iccid = callStringNoArg(matchedInfo, "getIccId");
                mcc = callStringNoArg(matchedInfo, "getMccString");
                mnc = callStringNoArg(matchedInfo, "getMncString");
                if (isEmpty(countryIso)) {
                    countryIso = callStringNoArg(matchedInfo, "getCountryIso");
                }
            }

            if (isEmpty(carrierName)) {
                carrierName = pickSlotProp(spnRaw, slotId);
            }
            if (subId > 0 && phoneSubInfo != null) {
                if (isEmpty(imsi)) {
                    imsi = callSubscriberString(phoneSubInfo,
                            new String[]{"getSubscriberIdForSubscriber"}, subId, null);
                }
                if (isEmpty(iccid)) {
                    iccid = callSubscriberString(phoneSubInfo,
                            new String[]{"getIccSerialNumberForSubscriber"}, subId, null);
                }
                if (isEmpty(msisdn)) {
                    msisdn = callSubscriberString(phoneSubInfo,
                            new String[]{"getLine1NumberForSubscriber", "getMsisdnForSubscriber"}, subId, null);
                }
            }
            if ((isEmpty(mcc) || isEmpty(mnc))) {
                String plmn = pickSlotProp(plmnRaw, slotId);
                if (plmn.length() >= 5) {
                    mcc = plmn.substring(0, 3);
                    mnc = plmn.substring(3);
                }
            }

            int radioState = queryRadioPowerState(slotId);
            List<Integer> offReasons = subId > 0 ? queryRadioPowerOffReasons(subId) : Collections.emptyList();
            boolean carrierSilenced = offReasons.contains(RADIO_POWER_REASON_CARRIER);
            String boundCarrierIms = queryBoundImsPackage(slotId, true);
            String boundDeviceIms = queryBoundImsPackage(slotId, false);

            result.add(new SimSlotInfo(
                    slotId,
                    subId,
                    simState,
                    loaded,
                    carrierName,
                    displayName,
                    msisdn,
                    mcc,
                    mnc,
                    countryIso.toUpperCase(Locale.ROOT),
                    iccid,
                    imsi,
                    radioState,
                    offReasons,
                    carrierSilenced,
                    boundCarrierIms,
                    boundDeviceIms,
                    slotId == activeTarget));
        }
        return result;
    }

    public int queryRadioPowerState(int slotId) {
        Object tel = telephony;
        if (tel == null || slotId < 0) {
            return RADIO_POWER_UNAVAILABLE;
        }
        Object v = tryInvoke(tel, new String[]{"getRadioPowerState"}, null,
                new Object[]{slotId, callingPackage, callingFeatureId},
                new Object[]{slotId, callingPackage},
                new Object[]{slotId});
        if (v instanceof Integer) {
            return (Integer) v;
        }
        return RADIO_POWER_UNAVAILABLE;
    }

    public List<Integer> queryRadioPowerOffReasons(int subId) {
        Object tel = telephony;
        if (tel == null || subId <= 0) {
            return Collections.emptyList();
        }
        Object v = tryInvoke(tel, new String[]{"getRadioPowerOffReasons"}, null,
                new Object[]{subId, callingPackage, callingFeatureId},
                new Object[]{subId, callingPackage},
                new Object[]{subId});
        if (v instanceof List<?>) {
            List<Integer> out = new ArrayList<>();
            for (Object item : (List<?>) v) {
                if (item instanceof Integer) {
                    out.add((Integer) item);
                }
            }
            return out;
        }
        return Collections.emptyList();
    }

    public String queryBoundImsPackage(int slotId, boolean carrierConfigService) {
        Object tel = telephony;
        if (tel == null || slotId < 0) {
            return "";
        }
        Object v = tryInvoke(tel, new String[]{"getBoundImsServicePackage"}, null,
                new Object[]{slotId, Boolean.valueOf(carrierConfigService), FEATURE_MMTEL});
        return v != null ? v.toString().trim() : "";
    }

    public RadioSilenceResult setSlotRadioSilence(int slotId, boolean silence) {
        refreshMissingServices();
        Object tel = telephony;
        if (tel == null) {
            return new RadioSilenceResult(false, "none", "ITelephony service unavailable",
                    RADIO_POWER_UNAVAILABLE, false);
        }
        SubscriptionSelection sel = resolveSubscriptionForSlot(slotId, null);
        if (sel.subId <= 0) {
            return new RadioSilenceResult(false, "none", "slot " + slotId + " has no active subscription",
                    queryRadioPowerState(slotId), false);
        }

        boolean invoked = false;
        String methodUsed = "";
        String errMsg = "";

        Method carrierAction = findMatchingMethod(tel.getClass(), "carrierActionSetRadioEnabled",
                new Object[]{sel.subId, Boolean.valueOf(!silence)});
        if (carrierAction != null) {
            try {
                carrierAction.invoke(tel, sel.subId, !silence);
                invoked = true;
                methodUsed = "carrierActionSetRadioEnabled";
            } catch (Throwable t) {
                errMsg = unwrapError(t);
            }
        }

        if (!invoked) {
            Method setRadioSub = findMatchingMethod(tel.getClass(), "setRadioForSubscriber",
                    new Object[]{sel.subId, Boolean.valueOf(!silence)});
            if (setRadioSub != null) {
                try {
                    Object res = setRadioSub.invoke(tel, sel.subId, !silence);
                    invoked = !(res instanceof Boolean) || Boolean.TRUE.equals(res);
                    methodUsed = "setRadioForSubscriber";
                } catch (Throwable t) {
                    errMsg = unwrapError(t);
                }
            }
        }

        if (!invoked) {
            String reason = !isEmpty(errMsg) ? errMsg : "no per-SIM radio control method found";
            int rps = queryRadioPowerState(slotId);
            List<Integer> reasons = queryRadioPowerOffReasons(sel.subId);
            return new RadioSilenceResult(false, methodUsed, reason, rps,
                    reasons.contains(RADIO_POWER_REASON_CARRIER));
        }

        sleepQuiet(250L);
        int rps = queryRadioPowerState(slotId);
        List<Integer> reasons = queryRadioPowerOffReasons(sel.subId);
        boolean silencedNow = reasons.contains(RADIO_POWER_REASON_CARRIER) || rps == RADIO_POWER_OFF;
        String detail = "slot=" + slotId + " subId=" + sel.subId
                + " radioState=" + rps + " offReasons=" + reasons;
        Log.i(TAG, "setSlotRadioSilence(" + silence + ") via " + methodUsed + ": " + detail);
        return new RadioSilenceResult(true, methodUsed, detail, rps, silencedNow);
    }

    public boolean enableImsForSlot(int slotId) {
        refreshMissingServices();
        Object tel = telephony;
        if (tel == null || slotId < 0) {
            return false;
        }
        try {
            Method m = findMatchingMethod(tel.getClass(), "enableIms", new Object[]{slotId});
            if (m != null) {
                m.invoke(tel, slotId);
                return true;
            }
        } catch (Throwable t) {
            Log.w(TAG, "enableIms(" + slotId + ") failed: " + unwrapError(t));
        }
        return false;
    }

    public String applyUnifiedCarrierConfig(int subId, int slotId, String simCallManagerFlattened) {
        refreshMissingServices();
        if (subId <= 0) {
            return "no active subscription for slot " + slotId;
        }
        synchronized (carrierConfigLock) {
            Object cc = carrierConfig;
            if (cc == null) {
                return "ICarrierConfigLoader unavailable";
            }
            try {
                PersistableBundle bundle = new PersistableBundle();
                bundle.putBoolean(CarrierConfigManager.KEY_CARRIER_WFC_IMS_AVAILABLE_BOOL, true);
                bundle.putBoolean(CarrierConfigManager.KEY_CARRIER_DEFAULT_WFC_IMS_ENABLED_BOOL, true);
                bundle.putInt(CarrierConfigManager.KEY_CARRIER_DEFAULT_WFC_IMS_MODE_INT, 1);
                bundle.putBoolean(CarrierConfigManager.KEY_CARRIER_DEFAULT_WFC_IMS_ROAMING_ENABLED_BOOL, true);
                bundle.putBoolean(CarrierConfigManager.KEY_CARRIER_WFC_SUPPORTS_WIFI_ONLY_BOOL, true);
                bundle.putString(CarrierConfigManager.KEY_CONFIG_IMS_MMTEL_PACKAGE_OVERRIDE_STRING, callingPackage);
                bundle.putBoolean(CarrierConfigManager.ImsSms.KEY_SMS_OVER_IMS_SUPPORTED_BOOL, true);
                bundle.putInt(CarrierConfigManager.ImsSms.KEY_SMS_OVER_IMS_FORMAT_INT,
                        CarrierConfigManager.ImsSms.SMS_FORMAT_3GPP);
                bundle.putIntArray(CarrierConfigManager.ImsSms.KEY_SMS_OVER_IMS_SUPPORTED_RATS_INT_ARRAY,
                        new int[]{3, 5});

                String manager = simCallManagerFlattened;
                if (manager == null) {
                    manager = (subId == lastConfiguredSubId) ? lastSimCallManagerComponent : "";
                } else {
                    lastSimCallManagerComponent = manager;
                }
                if (!isEmpty(manager)) {
                    bundle.putString("default_sim_call_manager_string", manager);
                }
                lastConfiguredSubId = subId;

                invokeOverrideConfig(cc, subId, bundle, true);
                if (slotId >= 0) {
                    enableImsForSlot(slotId);
                }
                Log.i(TAG, "Applied unified CarrierConfig override subId=" + subId
                        + " slot=" + slotId + " simCallManager=" + (!isEmpty(manager)));
                return "";
            } catch (Throwable t) {
                String msg = unwrapError(t);
                Log.w(TAG, "applyUnifiedCarrierConfig failed subId=" + subId + ": " + msg);
                return msg;
            }
        }
    }

    public String applyCarrierConfigForTargetSlot() {
        refreshMissingServices();
        SubscriptionSelection sel = resolveActiveSubscription(null);
        if (sel.subId <= 0) {
            return "Target SIM slot " + targetSlot + " is empty or not loaded";
        }
        return applyUnifiedCarrierConfig(sel.subId, sel.slotId, null);
    }

    public void clearCarrierConfig(int subId) {
        if (subId <= 0) {
            return;
        }
        refreshMissingServices();
        synchronized (carrierConfigLock) {
            Object cc = carrierConfig;
            if (cc == null) {
                return;
            }
            try {
                invokeOverrideConfig(cc, subId, null, true);
                if (subId == lastConfiguredSubId) {
                    lastConfiguredSubId = -1;
                    lastSimCallManagerComponent = "";
                }
                Log.i(TAG, "Cleared CarrierConfig override subId=" + subId);
            } catch (Throwable t) {
                Log.w(TAG, "clearCarrierConfig failed subId=" + subId + ": " + unwrapError(t));
            }
        }
    }

    private void invokeOverrideConfig(Object cc, int subId, PersistableBundle bundle, boolean persistent)
            throws Exception {
        Method m3 = findOverrideConfigMethod(cc, PersistableBundle.class);
        if (m3 != null) {
            m3.invoke(cc, subId, bundle, persistent);
            return;
        }
        Method m2 = cc.getClass().getMethod("overrideConfig", int.class, PersistableBundle.class);
        m2.setAccessible(true);
        m2.invoke(cc, subId, bundle);
    }

    private Map<String, Object> handleIdentity() {
        Map<String, String> diagErrors = new LinkedHashMap<>();
        SubscriptionSelection sel = resolveActiveSubscription(diagErrors);
        int subId = sel.subId;
        int slotId = sel.slotId;

        if (subId <= 0 || slotId < 0) {
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("status", "error");
            err.put("slotId", slotId);
            err.put("error", "SIM slot " + (slotId >= 0 ? slotId : targetSlot) + " is empty or not loaded");
            return err;
        }

        Object psi = phoneSubInfo;
        Object tel = telephony;
        Object subSvc = isub;
        Object smsSvc = isms;

        String simStateRaw = getSysProp("gsm.sim.state");
        String simState = pickSlotProp(simStateRaw, slotId);

        String imsi = callSubscriberString(psi,
                new String[]{"getSubscriberIdForSubscriber"},
                subId, diagErrors);
        String iccid = callSubscriberString(psi,
                new String[]{"getIccSerialNumberForSubscriber"},
                subId, diagErrors);
        if (isEmpty(iccid) && sel.subInfo != null) {
            iccid = callStringNoArg(sel.subInfo, "getIccId");
        }

        String msisdn = callSubscriberString(psi,
                new String[]{"getLine1NumberForSubscriber", "getMsisdnForSubscriber"},
                subId, diagErrors);
        if (isEmpty(msisdn) && subSvc != null) {
            Object p = tryInvoke(subSvc, new String[]{"getPhoneNumber"}, null,
                    new Object[]{subId, 1, callingPackage, callingFeatureId},
                    new Object[]{subId, 2, callingPackage, callingFeatureId},
                    new Object[]{subId, callingPackage, callingFeatureId});
            if (p != null && !p.toString().isEmpty()) {
                msisdn = p.toString();
            }
        }
        if (isEmpty(msisdn) && sel.subInfo != null) {
            msisdn = callStringNoArg(sel.subInfo, "getNumber");
        }

        String imei = callSlotString(psi,
                new String[]{"getImeiForSlot", "getDeviceIdForPhone", "getDeviceId"},
                slotId, diagErrors);
        if (isEmpty(imei)) {
            imei = callSlotString(tel,
                    new String[]{"getImeiForSlot", "getDeviceId"},
                    slotId, diagErrors);
        }
        if (isEmpty(imei) && slotId != 0) {
            imei = callSlotString(psi,
                    new String[]{"getImeiForSlot", "getDeviceIdForPhone"},
                    0, diagErrors);
        }

        String gid1 = callSubscriberString(psi,
                new String[]{"getGroupIdLevel1ForSubscriber"},
                subId, diagErrors);

        String isimImpi = callSimpleSubString(psi, "getIsimImpi", subId, diagErrors);
        String isimDomain = callSimpleSubString(psi, "getIsimDomain", subId, diagErrors);
        List<String> isimImpu = new ArrayList<>();
        Object impuObj = tryInvoke(psi, new String[]{"getIsimImpu"}, diagErrors,
                new Object[]{subId}, new Object[]{subId, callingPackage, callingFeatureId});
        if (impuObj instanceof String[]) {
            for (String u : (String[]) impuObj) {
                if (u != null && !u.trim().isEmpty()) {
                    isimImpu.add(u.trim());
                }
            }
        }

        String smsc = "";
        if (smsSvc != null) {
            Object smscObj = tryInvoke(smsSvc, new String[]{"getSmscAddressFromIccEfForSubscriber"}, diagErrors,
                    new Object[]{subId, callingPackage},
                    new Object[]{subId, callingPackage, callingFeatureId},
                    new Object[]{subId});
            if (smscObj != null) {
                smsc = normalizeSmsc(smscObj.toString());
            }
        }

        String plmn = pickSlotProp(getSysProp("gsm.sim.operator.numeric"), slotId);
        String spn = pickSlotProp(getSysProp("gsm.sim.operator.alpha"), slotId);
        String countryIso = pickSlotProp(getSysProp("gsm.sim.operator.iso-country"), slotId);

        String mcc = "";
        String mnc = "";
        if (sel.subInfo != null) {
            String subMcc = callStringNoArg(sel.subInfo, "getMccString");
            String subMnc = callStringNoArg(sel.subInfo, "getMncString");
            if (!isEmpty(subMcc)) {
                mcc = subMcc;
            }
            if (!isEmpty(subMnc)) {
                mnc = subMnc;
            }
            if (isEmpty(countryIso)) {
                countryIso = callStringNoArg(sel.subInfo, "getCountryIso");
            }
            if (isEmpty(spn)) {
                Object cs = tryInvokeExact(sel.subInfo, "getCarrierName");
                if (cs != null) {
                    spn = cs.toString().trim();
                }
            }
        }
        if ((isEmpty(mcc) || isEmpty(mnc)) && plmn.length() >= 5) {
            mcc = plmn.substring(0, 3);
            mnc = plmn.substring(3);
        }

        String gid2 = "";
        if (tel != null) {
            Object spnObj = tryInvoke(tel, new String[]{"getSimOperatorNameForPhone"}, null,
                    new Object[]{slotId});
            if (isEmpty(spn) && spnObj != null) {
                spn = spnObj.toString().trim();
            }
        }

        if (!isEmpty(iccid)) {
            prefs.setTargetIccid(iccid);
        }

        boolean airplaneMode = readAirplaneMode();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "ok");
        out.put("subId", subId);
        out.put("slotId", slotId);
        out.put("simState", simState);
        out.put("iccid", safe(iccid));
        out.put("imsi", safe(imsi));
        out.put("msisdn", safe(msisdn));
        out.put("imei", safe(imei));
        out.put("mcc", safe(mcc));
        out.put("mnc", safe(mnc));
        out.put("countryIso", safe(countryIso).toUpperCase(Locale.ROOT));
        out.put("spn", safe(spn));
        out.put("gid1", safe(gid1));
        out.put("gid2", safe(gid2));
        out.put("smsc", safe(smsc));
        out.put("isimImpi", safe(isimImpi));
        out.put("isimDomain", safe(isimDomain));
        out.put("isimImpu", isimImpu);
        out.put("airplaneMode", airplaneMode);
        if (!diagErrors.isEmpty()) {
            out.put("warnings", diagErrors);
        }
        return out;
    }

    private Map<String, Object> handleAka(String body) {
        JSONObject req = parseJsonObj(body);
        String randHex = req.optString("rand", "").replaceAll("\\s+", "");
        String autnHex = req.optString("autn", "").replaceAll("\\s+", "");
        String appPref = req.optString("app", "").trim().toLowerCase(Locale.ROOT);

        byte[] rand = decodeHex(randHex);
        byte[] autn = decodeHex(autnHex);
        if (rand == null || rand.length != 16) {
            return akaError("rand must be 16 bytes (32 hex chars)", "");
        }
        if (autn == null || autn.length != 16) {
            return akaError("autn must be 16 bytes (32 hex chars)", "");
        }
        Object psi = phoneSubInfo;
        Object tel = telephony;
        if (psi == null && tel == null) {
            return akaError("IPhoneSubInfo and ITelephony services are unavailable", "");
        }

        Map<String, String> diag = new LinkedHashMap<>();
        SubscriptionSelection sel = resolveActiveSubscription(diag);
        int subId = sel.subId;
        if (subId <= 0) {
            return akaError("target SIM slot " + targetSlot + " has no active subscription", "");
        }

        byte[] challenge = new byte[34];
        challenge[0] = 0x10;
        System.arraycopy(rand, 0, challenge, 1, 16);
        challenge[17] = 0x10;
        System.arraycopy(autn, 0, challenge, 18, 16);
        String challengeB64 = Base64.getEncoder().encodeToString(challenge);

        int[] appsToTry;
        if ("isim_strict".equals(appPref)) {
            appsToTry = new int[]{APPTYPE_ISIM};
        } else if ("isim".equals(appPref)) {
            appsToTry = new int[]{APPTYPE_ISIM, APPTYPE_USIM};
        } else {
            appsToTry = new int[]{APPTYPE_USIM, APPTYPE_ISIM};
        }

        List<String> errors = new ArrayList<>();
        for (int appType : appsToTry) {
            String appLabel = (appType == APPTYPE_ISIM) ? "isim" : "usim";
            Map<String, String> callErr = new LinkedHashMap<>();
            Object respObj = null;
            if (psi != null) {
                respObj = tryInvoke(psi, new String[]{"getIccSimChallengeResponse", "getIccAuthentication"}, callErr,
                        new Object[]{subId, appType, AUTHTYPE_EAP_AKA, challengeB64, callingPackage, callingFeatureId},
                        new Object[]{subId, appType, AUTHTYPE_EAP_AKA, challengeB64, callingPackage},
                        new Object[]{subId, appType, AUTHTYPE_EAP_AKA, challengeB64});
            }
            if (respObj == null && (psi == null || callErr.containsKey("_unmatched")) && tel != null) {
                callErr.clear();
                respObj = tryInvoke(tel, new String[]{"getIccAuthentication"}, callErr,
                        new Object[]{subId, callingPackage, appType, AUTHTYPE_EAP_AKA, challengeB64},
                        new Object[]{subId, callingPackage, callingFeatureId, appType, AUTHTYPE_EAP_AKA, challengeB64},
                        new Object[]{callingPackage, callingFeatureId, subId, appType, AUTHTYPE_EAP_AKA, challengeB64},
                        new Object[]{callingPackage, subId, appType, AUTHTYPE_EAP_AKA, challengeB64},
                        new Object[]{subId, appType, AUTHTYPE_EAP_AKA, challengeB64},
                        new Object[]{subId, appType, AUTHTYPE_EAP_AKA, challengeB64, callingPackage});
            }
            if (respObj == null) {
                if (!callErr.isEmpty()) {
                    errors.add(appLabel + ": " + callErr.values().iterator().next());
                } else {
                    errors.add(appLabel + ": null response (UICC rejected challenge or app unavailable)");
                }
                continue;
            }
            String respB64 = respObj.toString().trim();
            if (respB64.isEmpty()) {
                errors.add(appLabel + ": empty response from getIccAuthentication");
                continue;
            }
            byte[] raw;
            try {
                raw = Base64.getDecoder().decode(respB64);
            } catch (IllegalArgumentException e) {
                return akaError("invalid base64 response from SIM: " + e.getMessage(), "");
            }
            String rawHex = encodeHex(raw);
            if (raw.length == 0) {
                errors.add(appLabel + ": empty decoded AKA response");
                continue;
            }
            int tag = raw[0] & 0xFF;
            if (tag == 0xDB) {
                return parseSuccessResponse(appLabel, raw, rawHex);
            }
            if (tag == 0xDC) {
                if (raw.length < 2) {
                    return akaError("truncated 0xDC sync failure response", rawHex);
                }
                int autsLen = raw[1] & 0xFF;
                if (2 + autsLen > raw.length) {
                    return akaError("invalid AUTS length in 0xDC response", rawHex);
                }
                byte[] auts = Arrays.copyOfRange(raw, 2, 2 + autsLen);
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("status", "sync_failure");
                out.put("appUsed", appLabel);
                out.put("subId", subId);
                out.put("auts", encodeHex(auts));
                out.put("rawHex", rawHex);
                return out;
            }
            return akaError("unexpected AKA response tag 0x" + Integer.toHexString(tag), rawHex);
        }

        return akaError(String.join("; ", errors), "");
    }

    private static Map<String, Object> parseSuccessResponse(String appLabel, byte[] raw, String rawHex) {
        int off = 1;
        if (off >= raw.length) {
            return akaError("truncated RES length in 0xDB response", rawHex);
        }
        int resLen = raw[off++] & 0xFF;
        if (off + resLen > raw.length) {
            return akaError("truncated RES bytes in 0xDB response", rawHex);
        }
        byte[] res = Arrays.copyOfRange(raw, off, off + resLen);
        off += resLen;

        if (off >= raw.length) {
            return akaError("truncated CK length in 0xDB response", rawHex);
        }
        int ckLen = raw[off++] & 0xFF;
        if (off + ckLen > raw.length) {
            return akaError("truncated CK bytes in 0xDB response", rawHex);
        }
        byte[] ck = Arrays.copyOfRange(raw, off, off + ckLen);
        off += ckLen;

        if (off >= raw.length) {
            return akaError("truncated IK length in 0xDB response", rawHex);
        }
        int ikLen = raw[off++] & 0xFF;
        if (off + ikLen > raw.length) {
            return akaError("truncated IK bytes in 0xDB response", rawHex);
        }
        byte[] ik = Arrays.copyOfRange(raw, off, off + ikLen);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "ok");
        out.put("appUsed", appLabel);
        out.put("res", encodeHex(res));
        out.put("ck", encodeHex(ck));
        out.put("ik", encodeHex(ik));
        out.put("rawHex", rawHex);
        return out;
    }

    private static Map<String, Object> akaError(String msg, String rawHex) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "error");
        out.put("error", msg);
        if (!rawHex.isEmpty()) {
            out.put("rawHex", rawHex);
        }
        return out;
    }

    private Map<String, Object> handleRadio(String body) {
        JSONObject req = parseJsonObj(body);
        String action = req.optString("action", "").trim().toLowerCase(Locale.ROOT);
        boolean airplaneMode = readAirplaneMode();
        SubscriptionSelection sel = resolveActiveSubscription(null);
        int slotState = sel.slotId >= 0 ? queryRadioPowerState(sel.slotId) : RADIO_POWER_UNAVAILABLE;
        boolean radioOff = airplaneMode || slotState == RADIO_POWER_OFF;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "ok");
        out.put("action", action);
        out.put("cfun", radioOff ? 4 : 1);
        out.put("airplaneMode", airplaneMode);
        out.put("slotRadioState", slotState);
        return out;
    }

    private Map<String, Object> handleSimCallManager(String body) throws Exception {
        Map<String, Object> out = new LinkedHashMap<>();
        Object cc = carrierConfig;
        Object tc = telecom;
        if (cc == null || tc == null) {
            out.put("status", "error");
            out.put("error", "carrierConfig=" + (cc != null) + " telecom=" + (tc != null));
            return out;
        }

        JSONObject req = parseJsonObj(body);
        boolean available = req.optBoolean("available", false);
        boolean unregister = req.optBoolean("unregister", false);
        boolean clearAll = req.optBoolean("clear_all", false);
        int subId = req.optInt("sub_id", 0);
        int slotId = targetSlot;
        if (subId <= 0) {
            SubscriptionSelection sel = resolveActiveSubscription(null);
            subId = sel.subId;
            slotId = sel.slotId;
        }
        if (subId <= 0) {
            out.put("status", "error");
            out.put("error", "no active subId resolved");
            return out;
        }

        String pkg = req.optString("package", "");
        if (isEmpty(pkg)) {
            pkg = callingPackage;
        }
        String serviceClass = req.optString("service", "");
        if (isEmpty(serviceClass)) {
            serviceClass = "org.userims.ims.UserImsConnectionService";
        }
        String accountId = req.optString("account_id", "");
        if (isEmpty(accountId)) {
            accountId = "userims_vowifi";
        }
        String label = req.optString("label", "");
        if (isEmpty(label)) {
            label = "UserIMS Wi-Fi Calling";
        }
        String address = req.optString("address", "");

        Class<?> componentNameClass = Class.forName("android.content.ComponentName");
        Object componentName = componentNameClass
                .getConstructor(String.class, String.class)
                .newInstance(pkg, serviceClass);
        String flattened = (String) componentNameClass.getMethod("flattenToString").invoke(componentName);

        Class<?> handleClass = Class.forName("android.telecom.PhoneAccountHandle");
        Object handle = handleClass
                .getConstructor(componentNameClass, String.class)
                .newInstance(componentName, accountId);

        String[] pkgCandidates = pkg.equals(callingPackage)
                ? new String[]{pkg}
                : new String[]{pkg, callingPackage};

        if (unregister) {
            if (clearAll) {
                clearCarrierConfig(subId);
            } else {
                synchronized (carrierConfigLock) {
                    lastSimCallManagerComponent = "";
                }
                applyUnifiedCarrierConfig(subId, slotId, "");
            }
            invokeTelecomWithPackage(
                    tc,
                    "unregisterPhoneAccount",
                    new Class<?>[]{handleClass, String.class},
                    pkgCandidates,
                    handle);
            out.put("status", "ok");
            out.put("subId", subId);
            out.put("unregistered", true);
            out.put("component", flattened);
            return out;
        }

        String ccErr = applyUnifiedCarrierConfig(subId, slotId, flattened);
        if (!isEmpty(ccErr)) {
            out.put("status", "error");
            out.put("error", "CarrierConfig override failed: " + ccErr);
            return out;
        }

        waitForCarrierConfigValue(cc, subId, PersistableBundle.class,
                "default_sim_call_manager_string", flattened);

        int caps = 0x1 | 0x10000; // CAPABILITY_CONNECTION_MANAGER | CAPABILITY_SUPPORTS_VOICE_CALLING_INDICATIONS
        if (available) {
            caps |= 0x20000; // CAPABILITY_VOICE_CALLING_AVAILABLE
        }

        Class<?> bundleClass = Class.forName("android.os.Bundle");
        Object extras = bundleClass.getConstructor().newInstance();
        bundleClass
                .getMethod("putBoolean", String.class, boolean.class)
                .invoke(extras, "android.telecom.extra.ALWAYS_USE_VOIP_AUDIO_MODE", true);

        Class<?> builderClass = Class.forName("android.telecom.PhoneAccount$Builder");
        Object builder = builderClass
                .getConstructor(handleClass, CharSequence.class)
                .newInstance(handle, label);
        builderClass.getMethod("setCapabilities", int.class).invoke(builder, caps);
        builderClass.getMethod("addSupportedUriScheme", String.class).invoke(builder, "tel");
        builderClass.getMethod("setShortDescription", CharSequence.class)
                .invoke(builder, available ? "Wi-Fi Calling active" : "Wi-Fi Calling unavailable");
        builderClass.getMethod("setExtras", bundleClass).invoke(builder, extras);
        if (!isEmpty(address)) {
            Class<?> uriClass = Class.forName("android.net.Uri");
            Object telUri = uriClass
                    .getMethod("fromParts", String.class, String.class, String.class)
                    .invoke(null, "tel", address.trim(), null);
            builderClass.getMethod("setAddress", uriClass).invoke(builder, telUri);
        }
        Object phoneAccount = builderClass.getMethod("build").invoke(builder);

        Class<?> phoneAccountClass = Class.forName("android.telecom.PhoneAccount");
        invokeTelecomWithPackage(
                tc,
                "registerPhoneAccount",
                new Class<?>[]{phoneAccountClass, String.class},
                pkgCandidates,
                phoneAccount);

        Method enableMethod = tc.getClass().getMethod("enablePhoneAccount", handleClass, boolean.class);
        enableMethod.setAccessible(true);
        boolean enabled = Boolean.TRUE.equals(enableMethod.invoke(tc, handle, true));

        invokeTelecomWithPackage(
                tc,
                "registerPhoneAccount",
                new Class<?>[]{phoneAccountClass, String.class},
                pkgCandidates,
                phoneAccount);

        out.put("status", "ok");
        out.put("subId", subId);
        out.put("available", available);
        out.put("enabled", enabled);
        out.put("component", flattened);
        out.put("accountId", accountId);
        return out;
    }

    private Method findOverrideConfigMethod(Object cc, Class<?> persistableBundleClass) {
        try {
            Method m = cc.getClass().getMethod(
                    "overrideConfig", int.class, persistableBundleClass, boolean.class);
            m.setAccessible(true);
            return m;
        } catch (NoSuchMethodException e) {
            return null;
        }
    }

    private void waitForCarrierConfigValue(
            Object cc, int subId, Class<?> persistableBundleClass, String key, String expected) {
        Method getStringMethod;
        try {
            getStringMethod = persistableBundleClass.getMethod("getString", String.class);
        } catch (NoSuchMethodException e) {
            sleepQuiet(300L);
            return;
        }
        for (int attempt = 0; attempt < 15; attempt++) {
            Object cfg = tryInvoke(cc,
                    new String[]{"getConfigForSubIdWithFeature", "getConfigForSubId"},
                    null,
                    new Object[]{subId, callingPackage, callingFeatureId},
                    new Object[]{subId, callingPackage},
                    new Object[]{subId});
            if (cfg != null) {
                try {
                    Object cur = getStringMethod.invoke(cfg, key);
                    if (expected.equals(cur)) {
                        return;
                    }
                } catch (Throwable ignored) {
                }
            } else if (attempt == 0) {
                sleepQuiet(300L);
                return;
            }
            sleepQuiet(100L);
        }
    }

    private void invokeTelecomWithPackage(
            Object tc, String methodName, Class<?>[] paramTypes, String[] pkgCandidates, Object firstArg) throws Exception {
        Method m = tc.getClass().getMethod(methodName, paramTypes);
        m.setAccessible(true);
        Throwable lastErr = null;
        for (String pkg : pkgCandidates) {
            if (isEmpty(pkg)) {
                continue;
            }
            try {
                m.invoke(tc, firstArg, pkg);
                return;
            } catch (Throwable t) {
                lastErr = t;
            }
        }
        if (lastErr != null) {
            throw new IllegalStateException(methodName + " failed: " + unwrapError(lastErr), lastErr);
        }
    }

    private static void sleepQuiet(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private boolean readAirplaneMode() {
        try {
            return Settings.Global.getInt(
                    appContext.getContentResolver(),
                    Settings.Global.AIRPLANE_MODE_ON,
                    0) != 0;
        } catch (Throwable t) {
            return false;
        }
    }

    private String callSubscriberString(Object target, String[] methods, int subId, Map<String, String> diag) {
        Object res = tryInvoke(target, methods, diag,
                new Object[]{subId, callingPackage, callingFeatureId},
                new Object[]{subId, callingPackage},
                new Object[]{subId});
        return res != null ? res.toString().trim() : "";
    }

    private String callSlotString(Object target, String[] methods, int slotId, Map<String, String> diag) {
        Object res = tryInvoke(target, methods, diag,
                new Object[]{slotId, callingPackage, callingFeatureId},
                new Object[]{slotId, callingPackage},
                new Object[]{slotId});
        return res != null ? res.toString().trim() : "";
    }

    private String callSimpleSubString(Object target, String method, int subId, Map<String, String> diag) {
        Object res = tryInvoke(target, new String[]{method}, diag,
                new Object[]{subId},
                new Object[]{subId, callingPackage, callingFeatureId},
                new Object[]{subId, callingPackage});
        return res != null ? res.toString().trim() : "";
    }

    private static String callStringNoArg(Object target, String method) {
        Object res = tryInvokeExact(target, method);
        return res != null ? res.toString().trim() : "";
    }

    private static int callIntNoArg(Object target, String method, int fallback) {
        Object res = tryInvokeExact(target, method);
        return (res instanceof Integer) ? (Integer) res : fallback;
    }

    private static Object tryInvokeExact(Object target, String methodName, Object... args) {
        if (target == null) {
            return null;
        }
        Method m = findMatchingMethod(target.getClass(), methodName, args);
        if (m == null) {
            return null;
        }
        try {
            return m.invoke(target, args);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Object tryInvoke(Object target, String[] methodNames, Map<String, String> diag, Object[]... argVariants) {
        if (target == null) {
            return null;
        }
        String lastErr = null;
        boolean matchedAny = false;
        for (String name : methodNames) {
            for (Object[] args : argVariants) {
                Method m = findMatchingMethod(target.getClass(), name, args);
                if (m == null) {
                    continue;
                }
                matchedAny = true;
                try {
                    return m.invoke(target, args);
                } catch (Throwable t) {
                    lastErr = name + "(" + m.getParameterCount() + "): " + unwrapError(t);
                }
            }
        }
        if (lastErr != null && diag != null && methodNames.length > 0) {
            diag.put(methodNames[0], lastErr);
        } else if (!matchedAny && diag != null && methodNames.length > 0) {
            diag.put("_unmatched", "no matching overload for " + Arrays.toString(methodNames));
        }
        return null;
    }

    private static Method findMatchingMethod(Class<?> cls, String name, Object[] args) {
        for (Method m : cls.getMethods()) {
            if (!m.getName().equals(name)) {
                continue;
            }
            Class<?>[] pts = m.getParameterTypes();
            if (pts.length != args.length) {
                continue;
            }
            boolean match = true;
            for (int i = 0; i < pts.length; i++) {
                if (!argMatchesParam(pts[i], args[i])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                m.setAccessible(true);
                return m;
            }
        }
        return null;
    }

    private static boolean argMatchesParam(Class<?> paramType, Object arg) {
        if (arg == null) {
            return !paramType.isPrimitive();
        }
        if (paramType == int.class || paramType == Integer.class) {
            return arg instanceof Integer;
        }
        if (paramType == boolean.class || paramType == Boolean.class) {
            return arg instanceof Boolean;
        }
        if (paramType == long.class || paramType == Long.class) {
            return arg instanceof Long || arg instanceof Integer;
        }
        return paramType.isAssignableFrom(arg.getClass());
    }

    private static String unwrapError(Throwable t) {
        Throwable cur = t;
        while (cur.getCause() != null) {
            cur = cur.getCause();
        }
        String msg = cur.getMessage();
        return cur.getClass().getSimpleName() + (msg != null ? ": " + msg : "");
    }

    private static JSONObject parseJsonObj(String body) {
        if (body == null || body.trim().isEmpty()) {
            return new JSONObject();
        }
        try {
            return new JSONObject(body);
        } catch (Throwable t) {
            return new JSONObject();
        }
    }

    private static byte[] decodeHex(String hex) {
        if (hex == null || (hex.length() % 2) != 0) {
            return null;
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String encodeHex(byte[] data) {
        if (data == null || data.length == 0) {
            return "";
        }
        char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int v = data[i] & 0xFF;
            out[i * 2] = digits[v >>> 4];
            out[i * 2 + 1] = digits[v & 0x0F];
        }
        return new String(out);
    }

    private static boolean isEmpty(String s) {
        return s == null || s.trim().isEmpty();
    }

    private static String normalizeSmsc(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        int comma = trimmed.indexOf(',');
        if (comma > 0) {
            trimmed = trimmed.substring(0, comma).trim();
        }
        if (trimmed.length() >= 2 && trimmed.startsWith("\"") && trimmed.endsWith("\"")) {
            trimmed = trimmed.substring(1, trimmed.length() - 1).trim();
        }
        return trimmed;
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static String toJson(Object value) {
        if (value == null) {
            return "null";
        }
        if (value instanceof Boolean || value instanceof Number) {
            return value.toString();
        }
        if (value instanceof String) {
            String s = (String) value;
            StringBuilder sb = new StringBuilder(s.length() + 2);
            sb.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"': sb.append("\\\""); break;
                    case '\\': sb.append("\\\\"); break;
                    case '\b': sb.append("\\b"); break;
                    case '\f': sb.append("\\f"); break;
                    case '\n': sb.append("\\n"); break;
                    case '\r': sb.append("\\r"); break;
                    case '\t': sb.append("\\t"); break;
                    default:
                        if (c < 0x20) {
                            sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                }
            }
            sb.append('"');
            return sb.toString();
        }
        if (value instanceof Map<?, ?>) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append(toJson(String.valueOf(entry.getKey())));
                sb.append(':');
                sb.append(toJson(entry.getValue()));
            }
            sb.append('}');
            return sb.toString();
        }
        if (value instanceof Iterable<?>) {
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            for (Object item : (Iterable<?>) value) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append(toJson(item));
            }
            sb.append(']');
            return sb.toString();
        }
        return toJson(value.toString());
    }
}
