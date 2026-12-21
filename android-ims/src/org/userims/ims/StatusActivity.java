// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.os.Bundle;
import android.text.InputType;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class StatusActivity extends Activity implements DaemonClient.Listener {
    private static final int REQ_RECORD_AUDIO = 1001;

    private final DaemonClient daemonClient = DaemonClient.getInstance();
    private UiTheme theme;

    private Switch masterSwitch;
    private View heroDot;
    private TextView heroHeadline;
    private TextView heroSubline;
    private TextView heroSlotPill;
    private TextView capImsPill;
    private TextView capVoicePill;
    private TextView capSmsPill;
    private TextView heroErrorBanner;

    private LinearLayout simContainer;
    private TextView airplaneHintView;

    private TextView identityToggleBtn;
    private TextView valEngine;
    private TextView valDataplane;
    private TextView valEpdg;
    private TextView valTunnel;
    private TextView valCallMgr;
    private TextView valMic;
    private TextView valMicGrantBtn;
    private TextView valIccid;
    private TextView valImsi;

    private TextView valAdvEpdg;
    private TextView valAdvSocks5;

    private TextView logsToggleBtn;
    private TextView logsContentView;
    private boolean logsExpanded = false;

    private volatile List<LocalSimBridge.SimSlotInfo> cachedSlots = new ArrayList<>();
    private volatile boolean slotsLoadedOnce = false;
    private boolean updatingSwitches = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        theme = UiTheme.of(this);
        int resId = getResources().getIdentifier(
                theme.dark ? "Theme.DeviceDefault.NoActionBar" : "Theme.DeviceDefault.Light.NoActionBar",
                "style", "android");
        if (resId != 0) {
            setTheme(resId);
        }
        super.onCreate(savedInstanceState);
        configureSystemBars();
        setContentView(buildUi());

        daemonClient.addListener(this);
        daemonClient.startAsync(this);
        renderAll();
        refreshAllAsync();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshAllAsync();
    }

    @Override
    protected void onDestroy() {
        daemonClient.removeListener(this);
        super.onDestroy();
    }

    private void configureSystemBars() {
        Window window = getWindow();
        if (window != null) {
            window.addFlags(Window.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
            window.setStatusBarColor(theme.bg);
            window.setNavigationBarColor(theme.bg);
            View decor = window.getDecorView();
            if (decor != null) {
                int vis = decor.getSystemUiVisibility();
                if (!theme.dark) {
                    vis |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                } else {
                    vis &= ~(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
                }
                decor.setSystemUiVisibility(vis);
            }
        }
    }

    private View buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(theme.bg);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int outerPad = UiTheme.dp(this, 16);
        root.setPadding(outerPad, UiTheme.dp(this, 14), outerPad, UiTheme.dp(this, 24));

        root.addView(buildHeaderBar());
        root.addView(buildHeroCard());
        root.addView(buildSimCard());
        root.addView(buildIdentityCard());
        root.addView(buildAdvancedCard());
        root.addView(buildLogsCard());

        scroll.addView(root);
        return scroll;
    }

    private View buildHeaderBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = UiTheme.dp(this, 14);
        bar.setLayoutParams(lp);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        titleCol.setLayoutParams(titleLp);

        TextView title = new TextView(this);
        title.setText("UserIMS");
        title.setTextSize(22f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(theme.textPrimary);
        titleCol.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Pure-Userspace VoWiFi · netstack");
        subtitle.setTextSize(12f);
        subtitle.setTextColor(theme.textSecondary);
        titleCol.addView(subtitle);

        bar.addView(titleCol);

        TextView refreshBtn = theme.pill(this, "刷新", theme.card, theme.textPrimary);
        refreshBtn.setBackground(theme.roundedRect(theme.card, theme.border, 14, 1, this));
        refreshBtn.setPadding(UiTheme.dp(this, 12), UiTheme.dp(this, 6),
                UiTheme.dp(this, 12), UiTheme.dp(this, 6));
        LinearLayout.LayoutParams refLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        refLp.rightMargin = UiTheme.dp(this, 10);
        refreshBtn.setLayoutParams(refLp);
        refreshBtn.setOnClickListener(v -> refreshAllAsync());
        bar.addView(refreshBtn);

        masterSwitch = new Switch(this);
        masterSwitch.setOnCheckedChangeListener((btn, checked) -> {
            if (updatingSwitches) {
                return;
            }
            daemonClient.runControlAsync(() -> {
                daemonClient.setEngineEnabled(StatusActivity.this, checked);
                refreshAllAsync();
            });
        });
        bar.addView(masterSwitch);

        return bar;
    }

    private View buildHeroCard() {
        LinearLayout card = theme.cardContainer(this);

        LinearLayout topRow = new LinearLayout(this);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        heroDot = new View(this);
        int dotSize = UiTheme.dp(this, 10);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dotSize, dotSize);
        dotLp.rightMargin = UiTheme.dp(this, 10);
        heroDot.setLayoutParams(dotLp);
        topRow.addView(heroDot);

        heroHeadline = new TextView(this);
        heroHeadline.setTextSize(18f);
        heroHeadline.setTypeface(Typeface.DEFAULT_BOLD);
        heroHeadline.setTextColor(theme.textPrimary);
        LinearLayout.LayoutParams headLp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        heroHeadline.setLayoutParams(headLp);
        topRow.addView(heroHeadline);

        heroSlotPill = theme.pill(this, "SIM", theme.accentSoft, theme.accent);
        topRow.addView(heroSlotPill);

        card.addView(topRow);

        heroSubline = new TextView(this);
        heroSubline.setTextSize(13.5f);
        heroSubline.setTextColor(theme.textSecondary);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        subLp.topMargin = UiTheme.dp(this, 6);
        subLp.bottomMargin = UiTheme.dp(this, 12);
        heroSubline.setLayoutParams(subLp);
        card.addView(heroSubline);

        LinearLayout capsRow = new LinearLayout(this);
        capsRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams capsLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        capsLp.bottomMargin = UiTheme.dp(this, 12);
        capsRow.setLayoutParams(capsLp);

        capImsPill = theme.pill(this, "IMS IWLAN", theme.mutedSoft, theme.muted);
        capVoicePill = theme.pill(this, "Voice 语音", theme.mutedSoft, theme.muted);
        capSmsPill = theme.pill(this, "SMS 短信", theme.mutedSoft, theme.muted);

        LinearLayout.LayoutParams p1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        p1.rightMargin = UiTheme.dp(this, 6);
        capImsPill.setLayoutParams(p1);
        LinearLayout.LayoutParams p2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        p2.rightMargin = UiTheme.dp(this, 6);
        capVoicePill.setLayoutParams(p2);
        LinearLayout.LayoutParams p3 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        capSmsPill.setLayoutParams(p3);

        capsRow.addView(capImsPill);
        capsRow.addView(capVoicePill);
        capsRow.addView(capSmsPill);
        card.addView(capsRow);

        heroErrorBanner = new TextView(this);
        heroErrorBanner.setTextSize(12f);
        heroErrorBanner.setTextColor(theme.danger);
        heroErrorBanner.setBackground(theme.roundedRect(theme.dangerSoft, 0, 10, 0, this));
        heroErrorBanner.setPadding(UiTheme.dp(this, 10), UiTheme.dp(this, 8),
                UiTheme.dp(this, 10), UiTheme.dp(this, 8));
        LinearLayout.LayoutParams errLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        errLp.bottomMargin = UiTheme.dp(this, 12);
        heroErrorBanner.setLayoutParams(errLp);
        heroErrorBanner.setVisibility(View.GONE);
        card.addView(heroErrorBanner);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);

        Button reconnectBtn = theme.styledButton(this, "重连隧道", true);
        LinearLayout.LayoutParams b1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        b1.rightMargin = UiTheme.dp(this, 8);
        reconnectBtn.setLayoutParams(b1);
        reconnectBtn.setOnClickListener(v -> new Thread(() -> {
            if (!daemonClient.isEngineEnabled()) {
                runOnUiThread(() -> Toast.makeText(StatusActivity.this, "请先开启顶部 VoWiFi 开关", Toast.LENGTH_SHORT).show());
                return;
            }
            boolean ok = daemonClient.triggerReconnect();
            runOnUiThread(() -> Toast.makeText(
                    StatusActivity.this,
                    ok ? "已触发 VoWiFi 重连" : "引擎尚未就绪",
                    Toast.LENGTH_SHORT).show());
        }, "UserImsReconnect").start());

        Button syncBtn = theme.styledButton(this, "同步 CarrierConfig", false);
        LinearLayout.LayoutParams b2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        syncBtn.setLayoutParams(b2);
        syncBtn.setOnClickListener(v -> new Thread(() -> {
            String err = daemonClient.applyCarrierConfigSync(StatusActivity.this);
            refreshAllAsync();
            runOnUiThread(() -> Toast.makeText(
                    StatusActivity.this,
                    err.isEmpty() ? "CarrierConfig 与 IMS 路由已同步" : "同步失败: " + err,
                    Toast.LENGTH_LONG).show());
        }, "UserImsSyncCC").start());

        btnRow.addView(reconnectBtn);
        btnRow.addView(syncBtn);
        card.addView(btnRow);

        return card;
    }

    private View buildSimCard() {
        LinearLayout card = theme.cardContainer(this);
        card.addView(theme.sectionTitle(this, "SIM 卡管理与单卡无线电静默"));

        simContainer = new LinearLayout(this);
        simContainer.setOrientation(LinearLayout.VERTICAL);
        card.addView(simContainer);

        airplaneHintView = new TextView(this);
        airplaneHintView.setTextSize(12f);
        airplaneHintView.setTextColor(theme.warning);
        airplaneHintView.setBackground(theme.roundedRect(theme.warningSoft, 0, 10, 0, this));
        airplaneHintView.setPadding(UiTheme.dp(this, 10), UiTheme.dp(this, 8),
                UiTheme.dp(this, 10), UiTheme.dp(this, 8));
        LinearLayout.LayoutParams hintLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        hintLp.topMargin = UiTheme.dp(this, 6);
        airplaneHintView.setLayoutParams(hintLp);
        airplaneHintView.setText("系统当前已开启全局飞行模式；关闭飞行模式后，“单卡无线电静默”仍会保持选定卡关闭蜂窝搜索，另一张卡可正常通信。");
        airplaneHintView.setVisibility(View.GONE);
        card.addView(airplaneHintView);

        return card;
    }

    private View buildIdentityCard() {
        LinearLayout card = theme.cardContainer(this);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams hLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        hLp.bottomMargin = UiTheme.dp(this, 8);
        header.setLayoutParams(hLp);

        TextView title = new TextView(this);
        title.setText("隧道与身份详情");
        title.setTextSize(13f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(theme.textSecondary);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(title);

        identityToggleBtn = theme.pill(this, "显示敏感字段", theme.cardAlt, theme.textSecondary);
        identityToggleBtn.setBackground(theme.roundedRect(theme.cardAlt, theme.border, 10, 1, this));
        identityToggleBtn.setOnClickListener(v -> {
            boolean next = !daemonClient.isSensitiveRevealed();
            daemonClient.setSensitiveRevealed(StatusActivity.this, next);
            renderIdentity(daemonClient.getLatestState());
        });
        header.addView(identityToggleBtn);
        card.addView(header);

        valEngine = addKvRow(card, "运行引擎");
        valDataplane = addKvRow(card, "数据面");
        valEpdg = addKvRow(card, "ePDG 网关");
        valTunnel = addKvRow(card, "隧道内网 IP");
        valCallMgr = addKvRow(card, "SimCallManager");
        valIccid = addKvRow(card, "ICCID");
        valImsi = addKvRow(card, "IMSI");

        LinearLayout micRow = new LinearLayout(this);
        micRow.setOrientation(LinearLayout.HORIZONTAL);
        micRow.setGravity(Gravity.CENTER_VERTICAL);
        micRow.setPadding(0, UiTheme.dp(this, 5), 0, UiTheme.dp(this, 5));

        TextView micLabel = new TextView(this);
        micLabel.setText("麦克风权限");
        micLabel.setTextSize(13f);
        micLabel.setTextColor(theme.textSecondary);
        micLabel.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        micRow.addView(micLabel);

        valMic = new TextView(this);
        valMic.setTextSize(13f);
        valMic.setTypeface(Typeface.DEFAULT_BOLD);
        micRow.addView(valMic);

        valMicGrantBtn = theme.pill(this, "去授权", theme.accentSoft, theme.accent);
        LinearLayout.LayoutParams gLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        gLp.leftMargin = UiTheme.dp(this, 8);
        valMicGrantBtn.setLayoutParams(gLp);
        valMicGrantBtn.setOnClickListener(v ->
                requestPermissions(new String[]{"android.permission.RECORD_AUDIO"}, REQ_RECORD_AUDIO));
        micRow.addView(valMicGrantBtn);

        card.addView(micRow);
        return card;
    }

    private View buildAdvancedCard() {
        LinearLayout card = theme.cardContainer(this);
        card.addView(theme.sectionTitle(this, "高级网络配置"));

        valAdvEpdg = addTappableConfigRow(card, "自定义 ePDG", () ->
                showConfigDialog("自定义 ePDG 主机", "留空则通过 DNS 自动解析运营商 ePDG",
                        daemonClient.getEpdgOverride(), true));

        card.addView(theme.divider(this));

        valAdvSocks5 = addTappableConfigRow(card, "SOCKS5 出口代理", () ->
                showConfigDialog("SOCKS5 代理地址 (host:port)", "留空则直接连接运营商 ePDG",
                        daemonClient.getSocks5Proxy(), false));

        return card;
    }

    private View buildLogsCard() {
        LinearLayout card = theme.cardContainer(this);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(this);
        title.setText("运行日志与诊断");
        title.setTextSize(13f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(theme.textSecondary);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(title);

        TextView copyBtn = theme.pill(this, "复制诊断", theme.cardAlt, theme.textPrimary);
        copyBtn.setBackground(theme.roundedRect(theme.cardAlt, theme.border, 10, 1, this));
        LinearLayout.LayoutParams cLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        cLp.rightMargin = UiTheme.dp(this, 8);
        copyBtn.setLayoutParams(cLp);
        copyBtn.setOnClickListener(v -> copyDiagnosticsToClipboard());
        header.addView(copyBtn);

        logsToggleBtn = theme.pill(this, "展开", theme.accentSoft, theme.accent);
        logsToggleBtn.setOnClickListener(v -> {
            logsExpanded = !logsExpanded;
            renderLogs();
        });
        header.addView(logsToggleBtn);

        card.addView(header);

        logsContentView = new TextView(this);
        logsContentView.setTextSize(11f);
        logsContentView.setTypeface(Typeface.MONOSPACE);
        logsContentView.setTextColor(theme.textSecondary);
        logsContentView.setLineSpacing(UiTheme.dp(this, 2), 1.0f);
        logsContentView.setBackground(theme.roundedRect(theme.cardAlt, theme.border, 10, 1, this));
        logsContentView.setPadding(UiTheme.dp(this, 10), UiTheme.dp(this, 10),
                UiTheme.dp(this, 10), UiTheme.dp(this, 10));
        LinearLayout.LayoutParams logLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        logLp.topMargin = UiTheme.dp(this, 10);
        logsContentView.setLayoutParams(logLp);
        logsContentView.setVisibility(View.GONE);
        card.addView(logsContentView);

        return card;
    }

    private TextView addKvRow(LinearLayout parent, String label) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, UiTheme.dp(this, 5), 0, UiTheme.dp(this, 5));

        TextView k = new TextView(this);
        k.setText(label);
        k.setTextSize(13f);
        k.setTextColor(theme.textSecondary);
        LinearLayout.LayoutParams kLp = new LinearLayout.LayoutParams(
                UiTheme.dp(this, 120),
                LinearLayout.LayoutParams.WRAP_CONTENT);
        k.setLayoutParams(kLp);
        row.addView(k);

        TextView v = new TextView(this);
        v.setTextSize(13f);
        v.setTypeface(Typeface.DEFAULT_BOLD);
        v.setTextColor(theme.textPrimary);
        v.setGravity(Gravity.END);
        v.setSingleLine(true);
        v.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        v.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(v);

        parent.addView(row);
        return v;
    }

    private TextView addTappableConfigRow(LinearLayout parent, String label, Runnable onClick) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, UiTheme.dp(this, 6), 0, UiTheme.dp(this, 6));
        row.setOnClickListener(v -> onClick.run());

        TextView k = new TextView(this);
        k.setText(label);
        k.setTextSize(14f);
        k.setTextColor(theme.textPrimary);
        k.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(k);

        TextView val = new TextView(this);
        val.setTextSize(13f);
        val.setTextColor(theme.accent);
        val.setTypeface(Typeface.DEFAULT_BOLD);
        val.setSingleLine(true);
        val.setEllipsize(TextUtils.TruncateAt.END);
        row.addView(val);

        parent.addView(row);
        return val;
    }

    private void showConfigDialog(String title, String hint, String currentVal, boolean isEpdg) {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = UiTheme.dp(this, 20);
        container.setPadding(pad, UiTheme.dp(this, 10), pad, 0);

        EditText input = new EditText(this);
        input.setText(currentVal != null ? currentVal : "");
        input.setHint(hint);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setSingleLine(true);
        container.addView(input);

        new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(hint)
                .setView(container)
                .setPositiveButton("保存并应用", (d, w) -> {
                    String entered = input.getText() != null ? input.getText().toString().trim() : "";
                    String epdg = isEpdg ? entered : daemonClient.getEpdgOverride();
                    String socks = isEpdg ? daemonClient.getSocks5Proxy() : entered;
                    daemonClient.runControlAsync(() -> daemonClient.updateAdvancedConfig(StatusActivity.this, epdg, socks));
                })
                .setNeutralButton("清除", (d, w) -> {
                    String epdg = isEpdg ? "" : daemonClient.getEpdgOverride();
                    String socks = isEpdg ? daemonClient.getSocks5Proxy() : "";
                    daemonClient.runControlAsync(() -> daemonClient.updateAdvancedConfig(StatusActivity.this, epdg, socks));
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void refreshAllAsync() {
        new Thread(() -> {
            daemonClient.initializeBridgeOnly(StatusActivity.this);
            List<LocalSimBridge.SimSlotInfo> slots = daemonClient.getSimSlots();
            cachedSlots = slots;
            slotsLoadedOnce = true;
            daemonClient.fetchState();
            runOnUiThread(this::renderAll);
        }, "UserImsRefresh").start();
    }

    @Override
    public void onStateChanged(DaemonClient.DaemonState state) {
        runOnUiThread(this::renderAll);
    }

    @Override
    public void onSmsEvent(DaemonClient.SmsEvent event) {}

    @Override
    public void onConfigChanged() {
        refreshAllAsync();
    }

    private void renderAll() {
        DaemonClient.DaemonState st = daemonClient.getLatestState();
        renderHeader();
        renderHero(st);
        renderSimSlots();
        renderIdentity(st);
        renderAdvanced();
        renderLogs();
    }

    private void renderHeader() {
        if (masterSwitch != null) {
            updatingSwitches = true;
            masterSwitch.setChecked(daemonClient.isEngineEnabled());
            updatingSwitches = false;
        }
    }

    private void renderHero(DaemonClient.DaemonState st) {
        boolean enabled = daemonClient.isEngineEnabled();
        String phase = st != null && st.phase != null ? st.phase : "disconnected";
        boolean reg = st != null && st.registered;

        int dotColor;
        String headline;
        if (!enabled) {
            dotColor = theme.muted;
            headline = "VoWiFi 已暂停";
        } else if (reg) {
            dotColor = theme.success;
            headline = "VoWiFi 已就绪";
        } else if ("failed".equalsIgnoreCase(phase) || (st != null && !st.lastError.isEmpty() && !st.daemonConnected)) {
            dotColor = theme.danger;
            headline = "连接异常";
        } else {
            dotColor = theme.warning;
            headline = "正在连接 · " + phase;
        }
        heroDot.setBackground(theme.circle(dotColor));
        heroHeadline.setText(headline);

        int targetSlot = daemonClient.getTargetSlot();
        LocalSimBridge.SimSlotInfo activeInfo = findSlotInfo(targetSlot);
        heroSlotPill.setText(targetSlot >= 0 ? ("SIM " + (targetSlot + 1)) : "自动选卡");

        String msisdn = st != null && !st.msisdn.isEmpty() ? st.msisdn
                : (activeInfo != null ? activeInfo.msisdn : "");
        String carrier = activeInfo != null && !activeInfo.carrierName.isEmpty()
                ? activeInfo.carrierName
                : (activeInfo != null ? activeInfo.displayName : "");
        StringBuilder subSb = new StringBuilder();
        if (!msisdn.isEmpty()) {
            subSb.append(msisdn);
        } else {
            subSb.append(targetSlot >= 0 ? ("卡槽 " + (targetSlot + 1)) : "等待 SIM 就绪");
        }
        if (!carrier.isEmpty()) {
            subSb.append("  ·  ").append(carrier);
        }
        if (!enabled) {
            subSb.append("  ·  未启用隧道");
        }
        heroSubline.setText(subSb.toString());

        applyCapPill(capImsPill, "IMS IWLAN", st != null && st.imsReady);
        applyCapPill(capVoicePill, "Voice 语音", st != null && st.voiceReady);
        applyCapPill(capSmsPill, "SMS 短信", st != null && st.smsReady);

        String err = st != null && st.lastError != null ? st.lastError.trim() : "";
        if (!err.isEmpty() && !"paused by user".equals(err) && !reg) {
            heroErrorBanner.setText(err);
            heroErrorBanner.setVisibility(View.VISIBLE);
        } else {
            heroErrorBanner.setVisibility(View.GONE);
        }
    }

    private void applyCapPill(TextView pill, String label, boolean ready) {
        if (ready) {
            pill.setText(label + " ✓");
            pill.setTextColor(theme.success);
            pill.setBackground(theme.roundedRect(theme.successSoft, 0, 12, 0, this));
        } else {
            pill.setText(label);
            pill.setTextColor(theme.muted);
            pill.setBackground(theme.roundedRect(theme.mutedSoft, 0, 12, 0, this));
        }
    }

    private void renderSimSlots() {
        simContainer.removeAllViews();
        if (!slotsLoadedOnce) {
            TextView loading = new TextView(this);
            loading.setText("正在读取 SIM 卡槽状态…");
            loading.setTextSize(13f);
            loading.setTextColor(theme.textSecondary);
            simContainer.addView(loading);
            return;
        }

        List<LocalSimBridge.SimSlotInfo> slots = cachedSlots;
        boolean airplane = daemonClient.isAirplaneModeOn();
        airplaneHintView.setVisibility(airplane ? View.VISIBLE : View.GONE);

        if (slots == null || slots.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("未检测到 SIM 卡槽信息");
            empty.setTextSize(13f);
            empty.setTextColor(theme.textSecondary);
            simContainer.addView(empty);
            return;
        }

        for (int i = 0; i < slots.size(); i++) {
            LocalSimBridge.SimSlotInfo info = slots.get(i);
            simContainer.addView(buildSlotRow(info, airplane, i == slots.size() - 1));
        }
    }

    private View buildSlotRow(LocalSimBridge.SimSlotInfo info, boolean airplane, boolean isLast) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = UiTheme.dp(this, 12);
        box.setPadding(pad, pad, pad, pad);
        int strokeColor = info.isTargetSlot ? theme.accent : theme.border;
        int strokeDp = info.isTargetSlot ? 2 : 1;
        box.setBackground(theme.roundedRect(theme.cardAlt, strokeColor, 12, strokeDp, this));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        if (!isLast) {
            lp.bottomMargin = UiTheme.dp(this, 10);
        }
        box.setLayoutParams(lp);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        String titleText = "SIM " + (info.slotId + 1);
        if (!info.loaded) {
            titleText += " · 未插卡";
        } else if (!info.carrierName.isEmpty()) {
            titleText += " · " + info.carrierName;
        } else if (!info.displayName.isEmpty()) {
            titleText += " · " + info.displayName;
        }

        TextView titleTv = new TextView(this);
        titleTv.setText(titleText);
        titleTv.setTextSize(14.5f);
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setTextColor(theme.textPrimary);
        titleTv.setSingleLine(true);
        titleTv.setEllipsize(TextUtils.TruncateAt.END);
        titleTv.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        top.addView(titleTv);

        String roleText = info.isTargetSlot ? "UserIMS VoWiFi" : (info.loaded ? "普通蜂窝 / 原厂" : "空槽");
        TextView rolePill = theme.pill(
                this,
                roleText,
                info.isTargetSlot ? theme.accentSoft : theme.mutedSoft,
                info.isTargetSlot ? theme.accent : theme.muted);
        top.addView(rolePill);
        box.addView(top);

        StringBuilder meta = new StringBuilder();
        if (info.loaded) {
            if (!info.msisdn.isEmpty()) {
                meta.append(info.msisdn).append("  ·  ");
            }
            if (!info.mcc.isEmpty()) {
                meta.append("PLMN ").append(info.mcc).append(info.mnc).append("  ·  ");
            }
            meta.append("subId=").append(info.subId);
        } else {
            meta.append("SIM 状态: ").append(info.simState);
        }
        TextView metaTv = new TextView(this);
        metaTv.setText(meta.toString());
        metaTv.setTextSize(12f);
        metaTv.setTextColor(theme.textSecondary);
        LinearLayout.LayoutParams mLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        mLp.topMargin = UiTheme.dp(this, 4);
        metaTv.setLayoutParams(mLp);
        box.addView(metaTv);

        if (info.loaded) {
            String radioDesc;
            if (info.carrierRadioSilenced) {
                radioDesc = "蜂窝射频: 已单卡静默 (CARRIER)";
            } else if (info.radioPowerState == 0) {
                radioDesc = airplane ? "蜂窝射频: 关闭 (飞行模式)" : "蜂窝射频: 已关闭 (" + info.radioPowerOffReasons + ")";
            } else if (info.radioPowerState == 1) {
                radioDesc = "蜂窝射频: 开启中";
            } else {
                radioDesc = "蜂窝射频: 状态=" + info.radioPowerState;
            }
            String boundIms = !info.boundCarrierIms.isEmpty() ? info.boundCarrierIms : info.boundDeviceIms;
            if (boundIms.isEmpty()) {
                boundIms = "系统默认";
            }
            TextView detailTv = new TextView(this);
            detailTv.setText(radioDesc + "\nIMS 绑定: " + boundIms);
            detailTv.setTextSize(12f);
            detailTv.setTextColor(info.carrierRadioSilenced ? theme.success : theme.textSecondary);
            LinearLayout.LayoutParams dLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            dLp.topMargin = UiTheme.dp(this, 4);
            detailTv.setLayoutParams(dLp);
            box.addView(detailTv);
        }

        if (info.isTargetSlot) {
            box.addView(theme.divider(this));
            LinearLayout silenceRow = new LinearLayout(this);
            silenceRow.setOrientation(LinearLayout.HORIZONTAL);
            silenceRow.setGravity(Gravity.CENTER_VERTICAL);

            LinearLayout textCol = new LinearLayout(this);
            textCol.setOrientation(LinearLayout.VERTICAL);
            textCol.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

            TextView sTitle = new TextView(this);
            sTitle.setText("单卡无线电静默");
            sTitle.setTextSize(13.5f);
            sTitle.setTypeface(Typeface.DEFAULT_BOLD);
            sTitle.setTextColor(theme.textPrimary);
            textCol.addView(sTitle);

            TextView sDesc = new TextView(this);
            sDesc.setText("仅关闭本卡蜂窝搜索与附着，保留 USIM 鉴权，不影响另一张 SIM 卡");
            sDesc.setTextSize(11.5f);
            sDesc.setTextColor(theme.textSecondary);
            textCol.addView(sDesc);

            silenceRow.addView(textCol);

            Switch silenceSwitch = new Switch(this);
            updatingSwitches = true;
            silenceSwitch.setChecked(daemonClient.isRadioSilenceEnabled() || info.carrierRadioSilenced);
            updatingSwitches = false;
            silenceSwitch.setEnabled(info.loaded);
            silenceSwitch.setOnCheckedChangeListener((btn, checked) -> {
                if (updatingSwitches) {
                    return;
                }
                new Thread(() -> {
                    LocalSimBridge.RadioSilenceResult res =
                            daemonClient.setTargetRadioSilence(StatusActivity.this, checked);
                    refreshAllAsync();
                    runOnUiThread(() -> {
                        String msg = res.ok
                                ? (checked ? "已开启单卡无线电静默" : "已恢复本卡蜂窝射频")
                                : ("设置失败: " + res.detail);
                        Toast.makeText(StatusActivity.this, msg, Toast.LENGTH_SHORT).show();
                    });
                }, "UserImsRadioSilence").start();
            });
            silenceRow.addView(silenceSwitch);
            box.addView(silenceRow);
        } else if (info.loaded) {
            Button switchBtn = theme.styledButton(this, "设此卡走 UserIMS VoWiFi", false);
            LinearLayout.LayoutParams sLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            sLp.topMargin = UiTheme.dp(this, 8);
            switchBtn.setLayoutParams(sLp);
            switchBtn.setOnClickListener(v -> confirmSwitchSlot(info.slotId));
            box.addView(switchBtn);
        }

        return box;
    }

    private void confirmSwitchSlot(int newSlotId) {
        new AlertDialog.Builder(this)
                .setTitle("切换 UserIMS 承载卡槽")
                .setMessage("确定将 SIM " + (newSlotId + 1)
                        + " 设为 UserIMS VoWiFi 卡吗？\n\n原卡槽的 CarrierConfig 与无线电静默状态将被还原，恢复为正常蜂窝通信。")
                .setPositiveButton("确定切换", (d, w) -> daemonClient.runControlAsync(() -> {
                    String err = daemonClient.selectTargetSlot(StatusActivity.this, newSlotId);
                    refreshAllAsync();
                    runOnUiThread(() -> Toast.makeText(
                            StatusActivity.this,
                            err.isEmpty() ? ("已切换到 SIM " + (newSlotId + 1)) : ("切换完成但有告警: " + err),
                            Toast.LENGTH_LONG).show());
                }))
                .setNegativeButton("取消", null)
                .show();
    }

    private void renderIdentity(DaemonClient.DaemonState st) {
        boolean revealed = daemonClient.isSensitiveRevealed();
        identityToggleBtn.setText(revealed ? "隐藏敏感字段" : "显示敏感字段");

        String phase = st != null && !st.phase.isEmpty() ? st.phase : "disconnected";
        valEngine.setText(st != null && st.daemonConnected ? ("JNI 单进程 (" + phase + ")") : ("已停止 (" + phase + ")"));
        valDataplane.setText(st != null && !st.dataplane.isEmpty() ? ("lwIP " + st.dataplane) : "lwIP netstack");
        valEpdg.setText(st != null && !st.epdg.isEmpty() ? st.epdg : "-");
        valTunnel.setText(st != null && !st.tunnel.isEmpty() ? st.tunnel : "-");
        valCallMgr.setText(daemonClient.getSimCallManagerStatus());

        String iccid = st != null && !st.iccid.isEmpty() ? st.iccid : "-";
        String imsi = st != null && !st.imsi.isEmpty() ? st.imsi : "-";
        valIccid.setText(revealed ? iccid : maskValue(iccid));
        valImsi.setText(revealed ? imsi : maskValue(imsi));

        boolean micGranted = checkSelfPermission("android.permission.RECORD_AUDIO") == 0;
        valMic.setText(micGranted ? "已授权" : "未授权");
        valMic.setTextColor(micGranted ? theme.success : theme.warning);
        valMicGrantBtn.setVisibility(micGranted ? View.GONE : View.VISIBLE);
    }

    private void renderAdvanced() {
        String epdg = daemonClient.getEpdgOverride();
        String socks = daemonClient.getSocks5Proxy();
        valAdvEpdg.setText(epdg.isEmpty() ? "自动 DNS ›" : (epdg + " ›"));
        valAdvSocks5.setText(socks.isEmpty() ? "直连 ›" : (socks + " ›"));
    }

    private void renderLogs() {
        logsToggleBtn.setText(logsExpanded ? "收起" : "展开");
        if (!logsExpanded) {
            logsContentView.setVisibility(View.GONE);
            return;
        }
        logsContentView.setVisibility(View.VISIBLE);
        List<String> lines = daemonClient.getRecentLogs();
        if (lines.isEmpty()) {
            logsContentView.setText("(暂无运行时日志)");
            return;
        }
        StringBuilder sb = new StringBuilder();
        int start = Math.max(0, lines.size() - 25);
        for (int i = start; i < lines.size(); i++) {
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(lines.get(i));
        }
        logsContentView.setText(sb.toString());
    }

    private void copyDiagnosticsToClipboard() {
        DaemonClient.DaemonState st = daemonClient.getLatestState();
        StringBuilder sb = new StringBuilder();
        sb.append("UserIMS Diagnostics\n");
        sb.append("TargetSlot: ").append(daemonClient.getTargetSlot() + 1).append('\n');
        sb.append("VoWiFiEnabled: ").append(daemonClient.isEngineEnabled()).append('\n');
        sb.append("RadioSilenceEnabled: ").append(daemonClient.isRadioSilenceEnabled()).append('\n');
        sb.append("AirplaneMode: ").append(daemonClient.isAirplaneModeOn()).append('\n');
        if (st != null) {
            sb.append("Phase: ").append(st.phase).append(" reg=").append(st.registered)
                    .append(" voice=").append(st.voiceReady)
                    .append(" sms=").append(st.smsReady).append('\n');
            sb.append("EPDG: ").append(st.epdg).append(" Tunnel: ").append(st.tunnel).append('\n');
            sb.append("ICCID: ").append(maskValue(st.iccid)).append(" IMSI: ").append(maskValue(st.imsi)).append('\n');
            if (!st.lastError.isEmpty()) {
                sb.append("LastError: ").append(st.lastError).append('\n');
            }
        }
        for (LocalSimBridge.SimSlotInfo info : cachedSlots) {
            sb.append(String.format(Locale.ROOT,
                    "Slot %d: loaded=%s subId=%d radio=%d carrierSilenced=%s ims=%s\n",
                    info.slotId + 1, info.loaded, info.subId, info.radioPowerState,
                    info.carrierRadioSilenced, info.boundCarrierIms));
        }
        sb.append("--- Recent Logs ---\n");
        for (String line : daemonClient.getRecentLogs()) {
            sb.append(line).append('\n');
        }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("UserIMS Diagnostics", sb.toString()));
            Toast.makeText(this, "已复制脱敏诊断信息", Toast.LENGTH_SHORT).show();
        }
    }

    private LocalSimBridge.SimSlotInfo findSlotInfo(int slotId) {
        if (slotId < 0 || cachedSlots == null) {
            return null;
        }
        for (LocalSimBridge.SimSlotInfo info : cachedSlots) {
            if (info.slotId == slotId) {
                return info;
            }
        }
        return null;
    }

    private static String maskValue(String raw) {
        if (raw == null || raw.isEmpty() || "-".equals(raw)) {
            return "-";
        }
        String s = raw.trim();
        if (s.length() <= 8) {
            return "****";
        }
        return s.substring(0, 4) + "····" + s.substring(s.length() - 4);
    }
}
