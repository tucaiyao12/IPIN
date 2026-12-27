package org.ipin.node;

import android.Manifest;
import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.hardware.Sensor;
import android.hardware.SensorManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.PowerManager;
import android.provider.Settings;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashSet;
import java.util.Set;

/** Bilingual tool menu (2026-12-26), same numbering as ipin-tool:
 *  1 Sandbox 2 Deploy 3 Status 4 Permission 5 Interfaces
 *  6 Identity 7 Node mesh 8 Mid-layer labels 9 Device capability
 *  10 Specialised uninstall 11 Public sharing (dual DB)
 *  12 Cross-device install 13 One-page switches
 *  14 Collection consent 15 Forgot password / seed,
 *  L = language zh/en. Layered join approval: an unapproved node
 *  shows "pending approval / 待批准" in the status line.
 *  Tool lives outside the base system and may grow; the native
 *  base stays tiny and English. Every item: one sentence what it
 *  does. Every result: one sentence first. */
public class MainActivity extends Activity {
    private TextView statusLine, resultLine, detail;
    private boolean zh = true;

    // {zh title, en title, zh desc, en desc}
    private static final String[][] ITEMS = {
        {"沙盒测试", "Sandbox test", "隔离试运行，不碰正式数据。",
         "Isolated trial; formal data untouched."},
        {"一键安装部署", "One-click install", "内置安卓 arm64 版，自动适配，上报并查到。",
         "Turn this phone into an IPIN node server."},
        {"状态", "Status", "看节点跑没跑、身份和权限。",
         "See if the node runs, its identity and level."},
        {"权限三级", "Permission", "1 只感受存在，2 只读（默认），3 可修改。",
         "1 presence, 2 read-only (default), 3 modify."},
        {"接口开关", "Interfaces", "原生帧 / MCP / HTTP API 三个入口。",
         "Native frame / MCP / HTTP API entries."},
        {"身份备份恢复", "Identity backup / restore",
         "看物主验证码；备份恢复在电脑工具做。",
         "Owner code here; backup/restore in the computer tool."},
        {"节点网", "Node mesh", "喊麦发现周围设备，密文中继跳转。",
         "Announce, discover neighbours, encrypted relay hops."},
        {"中层标签查询", "Mid-layer labels",
         "数据不过中层，中层只贴标签导航。",
         "Data stays on nodes; middle layer only labels."},
        {"设备能力", "Device capability",
         "看这台手机有什么：传感器/蓝牙/电量等。",
         "What this phone has: sensors/bluetooth/battery."},
        {"专门卸载", "Specialised uninstall",
         "物主验证码卸载，普通卸载拒绝。",
         "Owner-code uninstall; generic uninstall refused."},
        {"公用共享", "Public sharing",
         "默认全私人；物主勾选单向复制到独立公用库，AI 免密二级只读；撤回删副本。",
         "Private by default; owner copies selected data/capability "
         + "one-way into the separate public DB for password-free "
         + "level-2 AI reads; revoke deletes the copy."},
        {"跨设备安装", "Cross-device install",
         "扫描发现设备，推送适配版，验上报/建库/查到（在电脑工具做）。",
         "Scan devices, push matching build, verify report/store/"
         + "search (done in the computer tool)."},
        {"一页开关", "One-page switches",
         "共享/权限/收集逐项开关，一页看全；默认安全关。",
         "Sharing/permission/collection switches on one page; "
         + "safe-off by default."},
        {"收集同意", "Collection consent",
         "只收部署成功/失败、设备系统、存活，不收内容；默认同意，可关。",
         "Only deployment success/failure, device system and "
         + "survival; no content. On by default, can be turned off."},
        {"忘密码/种子", "Forgot password / seed",
         "有种子备份可恢复身份；无种子无后门，只能抹除重装新身份。",
         "With a seed backup, restore your identity; without the "
         + "seed there is no backdoor - wipe and reinstall."},
    };

    private String t(String zhText, String enText) { return zh ? zhText : enText; }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        IpinConfig.setLevel(this, IpinConfig.level(this)); // default 2
        zh = !"en".equals(prefs().getString("tool_lang", "zh"));
        buildUi();
        if (getIntent() != null && getIntent().getBooleanExtra("autostart", false))
            startForegroundService(new Intent(this, NodeService.class));
        refresh();
    }

    private SharedPreferences prefs() {
        return getSharedPreferences("ipin-tool", MODE_PRIVATE);
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);

        TextView title = new TextView(this);
        title.setText(t("IPIN 工具（PARTIAL，未发布）",
                        "IPIN tool (PARTIAL, not released)"));
        title.setTextSize(24);
        root.addView(title);

        statusLine = new TextView(this);
        statusLine.setTextSize(16);
        statusLine.setPadding(0, 8, 0, 16);
        root.addView(statusLine);

        root.addView(button(t("L  切换 English", "L  Switch to Chinese"), v -> {
            zh = !zh;
            prefs().edit().putString("tool_lang", zh ? "zh" : "en").apply();
            buildUi(); refresh();
            result(t("已切换中文。", "Switched to English."));
        }));

        for (int i = 0; i < ITEMS.length; i++) {
            final int n = i + 1;
            String label = n + "  " + t(ITEMS[i][0], ITEMS[i][1])
                    + "\n" + t(ITEMS[i][2], ITEMS[i][3]);
            root.addView(button(label, v -> onItem(n)));
        }

        TextView setup = new TextView(this);
        setup.setText(t("设置：通知 / 电池 / 自启动",
                        "setup: notifications / battery / autostart"));
        setup.setTextSize(13);
        setup.setGravity(Gravity.CENTER);
        setup.setPadding(0, 24, 0, 24);
        setup.setOnClickListener(v -> setupDialog());
        root.addView(setup);

        resultLine = new TextView(this);
        resultLine.setTextSize(15);
        root.addView(resultLine);
        detail = new TextView(this);
        detail.setTextSize(14);
        detail.setPadding(0, 16, 0, 0);
        root.addView(detail);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(root);
        setContentView(scroll);
    }

    private void onItem(int n) {
        switch (n) {
            case 1: sandboxDialog(); break;
            case 2: deployDialog(); break;
            case 3: showStatus(); break;
            case 4: permissionDialog(); break;
            case 5: interfacesDialog(); break;
            case 6: identityDialog(); break;
            case 7: meshDialog(); break;
            case 8: midDialog(); break;
            case 9: capsDialog(); break;
            case 10: uninstallDialog(); break;
            case 11: publicDialog(); break;
            case 12: crossDeviceDialog(); break;
            case 13: switchesDialog(); break;
            case 14: telemetryDialog(); break;
            case 15: forgotDialog(); break;
        }
    }

    @Override protected void onResume() { super.onResume(); refresh(); }

    private void deployDialog() {
        new AlertDialog.Builder(this)
                .setTitle(t("一键安装部署", "One-click install"))
                .setItems(new String[]{
                        t("1  启动节点", "1  Start node"),
                        t("2  停止节点", "2  Stop node")},
                        (d, w) -> {
                            if (w == 0) startFormal();
                            else {
                                stopService(new Intent(this, NodeService.class));
                                result(t("结果：已停止。", "Result: stopped."));
                                refreshSoon();
                            }
                        }).show();
    }

    private void startFormal() {
        requestSetupIfMissing();
        IpinConfig.setMode(this, IpinConfig.MODE_FORMAL);
        restartService();
        result(t("结果：节点启动中。", "Result: node starting."));
    }

    private void requestSetupIfMissing() {
        NotificationManager nm =
                (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 33 && !nm.areNotificationsEnabled())
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        if (!pm.isIgnoringBatteryOptimizations(getPackageName())) {
            try {
                startActivity(new Intent(
                        Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:" + getPackageName())));
            } catch (Exception e) {
                startActivity(new Intent(
                        Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
            }
        }
    }

    private void setupDialog() {
        new AlertDialog.Builder(this)
                .setTitle(t("设置", "Setup"))
                .setItems(new String[]{
                        t("1  通知", "1  Notifications"),
                        t("2  电池", "2  Battery"),
                        t("3  自启动", "3  Autostart")},
                        (d, w) -> {
                            if (w == 0) {
                                if (Build.VERSION.SDK_INT >= 33)
                                    requestPermissions(new String[]{
                                            Manifest.permission.POST_NOTIFICATIONS}, 1);
                            } else if (w == 1) {
                                try {
                                    startActivity(new Intent(
                                            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                            Uri.parse("package:" + getPackageName())));
                                } catch (Exception e) {
                                    startActivity(new Intent(
                                            Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                                }
                            } else {
                                startActivity(new Intent(
                                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                        Uri.parse("package:" + getPackageName())));
                            }
                        }).show();
    }

    private void sandboxDialog() {
        new AlertDialog.Builder(this)
                .setTitle(t("沙盒测试", "Sandbox"))
                .setItems(new String[]{
                        t("1  启动沙盒", "1  Start"),
                        t("2  转为正式", "2  Promote"),
                        t("3  删除沙盒", "3  Delete")},
                        (d, w) -> {
                            if (w == 0) {
                                IpinConfig.setMode(this, IpinConfig.MODE_SANDBOX);
                                IpinConfig.markSandbox(this);
                                IpinConfig.behaviour(this,
                                        "sandbox start requested by owner");
                                restartService();
                                result(t("结果：沙盒启动中。",
                                         "Result: sandbox starting."));
                            } else if (w == 1) {
                                stopService(new Intent(this, NodeService.class));
                                result(t("结果：", "Result: ")
                                        + IpinConfig.promoteSandbox(this));
                                refreshSoon();
                            } else {
                                if (IpinConfig.MODE_SANDBOX.equals(IpinConfig.mode(this)))
                                    stopService(new Intent(this, NodeService.class));
                                result(t("结果：", "Result: ")
                                        + IpinConfig.discardSandbox(this));
                                refreshSoon();
                            }
                        }).show();
    }

    private void permissionDialog() {
        String[] opts = {
            t("1  只感受存在（不能看数据）", "1  Presence only (no data)"),
            t("2  只读（默认）", "2  Read-only (default)"),
            t("3  可修改删除", "3  Modify / delete")};
        new AlertDialog.Builder(this)
                .setTitle(t("权限三级，当前 " + IpinConfig.level(this) + " 级",
                            "Permission, current level " + IpinConfig.level(this)))
                .setItems(opts, (d, w) -> {
                    IpinConfig.setLevel(this, w + 1);
                    result(t("结果：权限 " + (w + 1) + " 级，重启节点生效。",
                             "Result: level " + (w + 1)
                                     + ", restart node to apply."));
                    refresh();
                }).show();
    }

    private void interfacesDialog() {
        // Honest phone boundary: native frame runs on the phone;
        // MCP / HTTP API run on strong nodes via the computer tool.
        String msg = t("原生帧：手机节点已开。\nMCP / HTTP API：在电脑工具开（强节点），手机不开。",
                       "Native frame: on (phone node).\nMCP / HTTP API: "
                               + "open in the computer tool (strong node).");
        new AlertDialog.Builder(this)
                .setTitle(t("接口开关", "Interfaces"))
                .setMessage(msg)
                .setPositiveButton(t("知道了", "OK"), null).show();
        result(t("结果：原生帧已开，MCP/API 在电脑工具。",
                 "Result: native on; MCP/API in the computer tool."));
    }

    private void identityDialog() {
        String code = IpinConfig.ownerCode(this, IpinConfig.MODE_FORMAL);
        if (code == null) code = IpinConfig.ownerCode(this, IpinConfig.MODE_SANDBOX);
        String msg = (code == null
                ? t("还没有身份，先启动一次。", "No identity yet, start once first.")
                : t("物主验证码：", "Owner code: ") + code)
                + "\n" + t("身份备份/恢复在电脑工具菜单 6 做，种子不导出到聊天。",
                           "Backup/restore is menu 6 in the computer tool; "
                                   + "the seed never goes to chat.");
        new AlertDialog.Builder(this)
                .setTitle(t("身份备份恢复", "Identity"))
                .setMessage(msg)
                .setPositiveButton(t("知道了", "OK"), null).show();
    }

    private void meshDialog() {
        String msg = t("喊麦只喊身份能力，不喊数据；中继只转密文，看不到明文。\n"
                       + "权限套三级：1 发现，2 只读，3 修改。\n"
                       + "手机端经 HQ 中继；真蓝牙/红外射频未验证（PARTIAL）。\n最近日志：",
                       "Announce identity only, never data; relay forwards "
                       + "ciphertext only.\nLevels: 1 discover, 2 read, "
                       + "3 modify.\nPhone relays via HQ; real BLE/IR radio "
                       + "unverified (PARTIAL).\nLast log: ")
                + lastLogLine();
        new AlertDialog.Builder(this)
                .setTitle(t("节点网", "Node mesh"))
                .setMessage(msg)
                .setPositiveButton(t("知道了", "OK"), null).show();
        result(t("结果：节点网规则如上。", "Result: mesh rules above."));
    }

    private void midDialog() {
        EditText input = new EditText(this);
        input.setHint(t("查标签关键词（空=看目录）", "Label keyword (empty = catalog)"));
        new AlertDialog.Builder(this)
                .setTitle(t("中层标签查询", "Mid-layer labels"))
                .setMessage(t("本机分类标签目录；原文留设备，现取。",
                              "Local label catalog; originals stay on device."))
                .setView(input)
                .setNegativeButton(t("取消", "Cancel"), null)
                .setPositiveButton(t("查询", "Query"), (d, w) -> {
                    String q = input.getText().toString().trim().toLowerCase();
                    new Thread(() -> {
                        String bin = getApplicationInfo().nativeLibraryDir
                                + "/libipin.so";
                        File share = IpinConfig.shareDir(this, IpinConfig.mode(this));
                        String idx = NodeService.rebuildClassIndex(this, bin, share);
                        int hits = 0;
                        StringBuilder shown = new StringBuilder();
                        for (String line : idx.split("\n")) {
                            if (q.isEmpty() || line.toLowerCase().contains(q)) {
                                hits++; shown.append(line).append("\n");
                            }
                        }
                        final int h = hits;
                        runOnUiThread(() -> {
                            detail.setText(shown.toString());
                            result(t("结果：标签命中 " + h + " 条。",
                                     "Result: " + h + " label hits."));
                        });
                    }).start();
                }).show();
    }

    private void capsDialog() {
        PackageManager pm = getPackageManager();
        Set<Integer> types = new HashSet<>();
        try {
            SensorManager sm = (SensorManager) getSystemService(SENSOR_SERVICE);
            for (Sensor s : sm.getSensorList(Sensor.TYPE_ALL)) types.add(s.getType());
        } catch (Throwable ignored) {}
        String msg =
            t("电池：有\nWiFi：", "Battery: yes\nWiFi: ")
            + yn(pm.hasSystemFeature(PackageManager.FEATURE_WIFI))
            + t("\n蓝牙：", "\nBluetooth: ")
            + yn(pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH))
            + t("\nGPS：", "\nGPS: ")
            + yn(pm.hasSystemFeature(PackageManager.FEATURE_LOCATION_GPS))
            + t("\n麦克风：", "\nMicrophone: ")
            + yn(pm.hasSystemFeature(PackageManager.FEATURE_MICROPHONE))
            + t("\n摄像头：", "\nCamera: ")
            + yn(pm.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY))
            + t("\n传感器种类：", "\nSensor types: ") + types.size()
            + t("\n只报有没有，不读敏感内容。",
                "\nPresence only; nothing sensitive is read.");
        new AlertDialog.Builder(this)
                .setTitle(t("设备能力", "Device capability"))
                .setMessage(msg)
                .setPositiveButton(t("知道了", "OK"), null).show();
        result(t("结果：设备能力如上。", "Result: capability above."));
    }

    private String yn(boolean v) { return v ? t("有", "yes") : t("无", "no"); }

    /** Status also rebuilds the local class index (start does too). */
    private void showStatus() {
        new Thread(() -> {
            String bin = getApplicationInfo().nativeLibraryDir + "/libipin.so";
            File share = IpinConfig.shareDir(this, IpinConfig.mode(this));
            String idx = NodeService.rebuildClassIndex(this, bin, share);
            String head = idx.split("\n")[0]
                    .replace("# ipin class index ", "").trim();
            NotificationManager nm =
                    (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            boolean running = serviceRunning();
            String text = t("正式身份：", "formal identity: ")
                    + yesNo(IpinConfig.hasFormal(this))
                    + t(" / 沙盒：", " / sandbox: ")
                    + yesNo(IpinConfig.hasSandbox(this)) + "\n"
                    + t("通知：", "notifications: ")
                    + (nm.areNotificationsEnabled() ? t("开", "on") : t("关", "off"))
                    + t(" / 电池：", " / battery: ")
                    + (pm.isIgnoringBatteryOptimizations(getPackageName())
                            ? t("已豁免", "exempt") : t("未豁免", "not exempt")) + "\n"
                    + t("分层批准：", "layered approval: ")
                    + (IpinConfig.pendingApproval(this)
                            ? t("待批准 pending approval", "pending approval")
                            : t("已批准/未见待批准",
                                "approved / no pending seen")) + "\n"
                    + t("收集同意（菜单14）：",
                        "collection consent (menu 14): ")
                    + onOff(IpinConfig.telemetryConsent(this)) + "\n"
                    + t("分类标签：", "class labels: ")
                    + (head.isEmpty() ? t("空", "empty") : head) + "\n"
                    + t("最近：", "last: ") + lastLogLine();
            runOnUiThread(() -> {
                detail.setText(text); refresh();
                result(t("结果：节点" + (running ? "运行中" : "未运行")
                                + "，权限 " + IpinConfig.level(this) + " 级。",
                         "Result: node " + (running ? "running" : "stopped")
                                + ", level " + IpinConfig.level(this) + "."));
            });
        }).start();
    }

    /** Menu 11 dual DB: private by default; public DB is a separate
     *  owner-copied snapshot, fixed level 2, password-free for AI.
     *  On the phone this records the owner's declaration (public=1
     *  in the report note); the copy into public.db itself happens
     *  on the gateway/tool side, private data is never opened. */
    private void publicDialog() {
        boolean on = IpinConfig.publicSharing(this);
        String[] opts = {
            t("1  看状态（默认全私人）", "1  Status (private by default)"),
            t("2  开公用共享（声明 public=1）",
              "2  Turn public sharing on (declare public=1)"),
            t("3  撤回（关，删声明）", "3  Revoke (off, delete declaration)")};
        new AlertDialog.Builder(this)
                .setTitle(t("公用共享，当前" + (on ? "开" : "关（全私人）"),
                            "Public sharing, now " + (on ? "on" : "off (all private)")))
                .setItems(opts, (d, w) -> {
                    if (w == 0) {
                        result(t("结果：双库当前" + (on ? "公用开" : "全私人")
                                 + "；公用库是独立副本、固定二级只读，复制在网关/电脑工具做。",
                                 "Result: dual DB now " + (on ? "public on" : "all private")
                                 + "; public DB is a separate copy at fixed "
                                 + "level 2, copying happens in gateway/tool."));
                    } else if (w == 1) {
                        IpinConfig.setPublicSharing(this, true);
                        result(t("结果：公用共享已开，重启节点后上报声明 public=1。",
                                 "Result: public sharing on; restart node "
                                 + "to declare public=1 in the report."));
                    } else {
                        IpinConfig.setPublicSharing(this, false);
                        result(t("结果：已撤回，回到全私人，重启节点生效。",
                                 "Result: revoked, back to all private; "
                                 + "restart node to apply."));
                    }
                    refresh();
                }).show();
    }

    /** Menu 12: this phone is an install target; pushing builds to
     *  other devices is done from the computer tool (menu 12). */
    private void crossDeviceDialog() {
        String msg = t("这台手机是被安装端。给别的设备装 IPIN：在电脑工具菜单 12 "
                       + "扫描发现设备（局域网喊麦/adb/ssh），推送适配版，"
                       + "验上报/建库/查到。\n本机状态：",
                       "This phone is an install target. To install IPIN "
                       + "on other devices, use computer tool menu 12: "
                       + "scan (LAN shout/adb/ssh), push matching build, "
                       + "verify report/store/search.\nThis device: ")
                + (serviceRunning() ? t("节点运行中", "node running")
                                    : t("节点未运行", "node stopped"))
                + pendingSuffix();
        new AlertDialog.Builder(this)
                .setTitle(t("跨设备安装", "Cross-device install"))
                .setMessage(msg)
                .setPositiveButton(t("知道了", "OK"), null).show();
        result(t("结果：跨设备安装在电脑工具菜单 12 做。",
                 "Result: cross-device install is computer tool menu 12."));
    }

    /** Menu 13: every switch on one page. */
    private void switchesDialog() {
        String msg =
            t("公用共享（菜单11）：", "Public sharing (menu 11): ")
            + onOff(IpinConfig.publicSharing(this)) + "\n"
            + t("权限级别（菜单4）：", "Permission level (menu 4): ")
            + IpinConfig.level(this) + "\n"
            + t("收集同意（菜单14）：", "Collection consent (menu 14): ")
            + onOff(IpinConfig.telemetryConsent(this)) + "\n"
            + t("分层批准：", "Layered approval: ")
            + (IpinConfig.pendingApproval(this)
                    ? t("待批准（层物主还没批准这台设备）",
                        "pending approval (layer owner has not "
                        + "approved this device yet)")
                    : t("已批准/未见待批准", "approved / no pending seen"))
            + "\n" + t("默认安全关（收集同意默认开）；开共享须物主确认，关不用。",
                       "Safe-off by default (collection consent is the "
                       + "one default-on); opening sharing needs owner "
                       + "confirmation, closing does not.");
        new AlertDialog.Builder(this)
                .setTitle(t("一页开关", "One-page switches"))
                .setMessage(msg)
                .setPositiveButton(t("知道了", "OK"), null).show();
        result(t("结果：开关状态如上。", "Result: switches above."));
    }

    private String onOff(boolean v) {
        return v ? t("开", "on") : t("关", "off");
    }

    private String pendingSuffix() {
        return IpinConfig.pendingApproval(this)
                ? t(" / 待批准 pending approval", " / pending approval")
                : "";
    }

    /** Menu 14 collection consent: default on, owner can turn off.
     *  Only deployment success/failure, device system and survival;
     *  no content, no account, no location, no identity. Turning
     *  off stops recording and uploading. */
    private void telemetryDialog() {
        boolean on = IpinConfig.telemetryConsent(this);
        String[] opts = {
            t("1  看说明（当前" + (on ? "开，默认同意" : "关") + "）",
              "1  About (now " + (on ? "on, default consent" : "off") + ")"),
            t("2  开收集同意", "2  Turn collection consent on"),
            t("3  关收集同意（停记录、不上报）",
              "3  Turn off (stop recording, no upload)"),
            t("4  现在上报一条存活（同意开才发）",
              "4  Send one survival report now (only if consent on)")};
        new AlertDialog.Builder(this)
                .setTitle(t("收集同意，当前" + (on ? "开" : "关"),
                            "Collection consent, now " + (on ? "on" : "off")))
                .setItems(opts, (d, w) -> {
                    if (w == 0) {
                        result(t("结果：只收部署成功/失败、设备系统、存活，"
                                 + "用来改善兼容和部署；不收内容、不收账号、"
                                 + "不收位置。默认同意，可关。",
                                 "Result: only deployment success/failure, "
                                 + "device system and survival, to improve "
                                 + "compatibility and deployment; no "
                                 + "content, no account, no location. "
                                 + "On by default, can be turned off."));
                    } else if (w == 1) {
                        IpinConfig.setTelemetryConsent(this, true);
                        result(t("结果：收集同意已开。",
                                 "Result: collection consent on."));
                    } else if (w == 2) {
                        IpinConfig.setTelemetryConsent(this, false);
                        result(t("结果：收集同意已关，停记录、不上报。",
                                 "Result: collection consent off; "
                                 + "no recording, no upload."));
                    } else {
                        sendSurvivalReport();
                    }
                    refresh();
                }).show();
    }

    /** One consented survival row to the collection endpoint.
     *  Whitelist fields only: event/ok/system/machine/ts. */
    private void sendSurvivalReport() {
        if (!IpinConfig.telemetryConsent(this)) {
            result(t("结果：收集同意关着，不上报。",
                     "Result: consent off, nothing sent."));
            return;
        }
        result(t("结果：上报中…", "Result: sending..."));
        new Thread(() -> {
            String machine = Build.SUPPORTED_ABIS.length > 0
                    ? Build.SUPPORTED_ABIS[0].toLowerCase(java.util.Locale.US)
                            .replaceAll("[^a-z0-9_.\\-]", "-")
                    : "arm64";
            String body = "{\"event\":\"survival\",\"ok\":true,"
                    + "\"system\":\"android\",\"machine\":\"" + machine
                    + "\",\"ts\":" + (System.currentTimeMillis() / 1000) + "}";
            int code = -1;
            try {
                java.net.HttpURLConnection c = (java.net.HttpURLConnection)
                        new java.net.URL(
                                "https://ipin.yaoyaoai.top/collect")
                                .openConnection();
                c.setRequestMethod("POST");
                c.setConnectTimeout(8000);
                c.setReadTimeout(8000);
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "application/json");
                c.getOutputStream().write(
                        body.getBytes(StandardCharsets.UTF_8));
                code = c.getResponseCode();
                c.disconnect();
            } catch (Exception e) {
                code = -1;
            }
            final int rc = code;
            runOnUiThread(() -> result(rc == 200
                    ? t("结果：存活上报成功（HTTP 200），只发了系统/架构/存活。",
                        "Result: survival report sent (HTTP 200); "
                        + "only system/arch/survival was sent.")
                    : t("结果：上报失败（HTTP " + rc + "），未重试。",
                        "Result: report failed (HTTP " + rc
                        + "), not retried.")));
        }).start();
    }

    /** Menu 15: no seed, no backdoor. */
    private void forgotDialog() {
        String msg = t("有种子备份：在电脑工具菜单 6 恢复身份，换机不换号。\n"
                       + "无种子：没有后门，身份找不回；只能菜单 10 物主"
                       + "验证码抹除后重装成新身份，再等层物主批准。",
                       "With a seed backup: restore in computer tool "
                       + "menu 6, same ID on a new device.\nWithout the "
                       + "seed there is no backdoor; wipe via menu 10 "
                       + "owner code and reinstall as a new identity, "
                       + "then wait for layer-owner approval.");
        new AlertDialog.Builder(this)
                .setTitle(t("忘密码/种子", "Forgot password / seed"))
                .setMessage(msg)
                .setPositiveButton(t("知道了", "OK"), null).show();
        result(t("结果：无种子无后门。", "Result: no seed, no backdoor."));
    }

    private void uninstallDialog() {
        String code = IpinConfig.ownerCode(this, IpinConfig.MODE_FORMAL);
        if (code == null) code = IpinConfig.ownerCode(this, IpinConfig.MODE_SANDBOX);
        EditText input = new EditText(this);
        input.setHint("XXXX-XXXX");
        new AlertDialog.Builder(this)
                .setTitle(t("专门卸载", "Specialised uninstall"))
                .setMessage(code == null
                        ? t("还没有身份，先启动一次。",
                            "No identity yet, start once first.")
                        : t("物主验证码：", "Owner code: ") + code
                                + t("\n输入它卸载。", "\nType it to uninstall."))
                .setView(input)
                .setNegativeButton(t("取消", "Cancel"), null)
                .setPositiveButton(t("卸载", "Uninstall"), (d, w) -> {
                    if (!IpinConfig.checkOwnerCode(this, input.getText().toString())) {
                        result(t("结果：验证码错，卸载拒绝。",
                                 "Result: wrong owner code, refused."));
                        return;
                    }
                    stopService(new Intent(this, NodeService.class));
                    IpinConfig.wipeAll(this);
                    result(t("结果：数据已清，打开系统卸载。",
                             "Result: data cleared, opening system uninstall."));
                    startActivity(new Intent(Intent.ACTION_DELETE,
                            Uri.parse("package:" + getPackageName())));
                }).show();
    }

    private void restartService() {
        stopService(new Intent(this, NodeService.class));
        statusLine.postDelayed(() -> {
            startForegroundService(new Intent(this, NodeService.class));
            refreshSoon();
        }, 2000);
    }

    private boolean serviceRunning() {
        ActivityManager am = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
        for (ActivityManager.RunningServiceInfo s
                : am.getRunningServices(Integer.MAX_VALUE))
            if (NodeService.class.getName().equals(s.service.getClassName()))
                return true;
        return false;
    }

    private void refresh() {
        if (statusLine == null) return;
        statusLine.setText((serviceRunning()
                        ? t("运行中", "Running") : t("已停止", "Stopped"))
                + " / " + IpinConfig.mode(this)
                + t(" / 权限 ", " / level ") + IpinConfig.level(this)
                + t(" 级", "")
                + (IpinConfig.pendingApproval(this)
                        ? t("\n待批准 pending approval：层物主还没批准这台"
                            + "设备，只有一级存在感，私人数据未建库/不可读，"
                            + "等批准后自动上报。",
                            "\nPending approval: the layer owner has not "
                            + "approved this device yet; level-1 presence "
                            + "only, private data not stored/readable "
                            + "until approved.")
                        : ""));
    }

    private void refreshSoon() {
        if (statusLine != null) statusLine.postDelayed(this::refresh, 3000);
    }

    private void result(String s) {
        if (resultLine != null) resultLine.setText(s);
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }

    private String lastLogLine() {
        try {
            String s = new String(Files.readAllBytes(
                    new File(getFilesDir(), "ipin.log").toPath()),
                    StandardCharsets.UTF_8).trim();
            int i = s.lastIndexOf('\n');
            return i >= 0 ? s.substring(i + 1) : s;
        } catch (Exception e) {
            return t("暂无日志", "no log yet");
        }
    }

    private String yesNo(boolean v) { return v ? t("有", "yes") : t("无", "no"); }

    private Button button(String text, android.view.View.OnClickListener l) {
        Button btn = new Button(this);
        btn.setText(text);
        btn.setTextSize(16);
        btn.setAllCaps(false);
        btn.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        btn.setOnClickListener(l);
        return btn;
    }
}
