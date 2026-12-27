package org.ipin.node;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.PowerManager;
import android.provider.Settings;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** Owner console (silent for daily use, visible to owner):
 *  3-step authorization wizard, one-click start, call permission
 *  1/2/3 (default 2), sandbox test/promote/discard, local class
 *  index, owner code + owner-verified specialised uninstall. */
public class MainActivity extends Activity {
    private TextView status;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        // Persist default level=2 on first run so the file exists.
        IpinConfig.setLevel(this, IpinConfig.level(this));
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);

        TextView title = new TextView(this);
        title.setText("IPIN Node\n" + NodeService.nodeName() + " -> " + NodeService.HQ);
        title.setTextSize(20);
        root.addView(title);

        status = new TextView(this);

        root.addView(button("授权 1/3：允许通知", v -> {
            if (Build.VERSION.SDK_INT >= 33)
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
            refresh();
        }));
        root.addView(button("授权 2/3：电池优化白名单（选允许）", v -> {
            Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:" + getPackageName()));
            try { startActivity(i); } catch (Exception e) {
                startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
            }
        }));
        root.addView(button("授权 3/3：自启动/后台运行（在设置里打开）", v -> {
            // No public autostart API; open app details. Samsung: Battery >
            // Unrestricted + "Never sleeping apps". Other brands: autostart /
            // background-run switches live on this page tree.
            startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + getPackageName())));
        }));
        root.addView(button("一键启动（正式）：初始化 + 上报 HQ + 心跳保活", v -> {
            IpinConfig.setMode(this, IpinConfig.MODE_FORMAL);
            restartService();
        }));
        root.addView(button("停止", v -> {
            stopService(new Intent(this, NodeService.class));
            refresh();
        }));

        root.addView(label("调用权限三级（默认 2 级只读，物主可改）"));
        root.addView(button("设为 1 级：只能感受存在（在线/心跳）", v -> setLevel(1)));
        root.addView(button("设为 2 级：只读，看和查（默认）", v -> setLevel(2)));
        root.addView(button("设为 3 级：可修改数据（移动/复制/删除）", v -> setLevel(3)));

        root.addView(label("沙盒（隔离身份先测，满意转正式，不满意删干净）"));
        root.addView(button("沙盒启动：隔离身份上报测试", v -> {
            IpinConfig.setMode(this, IpinConfig.MODE_SANDBOX);
            IpinConfig.markSandbox(this);
            IpinConfig.behaviour(this, "sandbox start requested by owner");
            restartService();
        }));
        root.addView(button("沙盒转正式（正式身份已存在则拒绝）", v -> {
            stopService(new Intent(this, NodeService.class));
            toast(IpinConfig.promoteSandbox(this));
            refresh();
        }));
        root.addView(button("删沙盒（只删沙盒，不碰正式）", v -> {
            if (IpinConfig.MODE_SANDBOX.equals(IpinConfig.mode(this)))
                stopService(new Intent(this, NodeService.class));
            toast(IpinConfig.discardSandbox(this));
            refresh();
        }));

        root.addView(label("分类索引（本地，原生核心 classify）"));
        root.addView(button("重建分类索引并查看", v -> {
            new Thread(() -> {
                String bin = getApplicationInfo().nativeLibraryDir + "/libipin.so";
                File share = IpinConfig.shareDir(this, IpinConfig.mode(this));
                String idx = NodeService.rebuildClassIndex(this, bin, share);
                runOnUiThread(() -> { toast("分类索引已重建"); refresh(); });
            }).start();
        }));

        root.addView(label("专门卸载（物主验证，唯一 IPIN 卸载入口）"));
        root.addView(button("查看物主确认码（记下来，卸载时输入）", v -> {
            String code = IpinConfig.ownerCode(this, IpinConfig.MODE_FORMAL);
            if (code == null) code = IpinConfig.ownerCode(this, IpinConfig.MODE_SANDBOX);
            new AlertDialog.Builder(this)
                    .setTitle("物主确认码")
                    .setMessage(code == null
                            ? "还没初始化身份，先一键启动一次再看。"
                            : code + "\n\n种子派生，只给物主。专门卸载时输入此码。")
                    .setPositiveButton("知道了", null).show();
        }));
        root.addView(button("专门卸载：输入物主确认码后干净卸载", v -> uninstallDialog()));

        root.addView(button("刷新状态/日志", v -> refresh()));
        // Unified tool menu alignment (same 1-7 as ipin-tool; PARTIAL on Android:
        // sandbox/identity/uninstall here are guides+prefs, full flow in tool)
        android.content.SharedPreferences prefs =
            getSharedPreferences("ipin-tool", MODE_PRIVATE);
        root.addView(button("1 沙盒测试（隔离试跑说明）", v ->
            status.setText("沙盒: 安卓端 PARTIAL，先在电脑 ipin-tool 菜单1 试跑；"
                + "本机正式节点与沙盒身份隔离，未实测")));
        root.addView(button("2 正式部署（上方授权+一键启动）", v -> refresh()));
        root.addView(button("3 查看状态（静默运行，物主可见）", v -> refresh()));
        root.addView(button("4 权限设置（点按切换 1/2/3，默认2只读）", v -> {
            int p = prefs.getInt("perm", 2) % 3 + 1;
            prefs.edit().putInt("perm", p).apply();
            status.setText("调用权限已设 " + p + " 级"
                + (p == 1 ? "（感受存在）" : p == 2 ? "（只读）" : "（修改）"));
        }));
        root.addView(button("5 接口开关（原生/MCP/API 点按轮换）", v -> {
            String[] names = {"native", "mcp", "api"};
            int i = prefs.getInt("iface_idx", 0) % 3;
            boolean on = !prefs.getBoolean("iface_" + names[i], true);
            prefs.edit().putBoolean("iface_" + names[i], on)
                 .putInt("iface_idx", i + 1).apply();
            status.setText("接口 " + names[i] + " -> " + (on ? "on" : "off")
                + "（安卓端仅记录，网关在强节点）");
        }));
        root.addView(button("6 身份备份/恢复（说明）", v ->
            status.setText("身份备份: 用电脑 ipin-tool 菜单6 导出/恢复；"
                + "安卓种子在应用私有目录，未做导出（PARTIAL）")));
        root.addView(button("7 专门卸载（物主验证说明）", v ->
            status.setText("专门卸载: 先点停止，再由物主在系统设置卸载；"
                + "通用卸载拦截安卓做不到（PARTIAL），不隐藏不流氓")));
        root.addView(status);

        ScrollView sv = new ScrollView(this);
        sv.addView(root);
        setContentView(sv);
        // Support automation: adb am start ... --ez autostart true
        // (start only; level/sandbox/uninstall have no intent extras.)
        if (getIntent() != null && getIntent().getBooleanExtra("autostart", false))
            startForegroundService(new Intent(this, NodeService.class));
        refresh();
    }

    @Override protected void onResume() { super.onResume(); refresh(); }

    /** Mode switch must restart the worker: a running service keeps
     *  its old home/share, so stop first, then start after destroy. */
    private void restartService() {
        stopService(new Intent(this, NodeService.class));
        status.postDelayed(() -> {
            startForegroundService(new Intent(this, NodeService.class));
            status.postDelayed(this::refresh, 3000);
        }, 2000);
    }

    private void setLevel(int v) {
        IpinConfig.setLevel(this, v);
        toast("调用权限已设为 " + v + " 级（重启节点后随上报声明）");
        refresh();
    }

    private void uninstallDialog() {
        EditText input = new EditText(this);
        input.setHint("XXXX-XXXX");
        new AlertDialog.Builder(this)
                .setTitle("专门卸载：物主验证")
                .setMessage("输入物主确认码。验证通过后停节点、清 IPIN 本地数据，"
                        + "再打开系统卸载。码不对拒绝卸载。")
                .setView(input)
                .setNegativeButton("取消", null)
                .setPositiveButton("验证并卸载", (d, w) -> {
                    if (!IpinConfig.checkOwnerCode(this, input.getText().toString())) {
                        toast("物主确认码不对，拒绝卸载");
                        return;
                    }
                    stopService(new Intent(this, NodeService.class));
                    IpinConfig.wipeAll(this);
                    toast("已清 IPIN 数据，打开系统卸载");
                    startActivity(new Intent(Intent.ACTION_DELETE,
                            Uri.parse("package:" + getPackageName())));
                }).show();
    }

    private TextView label(String text) {
        TextView t = new TextView(this);
        t.setText("\n" + text);
        t.setTextSize(16);
        return t;
    }

    private Button button(String text, android.view.View.OnClickListener l) {
        Button btn = new Button(this);
        btn.setText(text);
        btn.setOnClickListener(l);
        return btn;
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }

    private String readTail(String name, int max) {
        try {
            byte[] all = Files.readAllBytes(new File(getFilesDir(), name).toPath());
            String s = new String(all, StandardCharsets.UTF_8);
            return s.length() > max ? s.substring(s.length() - max) : s;
        } catch (Exception e) {
            return "(无 " + name + ")";
        }
    }

    private void refresh() {
        if (status == null) return;
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        StringBuilder s = new StringBuilder();
        s.append("模式: ").append(IpinConfig.mode(this))
         .append("  调用权限: ").append(IpinConfig.level(this)).append(" 级")
         .append(IpinConfig.level(this) == 2 ? "（默认只读）" : "").append("\n");
        s.append("正式身份: ").append(IpinConfig.hasFormal(this) ? "有" : "无")
         .append("  沙盒身份: ").append(IpinConfig.hasSandbox(this) ? "有" : "无").append("\n");
        s.append("通知授权: ").append(nm.areNotificationsEnabled() ? "已开" : "未开")
         .append("（前台通知已最小化：IMPORTANCE_MIN/无声/无角标）\n");
        s.append("电池白名单: ")
         .append(pm.isIgnoringBatteryOptimizations(getPackageName()) ? "已加入" : "未加入")
         .append("\n");
        s.append("自启动: 厂商开关无检测接口，靠心跳日志实测\n");
        s.append("\n--- 分类索引 class-index.txt ---\n").append(readTail("class-index.txt", 1000));
        s.append("\n--- 沙盒行为日志尾部 ---\n").append(readTail("sandbox-behavior.log", 1000));
        s.append("\n--- ipin.log 尾部 ---\n").append(readTail("ipin.log", 1500));
        status.setText(s.toString());
    }
}
