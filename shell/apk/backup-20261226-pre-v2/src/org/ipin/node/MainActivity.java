package org.ipin.node;

import android.Manifest;
import android.app.Activity;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.PowerManager;
import android.provider.Settings;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.nio.file.Files;

/** One-click start + 3-step authorization wizard:
 *  1) notifications  2) battery whitelist  3) autostart/background guide. */
public class MainActivity extends Activity {
    private TextView status;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);

        TextView title = new TextView(this);
        title.setText("IPIN Node\n" + NodeService.nodeName() + " -> " + NodeService.HQ);
        title.setTextSize(20);
        root.addView(title);

        status = new TextView(this);
        root.addView(status);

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
            // Unrestricted + "Never sleeping apps". Xiaomi/Huawei/etc:
            // Autostart / background run switches live on this page tree.
            Intent i = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + getPackageName()));
            startActivity(i);
        }));
        root.addView(button("一键启动：初始化 + 上报 HQ + 心跳保活", v -> {
            startForegroundService(new Intent(this, NodeService.class));
            status.postDelayed(this::refresh, 3000);
        }));
        root.addView(button("停止", v -> {
            stopService(new Intent(this, NodeService.class));
            refresh();
        }));
        root.addView(button("刷新状态/日志", v -> refresh()));

        ScrollView sv = new ScrollView(this);
        sv.addView(root);
        setContentView(sv);
        // Support automation: adb am start ... --ez autostart true
        if (getIntent() != null && getIntent().getBooleanExtra("autostart", false))
            startForegroundService(new Intent(this, NodeService.class));
        refresh();
    }

    @Override protected void onResume() { super.onResume(); refresh(); }

    private Button button(String text, android.view.View.OnClickListener l) {
        Button btn = new Button(this);
        btn.setText(text);
        btn.setOnClickListener(l);
        return btn;
    }

    private void refresh() {
        if (status == null) return;
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        StringBuilder s = new StringBuilder();
        s.append("通知授权: ").append(nm.areNotificationsEnabled() ? "已开" : "未开").append("\n");
        s.append("电池白名单: ")
         .append(pm.isIgnoringBatteryOptimizations(getPackageName()) ? "已加入" : "未加入")
         .append("\n");
        s.append("自启动: 厂商开关无检测接口，靠心跳日志实测\n\n--- ipin.log 尾部 ---\n");
        try {
            byte[] all = Files.readAllBytes(new File(getFilesDir(), "ipin.log").toPath());
            String log = new String(all);
            s.append(log.length() > 3000 ? log.substring(log.length() - 3000) : log);
        } catch (Exception e) { s.append("(暂无日志，先一键启动)"); }
        status.setText(s.toString());
    }
}
