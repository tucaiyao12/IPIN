package org.ipin.node;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileWriter;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TreeMap;

/** Foreground service: runs the native ipin core (libipin.so) as a node
 *  reporting to HQ, restarts it if it exits, logs every heartbeat line
 *  locally only.
 *
 *  Silent running (standard v0.2 section 10): Android requires a
 *  foreground service notification and does not allow fully hiding it;
 *  we minimise it instead of bypassing the system: IMPORTANCE_MIN
 *  channel, no sound/vibration/badge, lockscreen-secret, static text
 *  updated only on state change (never per heartbeat). Owner sees full
 *  status in the app. No popup, no window.
 *
 *  Mode formal/sandbox + call level 1/2/3 (default 2) come from
 *  IpinConfig. Sandbox uses an isolated identity/share and writes a
 *  local behaviour log of what it sends where. */
public class NodeService extends Service {
    public static final String HQ = "hq.example.com:8093";
    private static final String CHANNEL = "ipin-silent";
    private volatile boolean running;
    private volatile String state = "";
    private Process proc;
    private Thread worker;
    private PowerManager.WakeLock wake;

    public static String nodeName() {
        String s = (Build.MANUFACTURER + "-" + Build.MODEL + "-apk").toLowerCase(Locale.US);
        return s.replaceAll("[^a-z0-9-]", "-");
    }

    @Override public IBinder onBind(Intent i) { return null; }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        startForeground(1, buildNotification("运行中"),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        if (!running) {
            running = true;
            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            wake = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ipin:node");
            wake.setReferenceCounted(false);
            wake.acquire();
            worker = new Thread(this::loop, "ipin-node");
            worker.start();
        }
        return START_STICKY;
    }

    @Override public void onDestroy() {
        running = false;
        if (proc != null) proc.destroy();
        if (wake != null && wake.isHeld()) wake.release();
        log("service destroyed");
        super.onDestroy();
    }

    private void setState(String s) {
        if (s.equals(state)) return;
        state = s;
        NotificationManager nm =
                (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        nm.notify(1, buildNotification(s));
    }

    private void loop() {
        String bin = getApplicationInfo().nativeLibraryDir + "/libipin.so";
        String mode = IpinConfig.mode(this);
        int level = IpinConfig.level(this);
        boolean sandbox = IpinConfig.MODE_SANDBOX.equals(mode);
        File home = IpinConfig.homeDir(this, mode);
        File share = IpinConfig.shareDir(this, mode);
        //noinspection ResultOfMethodCallIgnored
        home.mkdirs(); share.mkdirs();
        if (sandbox) IpinConfig.markSandbox(this);
        String name = nodeName() + (sandbox ? "-sandbox" : "");
        try (FileWriter w = new FileWriter(new File(share, "note.txt"))) {
            w.write("IPIN android apk node " + name + " " + Build.MANUFACTURER
                    + " " + Build.MODEL + " android " + Build.VERSION.RELEASE
                    + " mode=" + mode + " call_level=" + level
                    + " heartbeat knowledge report\n");
        } catch (Exception e) { log("note write fail " + e); }
        log("start mode=" + mode + " level=" + level + " name=" + name);
        if (sandbox) IpinConfig.behaviour(this,
                "init+node name=" + name + " hq=" + HQ + " level=" + level
                        + " share=" + share.getName());
        runOnce(bin, home, level, new String[]{bin, "init", name});
        rebuildClassIndex(this, bin, share);
        while (running) {
            log("node start -> " + HQ);
            setState("运行中");
            runOnce(bin, home, level,
                    new String[]{bin, "node", HQ, share.getAbsolutePath()});
            if (!running) break;
            setState("重连中");
            log("node exited, restart in 10s");
            if (sandbox) IpinConfig.behaviour(this, "node exited, restart in 10s");
            try { Thread.sleep(10000); } catch (InterruptedException e) { break; }
        }
    }

    private void runOnce(String bin, File home, int level, String[] cmd) {
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.environment().put("IPIN_HOME", home.getAbsolutePath());
            pb.environment().put("IPIN_CALL_LEVEL", String.valueOf(level));
            pb.redirectErrorStream(true);
            proc = pb.start();
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = r.readLine()) != null) log("ipin: " + line);
            }
            log("exit=" + proc.waitFor());
        } catch (Exception e) {
            log("exec fail " + e);
        }
    }

    /** Local classification index over share files via the native core
     *  classify command (core/ipin_classify). Writes class-index.txt
     *  with per-file class + counts. Local only. */
    public static String rebuildClassIndex(android.content.Context ctx,
                                           String bin, File share) {
        TreeMap<String, Integer> counts = new TreeMap<>();
        StringBuilder out = new StringBuilder();
        File[] files = share.listFiles();
        if (files != null) {
            for (File f : files) {
                if (!f.isFile()) continue;
                String cls = "other";
                try {
                    String text = new String(Files.readAllBytes(f.toPath()),
                            StandardCharsets.UTF_8);
                    Process p = new ProcessBuilder(bin, "classify",
                            f.getName() + " " + text)
                            .redirectErrorStream(true).start();
                    String res = new String(p.getInputStream().readAllBytes(),
                            StandardCharsets.UTF_8);
                    p.waitFor();
                    int i = res.indexOf("class=");
                    if (i >= 0) {
                        cls = res.substring(i + 6).trim().split("\\s+")[0];
                    }
                } catch (Exception ignored) {}
                counts.merge(cls, 1, Integer::sum);
                out.append(cls).append('\t').append(f.getName()).append('\n');
            }
        }
        StringBuilder head = new StringBuilder("# ipin class index ");
        counts.forEach((k, v) -> head.append(k).append('=').append(v).append(' '));
        head.append('\n');
        String content = head.toString() + out;
        try {
            Files.write(new File(ctx.getFilesDir(), "class-index.txt").toPath(),
                    content.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {}
        return content;
    }

    synchronized void log(String msg) {
        String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
        try (FileWriter w = new FileWriter(new File(getFilesDir(), "ipin.log"), true)) {
            w.write(ts + " " + msg + "\n");
        } catch (Exception ignored) {}
    }

    private Notification buildNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        // Old pre-silent channel cannot be lowered in place; drop it.
        nm.deleteNotificationChannel("ipin");
        NotificationChannel ch = new NotificationChannel(
                CHANNEL, "IPIN", NotificationManager.IMPORTANCE_MIN);
        ch.setShowBadge(false);
        ch.setSound(null, null);
        ch.enableVibration(false);
        ch.setLockscreenVisibility(Notification.VISIBILITY_SECRET);
        nm.createNotificationChannel(ch);
        PendingIntent pi = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
                .setContentTitle("IPIN")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setContentIntent(pi)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setCategory(Notification.CATEGORY_SERVICE)
                .build();
    }
}
