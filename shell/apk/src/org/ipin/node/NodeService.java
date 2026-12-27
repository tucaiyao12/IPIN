package org.ipin.node;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.hardware.Sensor;
import android.hardware.SensorManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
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
 *  local behaviour log of what it sends where.
 *
 *  Offline outbox (2026-12-26): the native node queues every report
 *  entry in IPIN_HOME/outbox/<eid>.txt before connecting and deletes
 *  it only after HQ acks that eid (type14 REPORT_EID, HQ dedups by
 *  eid, so resends never duplicate). This service owns the retry
 *  loop: if HQ is unreachable the native node exits with entries
 *  still queued, and the 10s restart below is what resends them
 *  once connectivity returns. Java only surfaces the pending count
 *  in the log; the queue itself has one owner (native) so the APK
 *  and desktop shells behave identically. */
public class NodeService extends Service {
    // No author HQ is baked in (anti-abuse): set your own HQ in
    // prefs "hq" (host:port) before starting; placeholder never
    // resolves, so an unconfigured build reports nowhere.
    public static final String HQ_PLACEHOLDER = "hq.example.com:8093";
    public String hq() {
        String v = getSharedPreferences("ipin", MODE_PRIVATE)
                .getString("hq", HQ_PLACEHOLDER);
        return (v == null || v.trim().isEmpty()) ? HQ_PLACEHOLDER : v.trim();
    }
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
        startForeground(1, buildNotification("Running"),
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
                    + (IpinConfig.publicSharing(this) ? " public=1" : "")
                    + " heartbeat knowledge report\n");
        } catch (Exception e) { log("note write fail " + e); }
        log("start mode=" + mode + " level=" + level + " name=" + name);
        if (sandbox) IpinConfig.behaviour(this,
                "init+node name=" + name + " hq=" + hq() + " level=" + level
                        + " share=" + share.getName());
        runOnce(bin, home, level, new String[]{bin, "init", name});
        try { rebuildClassIndex(this, bin, share); }
        catch (Throwable t) { log("class index fail " + t); }
        //noinspection ResultOfMethodCallIgnored
        new File(home, "outbox").mkdirs();
        log("caps " + deviceCaps());
        writeStatusFile(home);
        Thread statusThread = new Thread(() -> {
            while (running) {
                try { Thread.sleep(30000); } catch (InterruptedException e) {
                    break;
                }
                writeStatusFile(home);
            }
        }, "ipin-status");
        statusThread.setDaemon(true);
        statusThread.start();
        while (running) {
            log("node start -> " + hq()
                    + " outbox pending=" + outboxPending(home));
            setState("Running");
            runOnce(bin, home, level,
                    new String[]{bin, "node", hq(), share.getAbsolutePath()});
            if (!running) break;
            setState("Reconnecting");
            log("node exited, restart in 10s"
                    + " outbox pending=" + outboxPending(home));
            if (sandbox) IpinConfig.behaviour(this, "node exited, restart in 10s");
            try { Thread.sleep(10000); } catch (InterruptedException e) { break; }
        }
    }

    /** Queued report entries awaiting HQ ack (<eid>.txt files the
     *  native node writes under IPIN_HOME/outbox). 0 = all acked. */
    static int outboxPending(File home) {
        File[] f = new File(home, "outbox").listFiles(
                (d, n) -> n.length() == 36 && n.endsWith(".txt"));
        return f == null ? 0 : f.length;
    }

    /* ---- device capability identification (2026-12-26) ----
     * Presence only, no runtime permission, sensitive data never
     * read by default: no GPS coordinates, no microphone audio, no
     * camera frames. Static declaration goes to the native node as
     * IPIN_DEVICE_CAPS (REGISTER caps dev2:...); dynamic battery /
     * radio state is refreshed into IPIN_STATUS_FILE every 30 s and
     * the native node re-reads it on every HEARTBEAT_STATUS beat. */
    String deviceCaps() {
        PackageManager pm = getPackageManager();
        java.util.function.Predicate<String> has =
                f -> pm.hasSystemFeature(f) ? true : false;
        StringBuilder sens = new StringBuilder();
        try {
            SensorManager sm = (SensorManager) getSystemService(SENSOR_SERVICE);
            java.util.Set<Integer> types = new java.util.HashSet<>();
            for (Sensor s : sm.getSensorList(Sensor.TYPE_ALL))
                types.add(s.getType());
            int[][] map = {{Sensor.TYPE_ACCELEROMETER, 0},
                    {Sensor.TYPE_GYROSCOPE, 1}, {Sensor.TYPE_MAGNETIC_FIELD, 2},
                    {Sensor.TYPE_LIGHT, 3}, {Sensor.TYPE_PROXIMITY, 4},
                    {Sensor.TYPE_PRESSURE, 5}, {Sensor.TYPE_RELATIVE_HUMIDITY, 6},
                    {Sensor.TYPE_AMBIENT_TEMPERATURE, 7},
                    {Sensor.TYPE_STEP_COUNTER, 8}};
            String[] codes = {"acc", "gyr", "mag", "lux", "prox",
                    "press", "hum", "temp", "step"};
            for (int[] m : map) if (types.contains(m[0])) {
                if (sens.length() > 0) sens.append('+');
                sens.append(codes[m[1]]);
            }
        } catch (Throwable ignored) {}
        java.util.function.Function<Boolean, String> tri =
                b -> b == null ? "?" : b ? "1" : "0";
        return "dev2:os=android,arch=" + Build.SUPPORTED_ABIS[0]
                + ",bat=1"
                + ",wifi=" + tri.apply(has.test(PackageManager.FEATURE_WIFI))
                + ",bt=" + tri.apply(has.test(PackageManager.FEATURE_BLUETOOTH))
                + ",gps=" + tri.apply(has.test(PackageManager.FEATURE_LOCATION_GPS))
                + ",mic=" + tri.apply(has.test(PackageManager.FEATURE_MICROPHONE))
                + ",cam=" + tri.apply(has.test(PackageManager.FEATURE_CAMERA_ANY))
                + ",sens=" + (sens.length() > 0 ? sens : "none");
    }

    String deviceStatus() {
        StringBuilder sb = new StringBuilder("st2:");
        try {
            Intent b = registerReceiver(null,
                    new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (b != null) {
                int level = b.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
                int scale = b.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
                int status = b.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
                if (level >= 0 && scale > 0)
                    sb.append("bat=").append(level * 100 / scale);
                if (status >= 0) {
                    if (sb.length() > 4) sb.append(',');
                    sb.append("chg=").append(
                            status == BatteryManager.BATTERY_STATUS_CHARGING
                            || status == BatteryManager.BATTERY_STATUS_FULL
                            ? 1 : 0);
                }
            }
        } catch (Throwable ignored) {}
        try {
            android.net.wifi.WifiManager wm = (android.net.wifi.WifiManager)
                    getApplicationContext().getSystemService(WIFI_SERVICE);
            if (wm != null) {
                if (sb.length() > 4) sb.append(',');
                sb.append("wifi=").append(wm.isWifiEnabled() ? 1 : 0);
            }
        } catch (Throwable ignored) {} // no ACCESS_WIFI_STATE: omit, honest
        try {
            android.bluetooth.BluetoothAdapter bt =
                    android.bluetooth.BluetoothAdapter.getDefaultAdapter();
            if (bt != null) {
                if (sb.length() > 4) sb.append(',');
                sb.append("bt=").append(bt.isEnabled() ? 1 : 0);
            }
        } catch (Throwable ignored) {}
        return sb.length() > 4 ? sb.toString() : "st2:unknown";
    }

    private void writeStatusFile(File home) {
        try {
            Files.write(new File(home, "device-status.txt").toPath(),
                    (deviceStatus() + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {}
    }

    private void runOnce(String bin, File home, int level, String[] cmd) {
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.environment().put("IPIN_HOME", home.getAbsolutePath());
            pb.environment().put("IPIN_CALL_LEVEL", String.valueOf(level));
            pb.environment().put("IPIN_DEVICE_CAPS", deviceCaps());
            pb.environment().put("IPIN_STATUS_FILE",
                    new File(home, "device-status.txt").getAbsolutePath());
            pb.redirectErrorStream(true);
            proc = pb.start();
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = r.readLine()) != null) {
                    log("ipin: " + line);
                    // Layered join approval: HQ holds an unapproved
                    // node at level-1 presence. Surface it in the
                    // app/notification instead of looking "running"
                    // while nothing is stored; clear on approval.
                    if (line.contains("pending join approval")) {
                        IpinConfig.setPendingApproval(this, true);
                        setState("Pending approval / 待批准");
                        log("pending approval: layer owner has not "
                                + "approved this device yet; level-1 "
                                + "presence only, private data not "
                                + "stored or readable until approved");
                    } else if (line.contains("registered")
                            || line.contains("reported")) {
                        if (IpinConfig.pendingApproval(this)) {
                            IpinConfig.setPendingApproval(this, false);
                            setState("Running");
                            log("join approved: node registered/reported");
                        }
                    }
                }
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
                    String res = new String(readAll(p.getInputStream()),
                            StandardCharsets.UTF_8);
                    p.waitFor();
                    int i = res.indexOf("class=");
                    if (i >= 0) {
                        cls = res.substring(i + 6).trim().split("\\s+")[0];
                    }
                } catch (Throwable ignored) {}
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
        } catch (Throwable ignored) {}
        return content;
    }

    /** Manual stream read: InputStream.readAllBytes() is API 33+ and
     *  throws NoSuchMethodError (an Error, not Exception) on older
     *  Android (e.g. API 31 MatePad Air). minSdk is 26, so never use it. */
    private static byte[] readAll(InputStream in) throws java.io.IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int n;
        while ((n = in.read(chunk)) != -1) buf.write(chunk, 0, n);
        return buf.toByteArray();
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
