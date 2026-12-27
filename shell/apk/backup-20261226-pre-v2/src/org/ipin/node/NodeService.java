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
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Foreground service: runs the native ipin core (libipin.so) as a node
 *  reporting to HQ, restarts it if it exits, logs every heartbeat line. */
public class NodeService extends Service {
    public static final String HQ = "hq.example.com:8093";
    private volatile boolean running;
    private Process proc;
    private Thread worker;
    private PowerManager.WakeLock wake;

    public static String nodeName() {
        String s = (Build.MANUFACTURER + "-" + Build.MODEL + "-apk").toLowerCase(Locale.US);
        return s.replaceAll("[^a-z0-9-]", "-");
    }

    @Override public IBinder onBind(Intent i) { return null; }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        startForeground(1, buildNotification("starting..."),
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

    private void loop() {
        String bin = getApplicationInfo().nativeLibraryDir + "/libipin.so";
        File home = new File(getFilesDir(), "ipin-home");
        File share = new File(getFilesDir(), "share");
        //noinspection ResultOfMethodCallIgnored
        home.mkdirs(); share.mkdirs();
        try (FileWriter w = new FileWriter(new File(share, "note.txt"))) {
            w.write("IPIN android apk node " + nodeName() + " " + Build.MANUFACTURER
                    + " " + Build.MODEL + " android " + Build.VERSION.RELEASE
                    + " heartbeat knowledge report\n");
        } catch (Exception e) { log("note write fail " + e); }
        runOnce(bin, home, new String[]{bin, "init", nodeName()});
        while (running) {
            log("node start -> " + HQ);
            runOnce(bin, home, new String[]{bin, "node", HQ, share.getAbsolutePath()});
            if (!running) break;
            log("node exited, restart in 10s");
            try { Thread.sleep(10000); } catch (InterruptedException e) { break; }
        }
    }

    private void runOnce(String bin, File home, String[] cmd) {
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.environment().put("IPIN_HOME", home.getAbsolutePath());
            pb.redirectErrorStream(true);
            proc = pb.start();
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = r.readLine()) != null) {
                    log("ipin: " + line);
                    NotificationManager nm =
                            (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
                    nm.notify(1, buildNotification(line));
                }
            }
            log("exit=" + proc.waitFor());
        } catch (Exception e) {
            log("exec fail " + e);
        }
    }

    synchronized void log(String msg) {
        String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
        try (FileWriter w = new FileWriter(new File(getFilesDir(), "ipin.log"), true)) {
            w.write(ts + " " + msg + "\n");
        } catch (Exception ignored) {}
    }

    private Notification buildNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        nm.createNotificationChannel(new NotificationChannel(
                "ipin", "IPIN Node", NotificationManager.IMPORTANCE_LOW));
        PendingIntent pi = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, "ipin")
                .setContentTitle("IPIN Node -> " + HQ)
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }
}
