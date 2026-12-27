package org.ipin.node;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.File;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** IPIN standard v0.2 alignment for the Android shell (PARTIAL):
 *  - call permission 3 levels, default 2 (1=presence, 2=read-only,
 *    3=modify). Owner changes it; persisted in prefs + a 0600 file and
 *    declared in the node report note + IPIN_CALL_LEVEL env. Frame-level
 *    enforcement on inbound QUERY is not in the native node yet (the
 *    gateway enforces the same levels); this shell records/declares.
 *  - sandbox: isolated identity under files/sandbox-home with a marker,
 *    behaviour log, promote-to-formal and discard. Formal identity is
 *    never touched by sandbox actions.
 *  - owner-verified specialised uninstall: code = first 8 hex chars of
 *    HMAC-SHA256(seed, "ipin-uninstall-v1"), shown XXXX-XXXX. Same
 *    derivation as the deploy tool so one code works everywhere.
 *    Honest boundary: Android system settings uninstall cannot be
 *    blocked by a normal app; this is the only IPIN-provided path. */
public final class IpinConfig {
    public static final int DEFAULT_LEVEL = 2;
    public static final String MODE_FORMAL = "formal";
    public static final String MODE_SANDBOX = "sandbox";

    private IpinConfig() {}

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences("ipin", Context.MODE_PRIVATE);
    }

    public static int level(Context c) {
        int v = prefs(c).getInt("call_level", DEFAULT_LEVEL);
        return (v >= 1 && v <= 3) ? v : DEFAULT_LEVEL;
    }

    public static void setLevel(Context c, int v) {
        if (v < 1 || v > 3) return;
        prefs(c).edit().putInt("call_level", v).apply();
        try {
            File f = new File(c.getFilesDir(), "permission-level.txt");
            try (FileWriter w = new FileWriter(f)) {
                w.write("level=" + v + "\n");
            }
            //noinspection ResultOfMethodCallIgnored
            f.setReadable(false, false);
            //noinspection ResultOfMethodCallIgnored
            f.setReadable(true, true);
        } catch (Exception ignored) {}
    }

    /** Dual DB public sharing (menu 11): private by default. This
     *  records the owner's declaration on the phone (prefs + file,
     *  declared as public=1 in the report note when on). The actual
     *  one-way copy into the separate public.db happens on the
     *  gateway/tool side; the phone never opens the private store
     *  to public reads. Revoke = off, declaration removed. */
    public static boolean publicSharing(Context c) {
        return prefs(c).getBoolean("public_sharing", false);
    }

    public static void setPublicSharing(Context c, boolean on) {
        prefs(c).edit().putBoolean("public_sharing", on).apply();
        try {
            File f = new File(c.getFilesDir(), "public-sharing.txt");
            if (!on) {
                //noinspection ResultOfMethodCallIgnored
                f.delete();
                return;
            }
            try (FileWriter w = new FileWriter(f)) {
                w.write("public=1\n");
            }
            //noinspection ResultOfMethodCallIgnored
            f.setReadable(false, false);
            //noinspection ResultOfMethodCallIgnored
            f.setReadable(true, true);
        } catch (Exception ignored) {}
    }

    /** Collection consent (menu 14): on by default, owner can turn
     *  it off. Only deployment success/failure, device system and
     *  survival are collected; no content, no account, no location,
     *  no identity. Off = no record, no upload. */
    public static boolean telemetryConsent(Context c) {
        return prefs(c).getBoolean("telemetry_consent", true);
    }

    public static void setTelemetryConsent(Context c, boolean on) {
        prefs(c).edit().putBoolean("telemetry_consent", on).apply();
        try {
            File f = new File(c.getFilesDir(), "telemetry-consent.txt");
            try (FileWriter w = new FileWriter(f)) {
                w.write("telemetry=" + (on ? "1" : "0") + "\n");
            }
            //noinspection ResultOfMethodCallIgnored
            f.setReadable(false, false);
            //noinspection ResultOfMethodCallIgnored
            f.setReadable(true, true);
        } catch (Exception ignored) {}
    }

    /** Layered join approval state: set by NodeService when HQ
     *  replies "pending join approval", cleared once the node is
     *  registered/reported. MainActivity surfaces it so the owner
     *  knows the layer owner still has to approve this device. */
    public static boolean pendingApproval(Context c) {
        return prefs(c).getBoolean("pending_approval", false);
    }

    public static void setPendingApproval(Context c, boolean pending) {
        prefs(c).edit().putBoolean("pending_approval", pending).apply();
    }

    public static String mode(Context c) {
        return MODE_SANDBOX.equals(prefs(c).getString("mode", MODE_FORMAL))
                ? MODE_SANDBOX : MODE_FORMAL;
    }

    public static void setMode(Context c, String m) {
        prefs(c).edit().putString("mode",
                MODE_SANDBOX.equals(m) ? MODE_SANDBOX : MODE_FORMAL).apply();
    }

    public static File homeDir(Context c, String mode) {
        return new File(c.getFilesDir(),
                MODE_SANDBOX.equals(mode) ? "sandbox-home" : "ipin-home");
    }

    public static File shareDir(Context c, String mode) {
        return new File(c.getFilesDir(),
                MODE_SANDBOX.equals(mode) ? "sandbox-share" : "share");
    }

    public static File sandboxMarker(Context c) {
        return new File(c.getFilesDir(), ".ipin-sandbox");
    }

    public static void markSandbox(Context c) {
        try {
            Files.write(sandboxMarker(c).toPath(),
                    "sandbox\n".getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {}
    }

    public static boolean hasSandbox(Context c) {
        return sandboxMarker(c).exists()
                && new File(homeDir(c, MODE_SANDBOX), "seed").exists();
    }

    public static boolean hasFormal(Context c) {
        return new File(homeDir(c, MODE_FORMAL), "seed").exists();
    }

    /** Behaviour log: sandbox only, local file, never sent anywhere. */
    public static synchronized void behaviour(Context c, String event) {
        String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
                .format(new Date());
        try (FileWriter w = new FileWriter(
                new File(c.getFilesDir(), "sandbox-behavior.log"), true)) {
            w.write(ts + " " + event + "\n");
        } catch (Exception ignored) {}
    }

    /** Owner confirmation code from the identity seed, or null. */
    public static String ownerCode(Context c, String mode) {
        try {
            byte[] seed = Files.readAllBytes(
                    new File(homeDir(c, mode), "seed").toPath());
            if (seed.length < 32) return null;
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(seed, "HmacSHA256"));
            byte[] h = mac.doFinal(
                    "ipin-uninstall-v1".getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 4; i++) sb.append(String.format("%02X", h[i]));
            return sb.substring(0, 4) + "-" + sb.substring(4, 8);
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean checkOwnerCode(Context c, String input) {
        if (input == null) return false;
        String norm = input.trim().toUpperCase(Locale.US).replace("-", "");
        for (String m : new String[]{MODE_FORMAL, MODE_SANDBOX}) {
            String code = ownerCode(c, m);
            if (code != null && code.replace("-", "").equals(norm)) return true;
        }
        return false;
    }

    public static boolean deleteTree(File f) {
        if (f == null || !f.exists()) return true;
        File[] kids = f.listFiles();
        if (kids != null) for (File k : kids) deleteTree(k);
        return f.delete();
    }

    /** Promote sandbox identity to formal. Refuses if formal exists. */
    public static String promoteSandbox(Context c) {
        if (!hasSandbox(c)) return "No sandbox identity, start sandbox first.";
        if (hasFormal(c)) return "Formal identity exists, promote refused.";
        File from = homeDir(c, MODE_SANDBOX);
        File to = homeDir(c, MODE_FORMAL);
        if (!from.renameTo(to)) return "Promote failed: move failed.";
        File sFrom = shareDir(c, MODE_SANDBOX);
        File sTo = shareDir(c, MODE_FORMAL);
        if (sFrom.exists() && !sTo.exists()) {
            //noinspection ResultOfMethodCallIgnored
            sFrom.renameTo(sTo);
        }
        //noinspection ResultOfMethodCallIgnored
        sandboxMarker(c).delete();
        behaviour(c, "promote sandbox->formal");
        setMode(c, MODE_FORMAL);
        return "Promoted: sandbox is now formal.";
    }

    /** Discard sandbox only. Marker required so formal data is safe. */
    public static String discardSandbox(Context c) {
        if (!sandboxMarker(c).exists()) return "No sandbox marker, delete refused.";
        deleteTree(homeDir(c, MODE_SANDBOX));
        deleteTree(shareDir(c, MODE_SANDBOX));
        //noinspection ResultOfMethodCallIgnored
        sandboxMarker(c).delete();
        behaviour(c, "discard sandbox deleted");
        if (MODE_SANDBOX.equals(mode(c))) setMode(c, MODE_FORMAL);
        return "Sandbox deleted, formal data untouched.";
    }

    /** Wipe all IPIN local data (after owner verification). */
    public static void wipeAll(Context c) {
        deleteTree(homeDir(c, MODE_FORMAL));
        deleteTree(shareDir(c, MODE_FORMAL));
        deleteTree(homeDir(c, MODE_SANDBOX));
        deleteTree(shareDir(c, MODE_SANDBOX));
        for (String n : new String[]{"ipin.log", "sandbox-behavior.log",
                "class-index.txt", "permission-level.txt",
                "public-sharing.txt", "telemetry-consent.txt",
                ".ipin-sandbox"}) {
            //noinspection ResultOfMethodCallIgnored
            new File(c.getFilesDir(), n).delete();
        }
        prefs(c).edit().clear().apply();
    }
}
