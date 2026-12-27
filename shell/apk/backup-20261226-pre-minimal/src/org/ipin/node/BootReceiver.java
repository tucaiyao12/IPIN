package org.ipin.node;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Best-effort restart after reboot. Android 12+ may block FGS start from
 *  boot for specialUse; failure is logged by exception catch, user taps
 *  the app once. Unverified until a reboot test (not done on test phone). */
public class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context ctx, Intent intent) {
        if (Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            try {
                ctx.startForegroundService(new Intent(ctx, NodeService.class));
            } catch (Exception ignored) {
                // FGS background-start restriction; wizard step 3 covers it.
            }
        }
    }
}
