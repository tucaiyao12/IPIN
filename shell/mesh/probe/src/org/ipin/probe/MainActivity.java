package org.ipin.probe;

import android.app.Activity;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattDescriptor;
import android.bluetooth.BluetoothGattServer;
import android.bluetooth.BluetoothGattServerCallback;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelUuid;
import android.util.Log;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/* IPIN BLE GATT carrying probe (PARTIAL, 2026-12-26).
 * GATT server first, advertise only after onServiceAdded (previous
 * failure: advertise/scan first, service added late, central
 * connected then dropped with no services).
 * TX 0002 read+notify, RX 0003 write+write-no-response.
 * Fragment header 5B: msg_id u16 | seq u16 | flags u8 (bit0=last),
 * same as shell/bridges ble_fragment. On reassembly the whole frame
 * is echoed back fragmented over TX notify (msg_id|0x8000).
 * Results: logcat tag IPINPROBE + files/probe.log. */
public class MainActivity extends Activity {
    static final String TAG = "IPINPROBE";
    static final UUID IPIN_UUID =
        UUID.fromString("4950494e-1001-1000-8000-00805f9b34fb");
    static final UUID TX_UUID =
        UUID.fromString("4950494e-1002-1000-8000-00805f9b34fb");
    static final UUID RX_UUID =
        UUID.fromString("4950494e-1003-1000-8000-00805f9b34fb");
    static final UUID CCCD =
        UUID.fromString("00002902-0000-1000-8000-00805f9b34fb");

    FileWriter logFile;
    BluetoothGattServer server;
    BluetoothGattCharacteristic txChar;
    BluetoothLeAdvertiser advertiser;
    AdvertiseCallback advCallback;
    volatile int mtu = 23;
    volatile boolean notifyOn = false;
    volatile boolean done = false;
    final CountDownLatch serviceReady = new CountDownLatch(1);

    static class Partial {
        Map<Integer, byte[]> parts = new HashMap<>();
        int total = -1;
    }
    final Map<Integer, Partial> partials = new HashMap<>();

    synchronized void log(String s) {
        Log.i(TAG, s);
        try {
            if (logFile != null) { logFile.write(s + "\n"); logFile.flush(); }
        } catch (Exception ignored) {}
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    static String sha256(byte[] b) {
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(b));
        } catch (Exception e) { return "?"; }
    }

    byte[] miniAnnounce() {
        return "IPINprobe-gatt".getBytes(StandardCharsets.UTF_8);
    }

    void startAdvertising() {
        try {
            AdvertiseSettings settings = new AdvertiseSettings.Builder()
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
                .setConnectable(true).setTimeout(0).build();
            AdvertiseData data = new AdvertiseData.Builder()
                .setIncludeDeviceName(false)
                .addServiceUuid(new ParcelUuid(IPIN_UUID)).build();
            AdvertiseData scanResp = new AdvertiseData.Builder()
                .addServiceData(new ParcelUuid(IPIN_UUID),
                    "IPINprobe".getBytes(StandardCharsets.UTF_8)).build();
            advCallback = new AdvertiseCallback() {
                public void onStartSuccess(AdvertiseSettings s) {
                    log("ble advertise start ok uuid=" + IPIN_UUID);
                }
                public void onStartFailure(int code) {
                    log("ble advertise start FAIL code=" + code);
                }
            };
            advertiser.startAdvertising(settings, data, scanResp, advCallback);
        } catch (Exception e) { log("ble advertise error " + e); }
    }

    synchronized void onFragment(BluetoothDevice dev, byte[] v) {
        if (v.length < 5) { log("gatt frag too short len=" + v.length); return; }
        int msgId = ((v[0] & 0xFF) << 8) | (v[1] & 0xFF);
        int seq = ((v[2] & 0xFF) << 8) | (v[3] & 0xFF);
        int flags = v[4] & 0xFF;
        Partial p = partials.computeIfAbsent(msgId, k -> new Partial());
        p.parts.put(seq, Arrays.copyOfRange(v, 5, v.length));
        if ((flags & 1) != 0) p.total = seq + 1;
        log("gatt frag msg=" + msgId + " seq=" + seq + " flags=" + flags
            + " len=" + v.length + " have=" + p.parts.size()
            + "/" + p.total);
        if (p.total > 0 && p.parts.size() == p.total) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            for (int i = 0; i < p.total; i++) {
                byte[] part = p.parts.get(i);
                if (part == null) { log("gatt missing seq=" + i); return; }
                out.write(part, 0, part.length);
            }
            partials.remove(msgId);
            final byte[] frame = out.toByteArray();
            String magic = frame.length >= 4
                ? new String(frame, 0, 4, StandardCharsets.UTF_8) : "?";
            int ver = frame.length > 4 ? frame[4] & 0xFF : -1;
            int type = frame.length > 5 ? frame[5] & 0xFF : -1;
            long plen = frame.length >= 67
                ? ((long)(frame[63] & 0xFF) << 24) | ((frame[64] & 0xFF) << 16)
                  | ((frame[65] & 0xFF) << 8) | (frame[66] & 0xFF) : -1;
            log("gatt REASSEMBLED len=" + frame.length + " sha256="
                + sha256(frame) + " magic=" + magic + " ver=" + ver
                + " type=" + type + " payload_len=" + plen
                + " expect_len=" + (plen >= 0 ? 67 + plen + 64 : -1));
            // Echo off the GATT callback thread: notifyCharacteristicChanged
            // completion is delivered on that thread, blocking it with the
            // pacing sleep stalls/drops the notification queue.
            final int echoId = msgId | 0x8000;
            new Thread(() -> echo(dev, echoId, frame)).start();
        }
    }

    void echo(BluetoothDevice dev, int msgId, byte[] frame) {
        int chunk = Math.max(1, Math.min(mtu - 3 - 5, 15)); // probe cap: safe at MTU 23, see above
        log("gatt echo mtu=" + mtu + " chunk=" + chunk);
        int seq = 0;
        for (int pos = 0; pos < frame.length; pos += chunk, seq++) {
            int n = Math.min(chunk, frame.length - pos);
            boolean last = pos + n >= frame.length;
            byte[] frag = new byte[5 + n];
            frag[0] = (byte) (msgId >> 8); frag[1] = (byte) msgId;
            frag[2] = (byte) (seq >> 8); frag[3] = (byte) seq;
            frag[4] = (byte) (last ? 1 : 0);
            System.arraycopy(frame, pos, frag, 5, n);
            boolean ok;
            if (Build.VERSION.SDK_INT >= 33) {
                ok = server.notifyCharacteristicChanged(dev, txChar, false, frag)
                        == BluetoothGatt.GATT_SUCCESS;
            } else {
                txChar.setValue(frag);
                ok = server.notifyCharacteristicChanged(dev, txChar, false);
            }
            log("gatt notify echo seq=" + seq + " len=" + frag.length
                + " last=" + last + " ok=" + ok + " notifyOn=" + notifyOn);
            try { Thread.sleep(30); } catch (Exception ignored) {}
        }
        done = true;
    }

    void probeGatt() {
        try {
            BluetoothManager bm = (BluetoothManager)
                getSystemService(Context.BLUETOOTH_SERVICE);
            BluetoothAdapter ad = bm == null ? null : bm.getAdapter();
            if (ad == null) { log("ble adapter=null"); return; }
            log("ble enabled=" + ad.isEnabled()
                + " advertiser=" + (ad.getBluetoothLeAdvertiser() != null));
            advertiser = ad.getBluetoothLeAdvertiser();

            server = bm.openGattServer(this, new BluetoothGattServerCallback() {
                public void onServiceAdded(int status, BluetoothGattService s) {
                    log("gatt onServiceAdded status=" + status
                        + " uuid=" + s.getUuid());
                    if (status == BluetoothGatt.GATT_SUCCESS)
                        serviceReady.countDown();
                }
                public void onMtuChanged(BluetoothDevice d, int m) {
                    mtu = m; log("gatt mtu=" + m);
                }
                public void onConnectionStateChange(BluetoothDevice d,
                        int status, int newState) {
                    String h = sha256(d.getAddress()
                        .getBytes(StandardCharsets.UTF_8)).substring(0, 8);
                    log("gatt conn state=" + newState + " status=" + status
                        + " devHash=" + h + " bond=" + d.getBondState());
                    if (newState != 2) { // not CONNECTED: clean slate for retry
                        notifyOn = false; mtu = 23;
                        synchronized (MainActivity.this) { partials.clear(); }
                    }
                }
                public void onDescriptorWriteRequest(BluetoothDevice d,
                        int reqId, BluetoothGattDescriptor desc,
                        boolean prepared, boolean responseNeeded,
                        int offset, byte[] value) {
                    notifyOn = value != null && value.length > 0
                        && (value[0] & 1) != 0;
                    log("gatt cccd write notifyOn=" + notifyOn
                        + " hex=" + hex(value));
                    if (responseNeeded)
                        server.sendResponse(d, reqId,
                            BluetoothGatt.GATT_SUCCESS, offset, value);
                }
                public void onCharacteristicReadRequest(BluetoothDevice d,
                        int reqId, int offset, BluetoothGattCharacteristic c) {
                    byte[] v = miniAnnounce();
                    log("gatt read char=" + c.getUuid() + " offset=" + offset);
                    log("gatt read sendResponse=" + server.sendResponse(d, reqId,
                        BluetoothGatt.GATT_SUCCESS, offset,
                        Arrays.copyOfRange(v,
                            Math.min(offset, v.length), v.length)));
                }
                public void onCharacteristicWriteRequest(BluetoothDevice d,
                        int reqId, BluetoothGattCharacteristic c,
                        boolean prepared, boolean responseNeeded,
                        int offset, byte[] value) {
                    log("gatt write char=" + c.getUuid() + " len="
                        + value.length + " prepared=" + prepared
                        + " resp=" + responseNeeded);
                    if (responseNeeded)
                        server.sendResponse(d, reqId,
                            BluetoothGatt.GATT_SUCCESS, offset, value);
                    onFragment(d, value);
                }
            });

            BluetoothGattService svc = new BluetoothGattService(
                IPIN_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY);
            txChar = new BluetoothGattCharacteristic(TX_UUID,
                BluetoothGattCharacteristic.PROPERTY_READ
                    | BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                BluetoothGattCharacteristic.PERMISSION_READ);
            BluetoothGattDescriptor cccd = new BluetoothGattDescriptor(CCCD,
                BluetoothGattDescriptor.PERMISSION_READ
                    | BluetoothGattDescriptor.PERMISSION_WRITE);
            txChar.addDescriptor(cccd);
            BluetoothGattCharacteristic rxChar = new BluetoothGattCharacteristic(
                RX_UUID,
                BluetoothGattCharacteristic.PROPERTY_WRITE
                    | BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                BluetoothGattCharacteristic.PERMISSION_WRITE);
            svc.addCharacteristic(txChar);
            svc.addCharacteristic(rxChar);
            log("gatt addService=" + server.addService(svc));
            boolean ready = serviceReady.await(10, TimeUnit.SECONDS);
            log("gatt serviceReady=" + ready);
            startAdvertising();
            log("gatt waiting up to 600s");
            long deadline = System.currentTimeMillis() + 600_000;
            while (!done && System.currentTimeMillis() < deadline)
                Thread.sleep(500);
            Thread.sleep(3000);
            try { advertiser.stopAdvertising(advCallback); }
            catch (Exception ignored) {}
            server.close();
            log("gatt closed done=" + done);
        } catch (Exception e) {
            log("gatt error " + e);
        }
    }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        TextView tv = new TextView(this);
        tv.setText("IPIN GATT probe running");
        setContentView(tv);
        new Thread(() -> {
            try {
                File f = new File(getFilesDir(), "probe.log");
                logFile = new FileWriter(f, false);
            } catch (Exception ignored) {}
            log("probe start gatt-only");
            probeGatt();
            log("probe done");
            try { if (logFile != null) logFile.close(); }
            catch (Exception ignored) {}
            runOnUiThread(this::finish);
        }).start();
    }
}
