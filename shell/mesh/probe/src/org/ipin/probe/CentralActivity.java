package org.ipin.probe;
import android.app.Activity;
import android.bluetooth.*;
import android.bluetooth.le.*;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelUuid;
import android.util.Log;
import android.widget.TextView;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
/* BLE central probe: scan IPIN service, GATT connect, request MTU,
 * discover, READ TX, write CCCD (enable notify), write signed IPIN
 * frame fragmented with WRITE_TYPE_DEFAULT one at a time (each awaited),
 * reassemble echo notify, compare hash. PARTIAL.
 * Previous version skipped the TX read and the CCCD write, so the
 * peripheral never had notify enabled and the echo could not arrive;
 * it also waited on a shared semaphore after WRITE_NO_RESPONSE.
 * Ops are strictly serialized with a fresh latch per op (Android GATT
 * allows only one outstanding operation). */
public class CentralActivity extends Activity {
    static final String TAG="IPINPROBE";
    static final UUID SVC=UUID.fromString("4950494e-1001-1000-8000-00805f9b34fb");
    static final UUID TX=UUID.fromString("4950494e-1002-1000-8000-00805f9b34fb");
    static final UUID RX=UUID.fromString("4950494e-1003-1000-8000-00805f9b34fb");
    static final UUID CCCD=UUID.fromString("00002902-0000-1000-8000-00805f9b34fb");
    // No embedded signed frame: the operator generates one at runtime
    // (bleak_gatt.py --print-frame-hex) and passes it per launch:
    //   adb shell am start -n org.ipin.probe/.CentralActivity \
    //       --es frame_hex <hex>
    volatile byte[] frame;
    FileWriter logFile; BluetoothGatt gatt;
    volatile int mtu=23;
    Map<Integer,byte[]> parts=new HashMap<>(); int total=-1;
    volatile CountDownLatch opLatch=new CountDownLatch(0);
    final CountDownLatch echoLatch=new CountDownLatch(1);
    volatile boolean echoMatch=false;
    synchronized void log(String s){ Log.i(TAG,s);
        try{ if(logFile!=null){logFile.write(s+"\n");logFile.flush();} }catch(Exception ignored){} }
    static byte[] unhex(String h){ byte[] b=new byte[h.length()/2];
        for(int i=0;i<b.length;i++) b[i]=(byte)Integer.parseInt(h.substring(i*2,i*2+2),16); return b; }
    static String hex(byte[] b){ StringBuilder sb=new StringBuilder();
        for(byte x:b) sb.append(String.format("%02x",x)); return sb.toString(); }
    static String sha(byte[] b){ try{return hex(MessageDigest.getInstance("SHA-256").digest(b));}catch(Exception e){return "?";} }
    boolean awaitOp(String what,long sec){
        boolean ok=false;
        try{ ok=opLatch.await(sec,TimeUnit.SECONDS); }catch(Exception ignored){}
        log("central await "+what+" ok="+ok);
        return ok;
    }
    void runOps(){
        BluetoothGattService s=gatt.getService(SVC);
        if(s==null){ log("central IPIN svc missing"); return; }
        BluetoothGattCharacteristic tx=s.getCharacteristic(TX);
        BluetoothGattCharacteristic rx=s.getCharacteristic(RX);
        // 1) READ TX
        opLatch=new CountDownLatch(1);
        log("central read TX start="+gatt.readCharacteristic(tx));
        awaitOp("read",15);
        // 2) enable notify locally + CCCD write on peripheral
        log("central setNotification="+gatt.setCharacteristicNotification(tx,true));
        BluetoothGattDescriptor d=tx.getDescriptor(CCCD);
        if(d==null){ log("central CCCD missing"); return; }
        opLatch=new CountDownLatch(1);
        boolean cccdOk;
        if(Build.VERSION.SDK_INT>=33)
            cccdOk=gatt.writeDescriptor(d,BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)==BluetoothGatt.GATT_SUCCESS;
        else { d.setValue(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE); cccdOk=gatt.writeDescriptor(d); }
        log("central cccd write start="+cccdOk);
        awaitOp("cccd",15);
        // 3) fragmented writes, with response, serialized
        if(frame==null){ log("central frame_hex intent extra missing; generate with bleak_gatt.py --print-frame-hex"); return; }
        int chunk=Math.max(1,mtu-3-5); int cap=getIntent().getIntExtra("chunk",0); if(cap>0) chunk=Math.min(chunk,cap);
        log("central frame len="+frame.length+" sha256="+sha(frame)+" mtu="+mtu+" chunk="+chunk);
        int seq=0;
        for(int pos=0;pos<frame.length;pos+=chunk,seq++){
            int n=Math.min(chunk,frame.length-pos);
            boolean last=pos+n>=frame.length;
            byte[] frag=new byte[5+n];
            frag[0]=0; frag[1]=7; frag[2]=(byte)(seq>>8); frag[3]=(byte)seq; frag[4]=(byte)(last?1:0);
            System.arraycopy(frame,pos,frag,5,n);
            opLatch=new CountDownLatch(1);
            boolean ok;
            if(Build.VERSION.SDK_INT>=33)
                ok=gatt.writeCharacteristic(rx,frag,BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT)==BluetoothGatt.GATT_SUCCESS;
            else { rx.setValue(frag); rx.setWriteType(BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT); ok=gatt.writeCharacteristic(rx); }
            log("central write seq="+seq+" len="+frag.length+" last="+last+" start="+ok);
            if(!ok||!awaitOp("write"+seq,15)){ log("central write ABORT seq="+seq); return; }
        }
        // 4) wait echo reassembly
        boolean got=false;
        try{ got=echoLatch.await(30,TimeUnit.SECONDS); }catch(Exception ignored){}
        log("central echo wait got="+got+" match="+echoMatch);
    }
    @Override protected void onCreate(Bundle b){ super.onCreate(b);
        String fh=getIntent().getStringExtra("frame_hex");
        if(fh!=null&&fh.length()%2==0&&fh.length()>=262){
            try{ frame=unhex(fh.trim()); }catch(Exception e){ frame=null; }
        }
        TextView tv=new TextView(this); tv.setText("IPIN central probe"); setContentView(tv);
        new Thread(()->{
            try{ logFile=new FileWriter(new File(getFilesDir(),"central.log"),false);}catch(Exception ignored){}
            log("central start");
            BluetoothManager bm=(BluetoothManager)getSystemService(Context.BLUETOOTH_SERVICE);
            BluetoothAdapter ad=bm.getAdapter();
            log("central ble enabled="+ad.isEnabled());
            BluetoothLeScanner scanner=ad.getBluetoothLeScanner();
            ScanFilter f=new ScanFilter.Builder().setServiceUuid(new ParcelUuid(SVC)).build();
            scanner.startScan(Arrays.asList(f),
                new ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),
                new ScanCallback(){
                    boolean started=false;
                    public void onScanResult(int t,ScanResult r){
                        if(started) return; started=true;
                        log("central found rssi="+r.getRssi());
                        scanner.stopScan(this);
                        gatt=r.getDevice().connectGatt(CentralActivity.this,false,new BluetoothGattCallback(){
                            public void onConnectionStateChange(BluetoothGatt g,int st,int ns){
                                log("central conn state="+ns+" status="+st);
                                if(ns==BluetoothGatt.STATE_CONNECTED){
                                    opLatch=new CountDownLatch(1);
                                    int wantMtu=getIntent().getIntExtra("mtu",247); log("central requestMtu"+wantMtu+"="+g.requestMtu(wantMtu));
                                    new Thread(()->{ awaitOp("mtu",10);
                                        log("central discover="+g.discoverServices()); }).start();
                                }
                            }
                            public void onMtuChanged(BluetoothGatt g,int m,int st){
                                mtu=m; log("central mtu="+m+" status="+st); opLatch.countDown();
                            }
                            public void onServicesDiscovered(BluetoothGatt g,int st){
                                log("central services status="+st+" count="+g.getServices().size());
                                for(BluetoothGattService s:g.getServices())
                                    log("central svc "+s.getUuid()+" chars="+s.getCharacteristics().size());
                                new Thread(CentralActivity.this::runOps).start();
                            }
                            public void onCharacteristicRead(BluetoothGatt g,BluetoothGattCharacteristic c,byte[] v,int st){
                                log("central read result status="+st+" len="+v.length+" val="+new String(v,StandardCharsets.UTF_8));
                                opLatch.countDown();
                            }
                            // Android 12 (tablet) calls the old signatures
                            @SuppressWarnings("deprecation")
                            public void onCharacteristicRead(BluetoothGatt g,BluetoothGattCharacteristic c,int st){
                                byte[] v=c.getValue();
                                log("central read result(old) status="+st+" len="+(v==null?-1:v.length)
                                    +" val="+(v==null?"null":new String(v,StandardCharsets.UTF_8)));
                                opLatch.countDown();
                            }
                            public void onCharacteristicWrite(BluetoothGatt g,BluetoothGattCharacteristic c,int st){
                                log("central write result status="+st); opLatch.countDown();
                            }
                            public void onDescriptorWrite(BluetoothGatt g,BluetoothGattDescriptor d,int st){
                                log("central cccd result status="+st); opLatch.countDown();
                            }
                            @SuppressWarnings("deprecation")
                            public void onCharacteristicChanged(BluetoothGatt g,BluetoothGattCharacteristic c){
                                onCharacteristicChanged(g,c,c.getValue());
                            }
                            public void onCharacteristicChanged(BluetoothGatt g,BluetoothGattCharacteristic c,byte[] v){
                                if(v==null||v.length<5) return;
                                int msg=((v[0]&0xFF)<<8)|(v[1]&0xFF);
                                int seq=((v[2]&0xFF)<<8)|(v[3]&0xFF);
                                int flags=v[4]&0xFF;
                                parts.put(seq,Arrays.copyOfRange(v,5,v.length));
                                if((flags&1)!=0) total=seq+1;
                                log("central notify msg="+msg+" seq="+seq+" flags="+flags+" have="+parts.size()+"/"+total);
                                if(total>0&&parts.size()==total){
                                    ByteArrayOutputStream out=new ByteArrayOutputStream();
                                    for(int i=0;i<total;i++) out.write(parts.get(i),0,parts.get(i).length);
                                    byte[] echo=out.toByteArray();
                                    echoMatch=frame!=null&&Arrays.equals(echo,frame);
                                    log("central ECHO len="+echo.length+" sha256="+sha(echo)+" match="+echoMatch);
                                    echoLatch.countDown();
                                }
                            }
                        },BluetoothDevice.TRANSPORT_LE);
                    }
                    public void onScanFailed(int code){ log("central scan FAIL "+code); }
                });
            try{Thread.sleep(120000);}catch(Exception ignored){}
            log("central done");
            runOnUiThread(this::finish);
        }).start();
    }
}
