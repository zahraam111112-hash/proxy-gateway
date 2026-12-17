package dev.proxgate.local;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;

/**
 * Runs the bundled Go engine (libproxgateapp.so) as a child process in the
 * foreground so a long config test survives the screen turning off, and serves
 * the WebView UI on 127.0.0.1:18787.
 */
public class ServerService extends Service {
    private static final String TAG = "ProxGateLocal";
    private static final String CHANNEL_ID = "engine";
    private static final int NOTIFICATION_ID = 1;
    private static final String ACTION_STOP = "dev.proxgate.local.STOP";
    private static final int PORT = 18787;

    private Process engine;
    private Thread logThread;

    @Override
    public void onCreate() {
        super.onCreate();
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW);
            channel.setShowBadge(false);
            if (nm != null) nm.createNotificationChannel(channel);
        }
        startForegroundNotification();
        startEngine();
    }

    private PendingIntent pendingFlags(Intent intent, int requestCode) {
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            flags |= PendingIntent.FLAG_IMMUTABLE;
        }
        return PendingIntent.getService(this, requestCode, intent, flags);
    }

    private void startForegroundNotification() {
        Intent open = new Intent(this, MainActivity.class);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) flags |= PendingIntent.FLAG_IMMUTABLE;
        PendingIntent openPi = PendingIntent.getActivity(this, 0, open, flags);
        PendingIntent stopPi = PendingIntent.getService(this, 1,
                new Intent(this, ServerService.class).setAction(ACTION_STOP), flags);
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder = new Notification.Builder(this, CHANNEL_ID);
        } else {
            builder = new Notification.Builder(this);
        }
        builder.setContentTitle(getString(R.string.notification_title))
                .setContentText(getString(R.string.notification_text))
                .setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentIntent(openPi)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(
                        null, getString(R.string.notification_stop), stopPi).build());
        Notification notification = builder.build();
        startForeground(NOTIFICATION_ID, notification);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopEngine();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (engine == null || !engine.isAlive()) {
            startEngine();
        }
        return START_STICKY;
    }

    private String versionName() {
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            return info.versionName == null ? "1.0.0" : info.versionName;
        } catch (Exception e) {
            return "1.0.0";
        }
    }

    private String deviceLabel() {
        String raw = Build.MODEL == null ? "Android" : Build.MODEL.trim();
        raw = raw.replaceAll("[^A-Za-z0-9._-]", "-");
        if (raw.length() > 32) raw = raw.substring(0, 32);
        if (raw.isEmpty()) raw = "Android";
        return raw;
    }

    private void startEngine() {
        File binary = new File(getApplicationInfo().nativeLibraryDir, "libproxgateapp.so");
        if (!binary.exists()) {
            Log.e(TAG, "engine binary missing: " + binary.getAbsolutePath());
            return;
        }
        if (!binary.canExecute()) {
            // Fallback: some package layouts extract libs without +x.
            // The APK sets extractNativeLibs=true; just log if it still fails.
            Log.w(TAG, "engine binary is not executable yet: " + binary.getAbsolutePath());
        }
        try {
            ProcessBuilder builder = new ProcessBuilder(
                    binary.getAbsolutePath(),
                    "-host", "127.0.0.1",
                    "-port", String.valueOf(PORT),
                    "-client", deviceLabel(),
                    "-version", versionName(),
                    "-default-server", "https://dev.starsub1.xyz/proxgate");
            builder.redirectErrorStream(true);
            builder.environment().put("HOME", getFilesDir().getAbsolutePath());
            builder.environment().put("TMPDIR", getCacheDir().getAbsolutePath());
            final Process process = builder.start();
            engine = process;
            logThread = new Thread(new Runnable() {
                @Override
                public void run() {
                    try (BufferedReader reader = new BufferedReader(
                            new InputStreamReader(process.getInputStream()))) {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            Log.i(TAG, line);
                        }
                    } catch (Exception ignored) {
                    }
                }
            }, "proxgate-log");
            logThread.setDaemon(true);
            logThread.start();
        } catch (Exception e) {
            Log.e(TAG, "cannot start the engine", e);
        }
    }

    private void stopEngine() {
        Process process = engine;
        engine = null;
        if (process == null) return;
        try {
            process.destroy();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                process.waitFor(1, java.util.concurrent.TimeUnit.SECONDS);
            }
            if (process.isAlive()) process.destroyForcibly();
        } catch (Exception ignored) {
        }
    }

    @Override
    public void onDestroy() {
        stopEngine();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
