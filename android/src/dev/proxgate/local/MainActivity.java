package dev.proxgate.local;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Log;
import android.view.View;
import android.view.Window;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

public class MainActivity extends Activity {
    private static final String TAG = "ProxGateLocal";
    private static final int PORT = 18787;
    private static final String LOCAL_URL = "http://127.0.0.1:" + PORT + "/";
    private WebView webView;
    private volatile boolean destroyed = false;
    private static final String LOADING_HTML =
            "<!doctype html><html lang='fa' dir='rtl'><head><meta charset='utf-8'>" +
            "<meta name='viewport' content='width=device-width,initial-scale=1'></head>" +
            "<body style='margin:0;background:#070d14;color:#e9f1fa;font-family:Tahoma,Arial,sans-serif;" +
            "display:flex;align-items:center;justify-content:center;min-height:100vh;text-align:center'>" +
            "<div style='padding:24px'><div style='width:54px;height:54px;margin:0 auto 14px;border-radius:16px;" +
            "border:3px solid #243246;border-top-color:#2dd4bf;animation:sp 1s linear infinite'></div>" +
            "<div style='font-size:15px;font-weight:bold'>در حال آماده‌سازی هستهٔ تست…</div>" +
            "<div style='color:#8ba0b8;font-size:12px;margin-top:8px'>لحظه‌ای صبر کنید</div>" +
            "<style>@keyframes sp{to{transform:rotate(360deg)}}</style></div></body></html>";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Window window = getWindow();
        window.setStatusBarColor(Color.parseColor("#070d14"));
        window.setNavigationBarColor(Color.parseColor("#070d14"));
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            window.getDecorView().setSystemUiVisibility(0);
        }

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#070d14"));
        webView.setOverScrollMode(View.OVER_SCROLL_NEVER);
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setSupportZoom(false);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);
        settings.setLoadWithOverviewMode(true);
        settings.setUseWideViewPort(true);
        settings.setMediaPlaybackRequiresUserGesture(true);
        WebView.setWebContentsDebuggingEnabled(false);
        webView.setWebChromeClient(new WebChromeClient());
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                String host = uri.getHost();
                if (uri.getScheme() != null && uri.getScheme().startsWith("http")
                        && ("127.0.0.1".equals(host) || "localhost".equals(host))) {
                    return false;
                }
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, uri));
                } catch (Exception ignored) {
                }
                return true;
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request != null && request.isForMainFrame()) {
                    showErrorPage("ارتباط با هستهٔ محلی برقرار نشد. برنامه را ببندید و دوباره باز کنید.");
                }
            }
        });
        webView.addJavascriptInterface(new Bridge(), "ProxGateAndroid");
        webView.loadDataWithBaseURL(null, LOADING_HTML, "text/html", "utf-8", null);
        setContentView(webView);

        requestNotificationPermission();
        startServerService();
        waitForServerAndLoad();
    }

    private void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            try {
                if (checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                        != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                    requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
                }
            } catch (Exception ignored) {
            }
        }
    }

    private void startServerService() {
        Intent intent = new Intent(this, ServerService.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }

    private void waitForServerAndLoad() {
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                boolean ready = false;
                for (int i = 0; i < 180 && !destroyed; i++) {
                    if (portOpen()) {
                        ready = true;
                        break;
                    }
                    try {
                        Thread.sleep(120);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                final boolean ok = ready;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (destroyed || webView == null) return;
                        if (ok) {
                            webView.loadUrl(LOCAL_URL);
                        } else {
                            showErrorPage("هستهٔ محلی در زمان مقرر بالا نیامد. برنامه را دوباره باز کنید.");
                        }
                    }
                });
            }
        }, "proxgate-wait");
        thread.setDaemon(true);
        thread.start();
    }

    private boolean portOpen() {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress("127.0.0.1", PORT), 300);
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            try {
                socket.close();
            } catch (Exception ignored) {
            }
        }
    }

    private void showErrorPage(String message) {
        if (webView == null) return;
        String html = "<!doctype html><html lang='fa' dir='rtl'><head><meta charset='utf-8'>" +
                "<meta name='viewport' content='width=device-width,initial-scale=1'></head>" +
                "<body style='margin:0;background:#070d14;color:#e9f1fa;font-family:Tahoma,Arial,sans-serif;" +
                "display:flex;align-items:center;justify-content:center;min-height:100vh;text-align:center'>" +
                "<div style='padding:24px;max-width:360px'><div style='font-size:16px;font-weight:bold;color:#f87171'>خطا</div>" +
                "<div style='margin-top:10px;font-size:13px;line-height:2;color:#cfe0f1'>" + message + "</div>" +
                "<div style='margin-top:14px;color:#8ba0b8;font-size:11px'>ProxGate Local</div></div></body></html>";
        webView.loadDataWithBaseURL(null, html, "text/html", "utf-8", null);
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        if (webView != null) {
            try {
                webView.stopLoading();
                webView.removeJavascriptInterface("ProxGateAndroid");
                webView.destroy();
            } catch (Exception ignored) {
            }
            webView = null;
        }
        if (isFinishing()) {
            try {
                stopService(new Intent(this, ServerService.class));
            } catch (Exception ignored) {
            }
        }
        super.onDestroy();
    }

    private void toastOnUi(final String text) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (!destroyed) Toast.makeText(MainActivity.this, text, Toast.LENGTH_SHORT).show();
            }
        });
    }

    private class Bridge {
        @JavascriptInterface
        public void copyText(final String text) {
            try {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("ProxGate", text));
                    toastOnUi("در کلیپ‌بورد کپی شد");
                }
            } catch (Exception e) {
                Log.w(TAG, "copy failed", e);
                toastOnUi("کپی ناموفق بود");
            }
        }

        @JavascriptInterface
        public void saveFile(final String rawName, final String content) {
            String name = rawName == null ? "proxgate.txt" : rawName.trim();
            name = name.replaceAll("[^A-Za-z0-9._-]", "_");
            if (name.isEmpty()) name = "proxgate.txt";
            try {
                byte[] bytes = (content == null ? "" : content).getBytes(StandardCharsets.UTF_8);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ContentValues values = new ContentValues();
                    values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
                    values.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
                    values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
                    Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                    if (uri == null) throw new IllegalStateException("cannot create download entry");
                    try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                        if (out == null) throw new IllegalStateException("cannot open output");
                        out.write(bytes);
                    }
                    toastOnUi("ذخیره شد در Downloads/" + name);
                } else {
                    File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                    if (dir == null) dir = getFilesDir();
                    if (!dir.exists()) dir.mkdirs();
                    File target = new File(dir, name);
                    try (FileOutputStream out = new FileOutputStream(target)) {
                        out.write(bytes);
                    }
                    toastOnUi("ذخیره شد: " + target.getAbsolutePath());
                }
            } catch (Exception e) {
                Log.e(TAG, "save failed", e);
                toastOnUi("ذخیرهٔ فایل ناموفق بود");
            }
        }

        @JavascriptInterface
        public void exitApp() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    try {
                        stopService(new Intent(MainActivity.this, ServerService.class));
                    } catch (Exception ignored) {
                    }
                    finishAndRemoveTask();
                }
            });
        }
    }
}
