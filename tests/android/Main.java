package app.prostir.kb;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Insets;
import android.graphics.Paint;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.Choreographer;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsAnimation;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.webkit.JavascriptInterface;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.TextView;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Хост повторює вебвʼю Telegram Android РІВНО в тому, що стосується клавіатури. Джерела:
 *   BotWebViewSheet.java — вікно (SOFT_INPUT_ADJUST_RESIZE), врізи (відступ знизу = клавіатура або
 *     навігація, і CONSUMED: до вебвʼю врізи не доходять), шапка
 *   BotWebViewContainer.java — `viewport_changed` з onSizeChanged контейнера (stable = true), міст,
 *     налаштування вебвʼю, `web_app_hide_keyboard`
 * Нічого від себе: якщо тут щось «покращити», установка перевірятиме не той клієнт.
 */
@SuppressLint("SetJavaScriptEnabled")
public final class Main extends Activity {
    private static final String BASE = "http://localhost:3000"; // `adb reverse`: порт раннера
    private static final int ACTION_BAR_DP = 56;

    private FrameLayout root;
    private FrameLayout container;
    private WebView web;
    private TextView header;
    private boolean loaded;
    private boolean pageLoaded;
    private int top;
    private String lastNative = "";
    private final JSONObject storage = new JSONObject();

    private float density() { return getResources().getDisplayMetrics().density; }
    private int dp(float v) { return (int) Math.ceil(v * density()); }

    // ── машинний годинник у кадрі: 20 клітинок = мс/8 (той самий, що в tests/ios/Host) ────────────

    private static final class Bits extends View {
        private final Paint paint = new Paint();
        Bits(Context c) { super(c); }
        @Override protected void onDraw(Canvas canvas) {
            long v = (System.currentTimeMillis() / 8) & ((1 << 20) - 1);
            float w = getWidth() / 20f;
            for (int i = 0; i < 20; i++) {
                paint.setColor(((v >> (19 - i)) & 1) == 1 ? Color.WHITE : 0xFF1F1F1F);
                canvas.drawRect(i * w, 0, (i + 1) * w, getHeight(), paint);
            }
        }
    }

    /** Щокадру: годинник і рамка вебвʼю в dp — у форматі, який читає tests/keyboard/analyze.py. */
    private void tick(View bits) {
        bits.invalidate();
        if (loaded) {
            float d = density();
            String s = String.format(Locale.US, "frame=%.1f:%.1f pres=%.1f:%.1f off=%.1f/%.1f content=0", container.getTop() / d, container.getHeight() / d,
                container.getTop() / d, container.getHeight() / d, web.getScrollY() / d, web.getScrollY() / d);
            if (!s.equals(lastNative)) { lastNative = s; log("N", s); }
        }
        Choreographer.getInstance().postFrameCallback(t -> tick(bits));
    }

    // ── журнал: рядки йдуть на мок-сервер, разом із рядками сторінки ─────────────────────────────

    private Handler net;
    private final StringBuilder lines = new StringBuilder();

    private void log(String kind, String text) {
        synchronized (lines) {
            lines.append(String.format(Locale.US, "%.1f %s %s\n", (double) System.currentTimeMillis(), kind, text));
        }
    }

    private final Runnable flush = new Runnable() {
        @Override public void run() {
            String body;
            synchronized (lines) { body = lines.toString(); lines.setLength(0); }
            if (!body.isEmpty()) {
                try {
                    HttpURLConnection c = (HttpURLConnection) new URL(BASE + "/__log").openConnection();
                    c.setRequestMethod("POST");
                    c.setDoOutput(true);
                    try (OutputStream o = c.getOutputStream()) { o.write(body.getBytes(StandardCharsets.UTF_8)); }
                    c.getResponseCode();
                    c.disconnect();
                } catch (Exception ignored) { /* наступна порція спробує знову */ }
            }
            net.postDelayed(this, 200);
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        HandlerThread t = new HandlerThread("log");
        t.start();
        net = new Handler(t.getLooper());
        net.post(flush);

        Window w = getWindow();
        w.addFlags(WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN | WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        WindowManager.LayoutParams p = w.getAttributes();
        p.softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE;
        p.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
        w.setAttributes(p);
        w.setStatusBarColor(Color.TRANSPARENT);
        w.setNavigationBarColor(Color.TRANSPARENT);

        root = new FrameLayout(this);
        root.setBackgroundColor(0xFF06050E);
        root.setFitsSystemWindows(true);
        root.setSystemUiVisibility(View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);

        header = new TextView(this);
        header.setText("Prostirbot");
        header.setTextColor(Color.WHITE);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(56), 0, 0, 0);
        root.addView(header, new FrameLayout.LayoutParams(-1, dp(ACTION_BAR_DP), Gravity.TOP));
        Bits bits = new Bits(this);
        root.addView(bits, new FrameLayout.LayoutParams(-1, dp(12), Gravity.TOP));

        container = new FrameLayout(this) {
            @Override protected void onSizeChanged(int cw, int ch, int ow, int oh) {
                super.onSizeChanged(cw, ch, ow, oh);
                reportViewport();
            }
        };
        root.addView(container, new FrameLayout.LayoutParams(-1, -1, Gravity.TOP));
        web = new WebView(this) {
            @Override public boolean dispatchTouchEvent(MotionEvent e) {
                if (e.getActionMasked() == MotionEvent.ACTION_DOWN) log("TOUCH", String.format(Locale.US, "x=%.1f y=%.1f", e.getX() / density(), e.getY() / density()));
                return super.dispatchTouchEvent(e);
            }
        };
        setup(web);
        container.addView(web, new FrameLayout.LayoutParams(-1, -1));

        root.setOnApplyWindowInsetsListener((v, in) -> {
            Insets bars = in.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            int ime = in.getInsets(WindowInsets.Type.ime()).bottom;
            int keyboard = ime > bars.bottom && ime > dp(20) ? ime : 0;
            // Для analyze.py — висота клавіатури над тим самим низом, де закінчується вебвʼю (без смуги навігації).
            log("KB", String.format(Locale.US, "willChange h=%.1f", Math.max(0, keyboard - bars.bottom) / density()));
            FrameLayout.LayoutParams h = (FrameLayout.LayoutParams) header.getLayoutParams();
            FrameLayout.LayoutParams c = (FrameLayout.LayoutParams) container.getLayoutParams();
            FrameLayout.LayoutParams b = (FrameLayout.LayoutParams) bits.getLayoutParams();
            h.topMargin = bars.top;
            top = c.topMargin = bars.top + dp(ACTION_BAR_DP);
            b.topMargin = top - dp(18);
            b.leftMargin = b.rightMargin = dp(20);
            header.setLayoutParams(h);
            container.setLayoutParams(c);
            bits.setLayoutParams(b);
            root.setPadding(bars.left, 0, bars.right, Math.max(keyboard, bars.bottom));
            if (!loaded) { loaded = true; root.post(this::load); }
            return WindowInsets.CONSUMED;
        });
        // Лише запис: де клавіатура НАСПРАВДІ в кожному кадрі свого руху (вебвʼю стискається одразу).
        root.setWindowInsetsAnimationCallback(new WindowInsetsAnimation.Callback(WindowInsetsAnimation.Callback.DISPATCH_MODE_CONTINUE_ON_SUBTREE) {
            @Override public WindowInsets onProgress(WindowInsets in, List<WindowInsetsAnimation> running) {
                log("IME", String.format(Locale.US, "%.1f", in.getInsets(WindowInsets.Type.ime()).bottom / density()));
                return in;
            }
            @Override public void onEnd(WindowInsetsAnimation a) { log("IME", "end"); }
        });
        setContentView(root);
        tick(bits);
    }

    /** «Назад» з відкритою клавіатурою забирає вона сама; сюди доходить лише зайвий — застосунок не закриваємо. */
    @Override public void onBackPressed() { log("BACK", "дійшов до застосунку"); }

    private void load() {
        Intent i = getIntent();
        String nav = i.getStringExtra("nav") == null ? "" : i.getStringExtra("nav");       // уже percent-encoded
        String opts = i.getStringExtra("opts") == null ? "" : i.getStringExtra("opts");
        String user = "{\"id\":111222333,\"first_name\":\"Test\",\"username\":\"tester\",\"language_code\":\"uk\"}";
        String init = "user=" + enc(user) + "&auth_date=" + (System.currentTimeMillis() / 1000) + "&hash=mock";
        String theme = "{\"bg_color\":\"#000000\",\"text_color\":\"#ffffff\",\"secondary_bg_color\":\"#1c1c1d\"}";
        float d = density();
        log("INFO", String.format(Locale.US, "екран %.1fx%.1f top=%.1f density=%.3f Android %s %s WebView %s", root.getWidth() / d, root.getHeight() / d, top / d, d,
            Build.VERSION.RELEASE, Build.MODEL, WebView.getCurrentWebViewPackage() == null ? "?" : WebView.getCurrentWebViewPackage().versionName));
        web.loadUrl(BASE + "/?kbnav=" + nav + "&kbopts=" + opts + "#tgWebAppData=" + enc(init) + "&tgWebAppVersion=9.6&tgWebAppPlatform=android&tgWebAppThemeParams=" + enc(theme));
    }

    private static String enc(String s) {
        try { return URLEncoder.encode(s, "UTF-8").replace("+", "%20"); } catch (Exception e) { return s; }
    }

    private void setup(WebView v) {
        WebView.setWebContentsDebuggingEnabled(true);
        v.setBackgroundColor(Color.BLACK);
        v.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        v.setVerticalScrollBarEnabled(false);
        WebSettings s = v.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setSupportMultipleWindows(true);
        s.setAllowFileAccess(false);
        s.setTextSize(WebSettings.TextSize.NORMAL);
        v.addJavascriptInterface(new Bridge(), "TelegramWebviewProxy");
        v.setWebViewClient(new WebViewClient() {
            @Override public void onPageFinished(WebView x, String url) { pageLoaded = true; log("LOADED", ""); reportViewport(); }
            @Override public void onReceivedError(WebView x, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) log("NAVFAIL", String.valueOf(e.getDescription()));
            }
            @Override public boolean onRenderProcessGone(WebView x, RenderProcessGoneDetail d) { log("CRASH", "процес сторінки впав: " + d.didCrash()); return true; }
        });
    }

    // BotWebViewContainer.invalidateViewPortHeight(true)
    private void reportViewport() {
        if (!pageLoaded || container == null) return;
        event("viewport_changed", String.format(Locale.US, "{height:%.4f,is_state_stable:true,is_expanded:true}", container.getHeight() / density()));
    }

    private void event(String name, String json) {
        web.evaluateJavascript("window.Telegram && window.Telegram.WebView && window.Telegram.WebView.receiveEvent('" + name + "', " + json + ");", null);
    }

    private final class Bridge {
        @JavascriptInterface public void postEvent(String name, String data) { runOnUiThread(() -> handle(name, data)); }
        /** Рядки сторінки — тим самим журналом: порядок і годинник спільні. */
        @JavascriptInterface public void trace(String text) { synchronized (lines) { lines.append(text); } }
    }

    private void handle(String name, String data) {
        try {
            // SDK шле `JSON.stringify(data)`: для подій без даних це `""`, а не обʼєкт.
            JSONObject j = data != null && data.startsWith("{") ? new JSONObject(data) : new JSONObject();
            switch (name) {
                case "web_app_request_viewport": reportViewport(); break;
                case "web_app_request_safe_area": event("safe_area_changed", "{left:0,top:0,right:0,bottom:0}"); break;
                case "web_app_request_content_safe_area": event("content_safe_area_changed", "{left:0,top:0,right:0,bottom:0}"); break;
                case "web_app_request_theme": event("theme_changed", "{theme_params:{bg_color:\"#000000\",text_color:\"#ffffff\"}}"); break;
                case "web_app_set_background_color": root.setBackgroundColor(Color.parseColor(j.optString("color")) | 0xFF000000); log("BG", j.optString("color")); break;
                case "web_app_hide_keyboard": {
                    log("KB", "web_app_hide_keyboard");
                    View f = getCurrentFocus();
                    if (f != null) ((InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE)).hideSoftInputFromWindow(f.getWindowToken(), 0);
                    break;
                }
                case "web_app_invoke_custom_method": custom(j); break;
                default: break;
            }
        } catch (Exception e) { log("BRIDGE", name + ": " + e); }
    }

    /** CloudStorage: застосунок тримає там сесію, без відповіді старт чекав би тайм-ауту. */
    private void custom(JSONObject j) throws Exception {
        JSONObject p = j.optJSONObject("params");
        if (p == null) p = new JSONObject();
        String result = "true";
        switch (j.optString("method")) {
            case "saveStorageValue": storage.put(p.optString("key"), p.optString("value")); break;
            case "getStorageValues": {
                JSONObject out = new JSONObject();
                JSONArray k = p.optJSONArray("keys");
                for (int i = 0; k != null && i < k.length(); i++) out.put(k.getString(i), storage.optString(k.getString(i), ""));
                result = out.toString();
                break;
            }
            case "getStorageKeys": result = storage.names() == null ? "[]" : storage.names().toString(); break;
            case "deleteStorageValues": {
                JSONArray k = p.optJSONArray("keys");
                for (int i = 0; k != null && i < k.length(); i++) storage.remove(k.getString(i));
                break;
            }
            default: break;
        }
        event("custom_method_invoked", "{req_id:\"" + j.optString("req_id") + "\",result:" + result + "}");
    }
}
