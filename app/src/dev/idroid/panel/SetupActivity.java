// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.Locale;

/**
 * The first-run guide: what a user who has only this app needs before iOS starts. This
 * device (can it run iOS at all), its GPU, Android's limits on an app's processes, the
 * firmware (downloaded from Apple's servers, DownloadService) and what the first start is
 * like. MainActivity opens it while Setup.needed says so.
 */
public final class SetupActivity extends Activity {
    private enum Step { WELCOME, DEVICE, GPU, BACKGROUND, FIRMWARE, FIRST_BOOT }

    private static final int WHITE = 0xFFF5F5F7, GREY = 0xFF8E8E93, GREEN = 0xFF3DDC84, AMBER = 0xFFFFB340,
            RED = 0xFFFF453A, CARD = 0xFF1C1C1E;

    private Step step = Step.WELCOME;
    private final Handler main = new Handler(Looper.getMainLooper());
    private TextView stepLabel, title;
    private LinearLayout body;
    private ScrollView scroll;
    private Button back, next;

    /** The GPU's answer, once asked (it takes a few seconds), and the device it was asked for: a watch's can differ. */
    private static Gpu.Probe gpu;
    private static Device gpuFor;
    private static boolean probing;

    // The firmware step's moving parts, updated in place while a download runs.
    private ProgressBar progress;
    private TextView progressText, progressDetail;
    private String firmwareShape;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.BLACK);
        int pad = dp(24);
        root.setPadding(pad, dp(32), pad, dp(16));

        stepLabel = text(root, "", 13, GREY);
        title = text(root, "", 28, WHITE);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setPadding(0, dp(4), 0, dp(16));

        scroll = new ScrollView(this);
        body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(body);
        root.addView(scroll, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1));

        LinearLayout bar = new LinearLayout(this);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(0, dp(12), 0, 0);
        back = new Button(this);
        back.setText(R.string.back);
        back.setOnClickListener(v -> go(Step.values()[step.ordinal() - 1]));
        flat(back);
        bar.addView(back);
        bar.addView(new View(this), new LinearLayout.LayoutParams(0, 1, 1));
        next = new Button(this);
        primary(next);
        bar.addView(next);
        root.addView(bar);
        setContentView(root);

        if (saved != null) step = Step.valueOf(saved.getString("step", Step.WELCOME.name()));
        else if (DownloadService.running()) step = Step.FIRMWARE;
        else if (Kernel.hasFirmware(this) && Setup.phantom(this) == Setup.Phantom.ON) step = Step.BACKGROUND;
        UpdateCheck.onLaunch(this);  // a newer release on GitHub: offered in a dialog
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putString("step", step.name());
    }

    @Override
    protected void onResume() {
        super.onResume();
        render();  // what the user did elsewhere (Settings) shows on coming back
        main.post(tick);
    }

    @Override
    protected void onPause() {
        main.removeCallbacks(tick);
        super.onPause();
    }

    private int ticks;
    private Setup.Phantom shownPhantom;

    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            if (step == Step.FIRMWARE) {
                if (!firmwareShape().equals(firmwareShape)) render();
                else updateProgress();
            } else if (step == Step.BACKGROUND && ++ticks % 2 == 0) {
                // Lifted with ADB while the page is open: it says so without a round trip.
                if (Setup.phantom(SetupActivity.this) != shownPhantom) render();
            }
            main.postDelayed(this, 500);
        }
    };

    private void go(Step s) {
        step = s;
        render();
        scroll.scrollTo(0, 0);
    }

    private void render() {
        body.removeAllViews();
        progress = null;
        int n = step.ordinal(), of = Step.values().length - 1;
        stepLabel.setText(n == 0 ? "" : getString(R.string.setup_step, n, of));
        back.setVisibility(n == 0 ? View.INVISIBLE : View.VISIBLE);
        next.setText(R.string.next);
        next.setEnabled(true);
        next.setOnClickListener(v -> go(Step.values()[step.ordinal() + 1]));
        switch (step) {
            case WELCOME: welcome(); break;
            case DEVICE: device(); break;
            case GPU: gpu(); break;
            case BACKGROUND: background(); break;
            case FIRMWARE: firmware(); break;
            case FIRST_BOOT: firstBoot(); break;
        }
        next.setAlpha(next.isEnabled() ? 1 : 0.4f);
    }

    // ---- the steps ----

    private void welcome() {
        title.setText(words(getText(R.string.welcome_title)));
        text(body, getString(R.string.welcome_body, Setup.bytes(FirmwareDownload.total(this))), 16, WHITE);
        next.setText(R.string.welcome_start);
    }

    private void device() {
        title.setText(words(getText(R.string.device_title)));
        text(body, getText(R.string.device_body), 16, WHITE);
        boolean ok = true;

        Setup.CpuCheck cpu = Setup.checkCpu();
        String missing = cpu.missingRequired;
        ok &= missing == null;
        if (missing != null) {
            item(R.string.device_cpu, missing.isEmpty() ? getString(R.string.device_cpu_not64)
                    : getString(R.string.device_cpu_bad, missing), RED);
        } else if (cpu.emulated != null) {
            item(R.string.device_cpu, getString(R.string.device_cpu_emulated, cpu.emulated), AMBER);
        } else {
            item(R.string.device_cpu, getString(R.string.device_cpu_ok), GREEN);
        }

        boolean kernel = Setup.kernelOk(cpu.pauth);
        ok &= kernel;
        String release = Setup.kernelRelease();
        String shortRelease = release.split("-")[0];
        String kernelText;
        if (kernel)
            kernelText = getString(R.string.device_kernel_ok, shortRelease);
        else if (Boolean.TRUE.equals(cpu.pauth))
            kernelText = getString(R.string.device_kernel_bad_pac);
        else
            kernelText = getString(R.string.device_kernel_bad, shortRelease,
                    "5." + Setup.kernelMinor(cpu.pauth));
        item(R.string.device_kernel, kernelText, kernel ? GREEN : RED);

        long mem = Setup.totalMemory(this);
        double gib = mem / (double) (1L << 30);
        int sold = 32;  // as sold: the size the device's memory is sold as, above what the system reports
        for (int g : new int[] {2, 3, 4, 6, 8, 10, 12, 16, 18, 20, 24}) if (g >= gib) { sold = g; break; }
        String memText = sold + " GB";
        boolean memOk = mem >= Setup.MEMORY_RECOMMENDED;
        item(R.string.device_memory, getString(memOk ? R.string.device_memory_ok : R.string.device_memory_low, memText),
                memOk ? GREEN : AMBER);

        // Enough for a download, or only for an IPSW already on the phone (amber), or neither.
        boolean storage = Setup.storageOk(this), storageLocal = Setup.storageOkLocal(this);
        ok &= storageLocal;
        String free = Setup.bytes(Setup.freeStorage(this));
        item(R.string.device_storage, Kernel.hasFirmware(this) ? getString(R.string.device_storage_installed, free)
                : storage ? getString(R.string.device_storage_ok, free)
                : storageLocal ? getString(R.string.device_storage_local, free, Setup.bytes(Setup.storageNeeded(this)))
                : getString(R.string.device_storage_low, free, Setup.bytes(Setup.storageNeededLocal(this))),
                storage ? GREEN : storageLocal ? AMBER : RED);

        if (!ok) {
            boolean onlySpace = missing == null && kernel;
            if (onlySpace) button(body, getString(R.string.retry), v -> render());
            else text(body, getString(R.string.device_unsupported), 16, RED);
        }
        next.setEnabled(ok);
    }

    private void gpu() {
        title.setText(words(getText(R.string.gpu_title)));
        text(body, getString(R.string.gpu_body), 16, WHITE);
        if (gpuFor != Device.current(this) && !probing) gpu = null;
        if (gpu == null) {
            ProgressBar spinner = new ProgressBar(this);
            spinner.setIndeterminateTintList(ColorStateList.valueOf(GREEN));
            body.addView(spinner, wrap(dp(16)));
            text(body, getString(R.string.gpu_checking), 15, GREY);
            next.setEnabled(false);
            if (!probing) {
                probing = true;
                final android.content.Context app = getApplicationContext();
                final Device asked = Device.current(this);
                new Thread(() -> {
                    Gpu.Probe p = Gpu.probe(app);
                    main.post(() -> {
                        gpu = p;
                        gpuFor = asked;
                        probing = false;
                        if (step == Step.GPU && !isFinishing()) render();
                    });
                }, "gpu probe").start();
            }
            return;
        }
        int what = gpu == Gpu.Probe.YES ? R.string.gpu_ok : gpu == Gpu.Probe.APPS ? R.string.gpu_apps
                : gpu == Gpu.Probe.NO_HOST ? R.string.gpu_no_host : R.string.gpu_refused;
        item(R.string.gpu_title, getString(what), gpu == Gpu.Probe.YES || gpu == Gpu.Probe.APPS ? GREEN : AMBER);
        if (gpu != Gpu.Probe.YES && gpu != Gpu.Probe.APPS) {
            String detail = Gpu.probeDetail(this, gpu);
            text(body, detail, 14, GREY);
            Button copy = button(body, getString(R.string.gpu_copy), null);
            copy.setOnClickListener(v -> {
                getSystemService(ClipboardManager.class).setPrimaryClip(
                        ClipData.newPlainText(getString(R.string.gpu_title), detail));
                copy.setText(R.string.phantom_copied);
            });
        }
    }

    private void background() {
        title.setText(words(getText(R.string.background_title)));
        text(body, getString(R.string.background_body), 16, WHITE);

        Setup.Phantom p = Setup.phantom(this);
        shownPhantom = p;
        switch (p) {
            case NONE: item(R.string.phantom_item, getString(R.string.phantom_not_needed), GREEN); break;
            case OFF: item(R.string.phantom_item, getString(R.string.phantom_off), GREEN); break;
            case ADB: item(R.string.phantom_item, getString(R.string.phantom_adb_confirmed), GREEN); break;
            case ON: item(R.string.phantom_item, getString(R.string.phantom_on), RED); break;
        }
        if (p == Setup.Phantom.ON) {
            // Android 14 has a switch for it in Developer options (some 13s too); 12 only ADB.
            if (Build.VERSION.SDK_INT >= 33) {
                if (!Setup.developerOptions(this)) {
                    text(body, getText(R.string.phantom_how_devoptions), 15, WHITE);
                    button(body, getString(R.string.phantom_open_about), v -> open(Settings.ACTION_DEVICE_INFO_SETTINGS));
                } else {
                    text(body, getText(R.string.phantom_how_settings), 15, WHITE);
                    button(body, getString(R.string.phantom_open_devoptions),
                            v -> open(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
                }
                text(body, getString(R.string.phantom_how_adb_fallback), 15, GREY);
            } else {
                text(body, getString(R.string.phantom_how_adb), 15, WHITE);
            }
            String maker = Build.MANUFACTURER.toLowerCase(Locale.ROOT);
            if (maker.contains("xiaomi") || maker.contains("redmi") || maker.contains("poco"))
                text(body, getText(R.string.phantom_adb_xiaomi), 15, AMBER);
            code(Setup.PHANTOM_ADB_COMMANDS);
            LinearLayout row = new LinearLayout(this);
            Button copy = button(row, getString(R.string.phantom_copy), null);
            copy.setOnClickListener(v -> {
                getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("adb", Setup.PHANTOM_ADB_COMMANDS));
                copy.setText(R.string.phantom_copied);
            });
            button(row, getString(R.string.phantom_did_adb), v -> {
                Setup.phantomLiftedWithAdb(this);
                render();
            });
            body.addView(row);
            text(body, getString(R.string.phantom_adb_note), 13, GREY);
        }

        boolean battery = Setup.batteryUnrestricted(this);
        item(R.string.battery_item, getString(battery ? R.string.battery_off : R.string.battery_on), battery ? GREEN : AMBER);
        if (!battery)
            button(body, getString(R.string.battery_allow), v -> {
                try {
                    startActivity(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                            Uri.parse("package:" + getPackageName())));
                } catch (RuntimeException e) {
                    open(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS);
                }
            });
        String vendor = Build.MANUFACTURER.toLowerCase(Locale.ROOT);
        for (String m : new String[] {"xiaomi", "redmi", "huawei", "honor", "oppo", "vivo", "realme", "oneplus", "meizu"})
            if (vendor.contains(m)) {
                text(body, getString(R.string.vendor_hint), 13, GREY);
                break;
            }
        next.setEnabled(p != Setup.Phantom.ON);
    }

    /** What the firmware step looks like, other than its numbers: rebuilt when this changes. */
    private String firmwareShape() {
        FirmwareDownload.Status s = FirmwareDownload.status;
        return Kernel.hasFirmware(this) + "/" + FirmwareDownload.downloaded(this) + "/" + DownloadService.running()
                + "/" + (s.phase == FirmwareDownload.Phase.FAILED) + "/" + DownloadService.installing()
                + "/" + FirmwareInstall.status.phase + "/" + DownloadService.localRunning()
                + "/" + (FirmwareDownload.have(this) == 0);
    }

    /** The install's step, in words (the notification shows it too). */
    static String installStep(android.content.Context c) {
        String step = FirmwareInstall.stepName();
        if (step == null) return c.getString(R.string.install_starting);
        switch (step) {
            case "system": return c.getString(R.string.install_system);
            case "cryptex": return c.getString(R.string.install_cryptex);
            case "cache": return c.getString(R.string.install_cache);
            case "registry": return c.getString(R.string.install_registry);
            default: return c.getString(R.string.install_data);
        }
    }

    private void firmware() {
        title.setText(words(getText(R.string.firmware_title)));
        firmwareShape = firmwareShape();
        if (Kernel.hasFirmware(this)) {
            item(R.string.firmware_title, getString(R.string.firmware_installed), GREEN);
            return;
        }
        next.setEnabled(false);
        String total = Setup.bytes(FirmwareDownload.total(this));
        Device device = Device.current(this);
        text(body, getString(R.string.firmware_body, device.version, device.build, device.name, total, device.system), 16, WHITE);
        if (DownloadService.localRunning()) {
            text(body, getString(R.string.local_install), 15, WHITE);
            progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
            progress.setMax(1000);
            body.addView(progress, wrap(dp(20)));
            progressText = text(body, "", 15, WHITE);
            progressDetail = text(body, "", 14, GREY);
            button(body, getString(R.string.local_cancel), v -> DownloadService.pause(this));
            updateProgress();
            return;
        }
        if (!DownloadService.running() && !FirmwareDownload.downloaded(this)
                && FirmwareDownload.have(this) == 0 && Setup.storageOkLocal(this)) {
            if (FirmwareInstall.status.phase == FirmwareInstall.Phase.FAILED && !FirmwareDownload.downloaded(this))
                text(body, getString(R.string.install_failed, FirmwareInstall.status.error), 15, RED);
            button(body, getString(R.string.local_open), v -> {
                Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);
                pick.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                startActivityForResult(pick, 42);
            });
            text(body, getString(R.string.local_hint), 14, GREY);
        }
        if (FirmwareDownload.downloaded(this)) {
            // Downloaded: made into the root on this device (FirmwareInstall), which takes minutes.
            item(R.string.firmware_title, getString(R.string.firmware_downloaded), GREEN);
            text(body, getString(R.string.install_body), 15, WHITE);
            if (DownloadService.installing() || DownloadService.running()) {
                progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
                progress.setMax(1000);
                progress.setProgressTintList(ColorStateList.valueOf(GREEN));
                body.addView(progress, wrap(dp(20)));
                progressText = text(body, "", 15, WHITE);
                progressDetail = text(body, "", 14, GREY);
                updateProgress();
            } else {
                if (FirmwareInstall.status.phase == FirmwareInstall.Phase.FAILED)
                    text(body, getString(R.string.install_failed, FirmwareInstall.status.error), 15, RED);
                button(body, getString(R.string.install_start), v -> {
                    DownloadService.start(this);
                    FirmwareInstall.status.phase = FirmwareInstall.Phase.RUNNING;
                    main.postDelayed(this::render, 100);
                });
                button(body, getString(R.string.firmware_delete), v -> {
                    FirmwareDownload.delete(this);
                    render();
                });
            }
            return;
        }
        boolean running = DownloadService.running();
        if (!running && getSystemService(ConnectivityManager.class).isActiveNetworkMetered())
            text(body, getString(R.string.firmware_metered, total), 15, AMBER);

        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setMax(1000);
        progress.setProgressTintList(ColorStateList.valueOf(GREEN));
        body.addView(progress, wrap(dp(20)));
        progressText = text(body, "", 15, WHITE);
        progressDetail = text(body, "", 14, GREY);
        updateProgress();

        if (running) {
            button(body, getString(R.string.firmware_pause), v -> DownloadService.pause(this));
        } else if (!Setup.storageOk(this)) {
            text(body, getString(R.string.device_storage_low, Setup.bytes(Setup.freeStorage(this)),
                    Setup.bytes(Setup.storageNeeded(this))), 15, RED);
            button(body, getString(R.string.retry), v -> render());
        } else {
            boolean started = FirmwareDownload.have(this) > 0;
            button(body, getString(started ? R.string.firmware_resume : R.string.firmware_download), v -> {
                if (Build.VERSION.SDK_INT >= 33
                        && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
                    requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 1);
                DownloadService.start(this);
                FirmwareDownload.status.phase = FirmwareDownload.Phase.CONNECTING;
                main.postDelayed(this::render, 100);
            });
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == 42 && result == RESULT_OK && data != null && data.getData() != null
                && !DownloadService.running() && !Kernel.hasFirmware(this)
                && !FirmwareDownload.downloaded(this) && FirmwareDownload.have(this) == 0
                && Setup.storageOkLocal(this)) {
            DownloadService.startLocal(this, data.getData());
            main.postDelayed(this::render, 100);
        }
    }

    private void updateProgress() {
        if (progress == null) return;
        if (FirmwareDownload.downloaded(this) || DownloadService.localRunning()) {
            FirmwareInstall.Status i = FirmwareInstall.status;
            boolean on = DownloadService.installing();
            int permille = on ? (int) (i.done * 1000 / FirmwareInstall.total()) : 0;
            progress.setProgress(permille);
            progressText.setText(on ? installStep(this) + " · " + permille / 10 + " %" : "");
            progressDetail.setText(on && i.rate > 0
                    ? getString(R.string.time_left, Setup.duration(this, (long) ((FirmwareInstall.total() - i.done) / i.rate)))
                    : on ? getString(R.string.install_keep_open) : "");
            progressDetail.setTextColor(GREY);
            return;
        }
        FirmwareDownload.Status s = FirmwareDownload.status;
        boolean running = DownloadService.running();
        long done = running ? s.done : FirmwareDownload.have(this);
        progress.setProgress((int) (done * 1000 / FirmwareDownload.total(this)));
        progressText.setText(getString(R.string.firmware_progress, Setup.bytes(done), Setup.bytes(FirmwareDownload.total(this))));
        String detail = "";
        int color = GREY;
        switch (s.phase) {
            case CONNECTING: detail = getString(R.string.firmware_connecting); break;
            case DOWNLOADING:
                if (s.speed > 0) detail = getString(R.string.firmware_speed, Setup.bytes((long) s.speed),
                        Setup.duration(this, (long) ((FirmwareDownload.total(this) - done) / s.speed)));
                break;
            case WAITING: detail = getString(R.string.firmware_waiting, s.retryIn); color = AMBER; break;
            case VERIFYING: detail = getString(R.string.firmware_verifying); break;
            case PAUSED: detail = getString(R.string.firmware_paused); break;
            case FAILED:
                detail = getString(R.string.firmware_error, s.noSpace ? getString(R.string.firmware_no_space) : s.error);
                color = RED;
                break;
            default: break;
        }
        progressDetail.setText(detail);
        progressDetail.setTextColor(color);
    }

    private void firstBoot() {
        title.setText(words(getText(R.string.first_boot_title)));
        text(body, getText(R.string.first_boot_body), 16, WHITE);
        boolean firmware = Kernel.hasFirmware(this);
        if (!firmware) text(body, getString(R.string.first_boot_no_firmware), 15, RED);
        next.setText(words(getText(R.string.first_boot_start)));
        next.setEnabled(firmware);
        next.setOnClickListener(v -> {
            Setup.markDone(this);
            startActivity(new Intent(this, MainActivity.class));
            finish();
        });
    }

    // ---- views ----

    private void open(String action) {
        try {
            startActivity(new Intent(action));
        } catch (RuntimeException e) {
            startActivity(new Intent(Settings.ACTION_SETTINGS));
        }
    }

    private int dp(float v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private LinearLayout.LayoutParams wrap(int top) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = top;
        return lp;
    }

    /** The guide's words, for the device the app is now (Device.words). */
    private CharSequence words(CharSequence s) {
        return Device.current(this).words(s);
    }

    private TextView text(LinearLayout parent, CharSequence s, float sp, int color) {
        TextView t = new TextView(this);
        t.setText(words(s));
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        t.setLineSpacing(0, 1.2f);
        parent.addView(t, wrap(parent == body ? dp(12) : 0));
        return t;
    }

    /** A line of the checks: a mark in the colour of the verdict, what was checked, the finding. */
    private void item(int label, String finding, int color) {
        LinearLayout row = new LinearLayout(this);
        TextView mark = new TextView(this);
        mark.setText(color == GREEN ? "✓" : color == RED ? "✕" : "!");
        mark.setTextColor(color);
        mark.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        mark.setTypeface(Typeface.DEFAULT_BOLD);
        mark.setMinWidth(dp(28));
        row.addView(mark);
        LinearLayout words = new LinearLayout(this);
        words.setOrientation(LinearLayout.VERTICAL);
        TextView l = new TextView(this);
        l.setText(words(getText(label)));
        l.setTextColor(WHITE);
        l.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        l.setTypeface(Typeface.DEFAULT_BOLD);
        words.addView(l);
        TextView f = new TextView(this);
        f.setText(words(finding));
        f.setTextColor(color == GREEN ? GREY : color);
        f.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        words.addView(f);
        row.addView(words, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        body.addView(row, wrap(dp(16)));
    }

    private void code(String s) {
        TextView t = text(body, s, 12, WHITE);
        t.setTypeface(Typeface.MONOSPACE);
        t.setTextIsSelectable(true);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(CARD);
        bg.setCornerRadius(dp(8));
        t.setBackground(bg);
        t.setPadding(dp(12), dp(10), dp(12), dp(10));
    }

    private Button button(LinearLayout parent, String label, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(words(label));
        b.setAllCaps(false);
        b.setOnClickListener(click);
        b.setBackgroundTintList(ColorStateList.valueOf(CARD));
        b.setTextColor(GREEN);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(8);
        lp.rightMargin = dp(8);
        parent.addView(b, lp);
        return b;
    }

    private void primary(Button b) {
        b.setAllCaps(false);
        b.setBackgroundTintList(ColorStateList.valueOf(GREEN));
        b.setTextColor(Color.BLACK);
        b.setMinWidth(dp(120));
    }

    private void flat(Button b) {
        b.setAllCaps(false);
        b.setBackgroundTintList(ColorStateList.valueOf(Color.BLACK));
        b.setTextColor(GREY);
    }
}
