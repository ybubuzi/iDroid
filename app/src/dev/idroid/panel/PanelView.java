// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.app.Activity;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Rect;
import android.graphics.RectF;
import android.os.Build;
import android.os.Looper;
import android.os.SystemClock;
import android.view.Choreographer;
import android.view.Display;
import android.view.MotionEvent;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.Window;
import android.view.WindowManager;

import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The phone's front: the panel showing what iOS presents, as large as this screen takes it
 * (the whole screen where the two have the same shape). Touches go to the digitizer; one
 * beside the panel, where the shapes differ, enters it at its edge, and a finger coming in
 * over the rim of this screen is at the panel's edge (how iOS tells edge swipes such as
 * the one that goes Home). If iOS turns the panel off, a touch is the side button.
 *
 * While iOS is not there the panel shows the boot animation instead. It starts when iOS
 * has been missing for a moment (so not when the app comes back to a running system), plays
 * its story once and holds its last picture, and stays until iOS's Home Screen is up, so
 * iOS's own boot screen (the Apple logo) never shows; then the panel fades in over it. A touch
 * then cuts the story short.
 *
 * When the Home Screen is up: iOS says it has finished starting (onReady), and the Apple logo
 * still stands, still, for a second or so. Then iOS takes it away, moving: the frames that
 * come after the word are that, and when they stop (or after a while, if the Home Screen
 * keeps moving) the Home Screen is there.
 */
final class PanelView extends SurfaceView implements SurfaceHolder.Callback, PanelLink.Listener {
    /** The panel's shape until the first frame says otherwise (iPhone14,7). */
    private volatile int requestedHz;
    private final float defaultAspect;
    /**
     * A watch: its panel is small, as a watch's is, with round corners, in a case (WatchCase).
     * It is drawn a whole number of times its own pixels, the most that leaves WATCH_FILL of
     * this screen's width to it (the case and the crown take the rest): twice on a phone, so
     * every watch is about as large as the largest is in the hand, and sharp.
     */
    private final boolean watch;
    private static final float WATCH_FILL = 0.70f;
    static final float WATCH_CORNER = 0.2f;
    private volatile float pixelScale;  // this screen's pixels for one of the panel's
    private Runnable onLayout;
    private final android.graphics.Path outline = new android.graphics.Path();  // guarded by lock
    /**
     * A watch seen from an angle (WatchCase turns it): the picture is drawn through this, and a
     * touch comes back through its inverse. Guarded by lock; `posed` false: seen from the front.
     */
    private final android.graphics.Matrix pose = new android.graphics.Matrix(), poseBack = new android.graphics.Matrix();
    private boolean posed, away;  // away: its back is to the eye, and nothing of it shows
    private static final int MAX_FINGERS = 5;
    /** How near the top or bottom edge, in mm of this screen's glass, a finger comes down to be taken for one coming in over it. */
    private static final float RIM_MM = 5f;
    /** Android caps system back-gesture exclusion to 200 dp vertically per edge. */
    private static final float GESTURE_EXCLUSION_HEIGHT_DP = 200f;
    private static final float GESTURE_EXCLUSION_WIDTH_DP = 48f;
    private static final long SPLASH_AFTER_MS = 300, SPLASH_FADE_MS = 500;
    /** How wide the robot is, of the panel. */
    private static final float SPLASH_WIDTH = 0.22f;
    /** How long iOS may take to say it is ready, once there (the first boot of a Data volume takes minutes). */
    private static final long READY_AT_LATEST_MS = 120_000;
    /** A watch's system has nothing of ours in it to say so: it is taken to be up this long after it is there. */
    private static final long WATCH_READY_MS = 45_000;
    private final long readyAtLatest;
    /**
     * After iOS's word: frames that stop for QUIET_MS have taken the Apple logo away; ones that
     * keep coming have after MOVING_MS; with none at all it is gone NO_FRAMES_MS after the word.
     */
    private static final long QUIET_MS = 300, MOVING_MS = 1500, NO_FRAMES_MS = 3000;

    private final Object lock = new Object();
    private Bitmap frame;              // guarded by lock
    private boolean surfaceReady;      // guarded by lock
    private volatile boolean panelOn = true;
    private boolean connected;
    private boolean ready;             // guarded by lock; iOS said its Home Screen is up
    private long connectedAt;          // guarded by lock
    // Guarded by lock: the frames after iOS's word, how many there were then, how many were last
    // seen and when, and when the first after it came (0: none yet).
    private long readyAt, framesAtReady, framesSeen, lastFrameAt, firstFrameAt;
    private long linkFrames;           // guarded by lock: the ones the link brought
    // The host pictures' size the rectangle was made for (0 where it is not made for them: the
    // link's frames, a watch, no link). Main thread's; the link's reads it and posts back.
    private volatile long laidOutSize;
    private final RectF screen = new RectF();
    private int exclusionWidth, exclusionHeight;  // main thread: last bounds sent to gesture exclusion
    private float exclusionDensity;
    private boolean exclusionActive;   // main thread: whether non-empty exclusion rects are applied
    private final AtomicBoolean exclusionRefreshQueued = new AtomicBoolean();
    private final Runnable exclusionRefresh = () -> {
        exclusionRefreshQueued.set(false);
        if (Build.VERSION.SDK_INT >= 29) updateGestureExclusion(getWidth(), getHeight());
    };
    private final Paint bitmapPaint = new Paint(Paint.FILTER_BITMAP_FLAG);
    private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final int[] pointerOfFinger = new int[MAX_FINGERS];
    /** Where each finger last was on the panel (0 to 1 each way), for a cancel that no event brings. */
    private final float[] fingerX = new float[MAX_FINGERS], fingerY = new float[MAX_FINGERS];
    /**
     * The GPU layer's count of frames when this boot began (clearFailure): a frame since then is
     * this boot's own, and the layer shows the panel. The count is the process's and never goes
     * back, so a boot whose window server draws on the processor is not taken for the one before.
     */
    private static volatile long layerFramesAtBoot;
    private boolean waking;            // main thread: the touch under way is the side button
    private volatile String status = "", statusDetail = "";  // none for an ordinary boot
    private volatile boolean failed;  // the boot ended: the word and its reason are the screen, and the layer is hidden
    private final Object drawLock = new Object();  // one drawing at a time: the link's thread, the main one, a boot's
    private PanelLink link;

    private final BootAnimation animation = new BootAnimation();
    private long downSince = SystemClock.uptimeMillis();  // guarded by lock; when iOS was last seen missing
    private long splashStart;          // guarded by lock; when the animation began, 0 while it is not shown
    private long splashFade;           // guarded by lock; when it began to fade into the picture, or 0
    private boolean ticking;           // main thread: a frame callback is pending
    private final Choreographer.FrameCallback tick = nanos -> {
        ticking = false;
        draw();
        keepMoving();
    };

    PanelView(Context context) {
        super(context);
        Device device = Device.current(context);
        defaultAspect = device.aspect;
        watch = device == Device.WATCH;
        readyAtLatest = watch ? WATCH_READY_MS : READY_AT_LATEST_MS;
        getHolder().addCallback(this);
        textPaint.setColor(Color.LTGRAY);
        textPaint.setTextAlign(Paint.Align.CENTER);
        java.util.Arrays.fill(pointerOfFinger, -1);
    }

    /** What the screen says while there is no picture. */
    void setStatus(String line, String detail) {
        status = line;
        statusDetail = detail;
        draw();
    }

    /** The boot ended before the Home Screen: the reason takes the screen, frames or not. */
    void showFailure(String line, String detail) {
        status = line;
        statusDetail = detail;
        failed = true;  // the layer stays the guest's: failed hides it in draw and placeLayer
        draw();
    }

    /** A new boot: the failure the last one ended with goes. */
    void clearFailure() {
        layerFramesAtBoot = DisplayLink.frames();
        failed = false;
        status = "";
        statusDetail = "";
        draw();
    }

    void setLink(PanelLink link) {
        synchronized (lock) { this.link = link; }
        onConnection(link, false);
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        int hz = requestedHz;
        if (hz > 0) onRefreshRate(hz);
    }

    // ---- drawing ----

    @Override
    protected void onLayout(boolean changed, int left, int top, int right, int bottom) {
        super.onLayout(changed, left, top, right, bottom);
        if (Build.VERSION.SDK_INT >= 29) updateGestureExclusion(right - left, bottom - top);
    }

    /** Refreshes side back-gesture exclusion on the main thread whenever guest visibility changes. */
    private void refreshGestureExclusion() {
        if (Build.VERSION.SDK_INT < 29) return;
        if (Looper.myLooper() == Looper.getMainLooper()) {
            updateGestureExclusion(getWidth(), getHeight());
        } else if (exclusionRefreshQueued.compareAndSet(false, true)) {
            post(exclusionRefresh);
        }
    }

    /**
     * Excludes the middle 200 dp of the left edge (Android's per-edge cap) from system Back
     * gestures while iOS is showing, and clears exclusions while iOS is unavailable so Android
     * Back still exits the task during boot, sleep, or disconnect. The right edge is left to
     * Android along its whole length: a back from it is iOS's Home (MainActivity), which a strip
     * of the edge where it did nothing would make hard to find. That costs the few swipes iOS
     * apps take from the right edge (Safari's forward): they reached iOS in that strip alone
     * before, and reach it nowhere on the edge now.
     */
    @android.annotation.TargetApi(29)
    private void updateGestureExclusion(int width, int height) {
        if (!showsIos()) {
            if (exclusionActive || exclusionWidth != 0) {
                exclusionActive = false;
                exclusionWidth = exclusionHeight = 0;
                setSystemGestureExclusionRects(Collections.emptyList());
            }
            return;
        }
        if (width <= 0 || height <= 0) return;
        float density = getResources().getDisplayMetrics().density;
        if (exclusionActive && width == exclusionWidth && height == exclusionHeight
                && density == exclusionDensity) return;
        int exclW = Math.min(width / 2, (int) Math.ceil(GESTURE_EXCLUSION_WIDTH_DP * density));
        int exclH = Math.min(height, (int) (GESTURE_EXCLUSION_HEIGHT_DP * density));
        if (exclW <= 0 || exclH <= 0) return;
        exclusionActive = true;
        exclusionWidth = width;
        exclusionHeight = height;
        exclusionDensity = density;
        int exclTop = (height - exclH) / 2;
        setSystemGestureExclusionRects(Collections.singletonList(
                new Rect(0, exclTop, exclW, exclTop + exclH)));
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        synchronized (lock) {
            surfaceReady = true;
            downSince = SystemClock.uptimeMillis();  // nobody saw how long it has been down
        }
        DisplayLink.surface(this, holder.getSurface());
        placeLayer();
        int hz = requestedHz;
        if (hz > 0) onRefreshRate(hz);
        draw();
        keepMoving();
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        layoutScreen(width, height);
        draw();
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        DisplayLink.surface(this, null);
        synchronized (lock) {
            surfaceReady = false;
        }
    }

    /** The panel's rectangle: as large as fits, in the middle. */
    private void layoutScreen(int width, int height) {
        float aspect = defaultAspect;
        int panelWidth = 0, panelHeight = 0;
        long hostSize = 0;  // the host's, where the layout is made for it
        synchronized (lock) {
            if (frame != null) {
                aspect = (float) frame.getWidth() / frame.getHeight();
                panelWidth = frame.getWidth();
                panelHeight = frame.getHeight();
            }
        }
        if (panelWidth == 0 && !watch) {
            // Hardware rendering: the pictures go to the layer, not through the link's frames, so
            // the shape is the one the host's pictures carry, which is the guest's panel. Without
            // it the panel keeps the shape Device gives: the iPhone's, however the guest draws.
            // A watch keeps Device's: the GPU's host draws the iPhone's panel there too, and the
            // case around the panel is sized from the watch's own (WatchCase).
            hostSize = DisplayLink.frameSize();
            int w = (int) (hostSize >>> 32), h = (int) hostSize;
            if (w > 0 && h > 0) {
                aspect = (float) w / h;
                panelWidth = w;
                panelHeight = h;
            } else {
                hostSize = 0;
            }
        }
        float w = Math.min(width, height * aspect), h;
        if (watch) {
            w *= WATCH_FILL;
            if (panelWidth == 0) panelWidth = Device.WATCH.panelWidth;
            // Whole pixels where there is room for two or more of them; a small window takes what fits.
            if (w >= 2 * panelWidth) w = (float) Math.floor(w / panelWidth) * panelWidth;
        }
        h = w / aspect;
        pixelScale = panelWidth > 0 ? w / panelWidth : 0;
        laidOutSize = hostSize;  // 0 where the rectangle is not made for the host's pictures
        float left = (width - w) / 2, top = (height - h) / 2;
        synchronized (lock) {
            screen.set(left, top, left + w, top + h);
            outline.rewind();
            if (watch) outline.addRoundRect(screen, w * WATCH_CORNER, w * WATCH_CORNER, android.graphics.Path.Direction.CW);
        }
        placeLayer();
        Runnable told = onLayout;
        if (told != null) post(told);
    }

    /**
     * How the panel is seen (null: from the front), as WatchCase sees its case; `away` where
     * the watch has its back to the eye (or its edge): nothing of the panel shows then, and
     * no touch reaches it.
     */
    void pose(android.graphics.Matrix m, boolean away) {
        boolean hidden;
        synchronized (lock) {
            boolean was = this.away;
            posed = m != null && m.invert(poseBack);
            if (posed) pose.set(m);
            this.away = away || (m != null && !posed);
            hidden = this.away && !was;
        }
        if (hidden) cancelTouches();  // no later event of theirs reaches iOS: they end here
        draw();
    }

    /**
     * Whether the panel can be seen from an angle: what the link brings is drawn here and can;
     * the GPU's layer is the system's, which lays it flat. A layer that starts to show after
     * the watch was turned lies flat at once all the same: draw and onTouchEvent ask this for
     * themselves, and WatchCase, which looks again while it is turned, straightens its case.
     */
    boolean canPose() {
        return DisplayLink.frames() == layerFramesAtBoot;
    }

    /** Every touch iOS has of this view ends, cancelled where it last was; the side button held by one, too. */
    private void cancelTouches() {
        if (link == null) return;
        long now = SystemClock.uptimeMillis() * 1000000L;  // the clock of a touch's own time
        for (int f = 0; f < MAX_FINGERS; f++) {
            if (pointerOfFinger[f] < 0) continue;  // free, or the back gesture's own
            link.touch(now, f, PanelLink.CANCEL, fingerX[f], fingerY[f]);
            pointerOfFinger[f] = -1;
        }
        if (waking) {
            waking = false;
            refreshGestureExclusion();
            link.key(PanelLink.USAGE_POWER, false);
        }
    }

    /** The panel's rectangle in this view, and how many of this screen's pixels one of its own is. */
    void screen(RectF out) {
        synchronized (lock) { out.set(screen); }
    }

    float pixelScale() {
        return pixelScale;
    }

    /** Told (on the main thread) when the panel's rectangle changes. */
    void onLayout(Runnable r) {
        onLayout = r;
    }

    /** Where the GPU's own pictures go, when the host sends those (DisplayLink), and how much they show. */
    private void placeLayer() {
        int l, t, w, h;
        float alpha;
        synchronized (lock) {
            l = Math.round(screen.left);
            t = Math.round(screen.top);
            w = Math.round(screen.width());
            h = Math.round(screen.height());
            alpha = shown(SystemClock.uptimeMillis());
        }
        // A failure keeps the layer hidden here too: a relayout or a power update must not
        // bring it back over the reason.
        DisplayLink.alpha(this, failed ? 0 : alpha);
        DisplayLink.panel(this, l, t, w, h, panelOn);
    }

    private void draw() {
        synchronized (drawLock) {  // the link's thread, the main one and a boot's all draw
            float alpha;
            boolean byFrame;
            synchronized (lock) {
                if (!surfaceReady) return;
                byFrame = frame == null;  // the link's pictures, not the GPU's, are the panel here
            }
            // The link's frames give the shape once they come; under hardware rendering none do,
            // so the shape is the size its pictures carry, and a size that is not the one the
            // rectangle was made for makes it again (the first picture comes after the surface's
            // first layout; the app coming back to the front makes one too).
            if (byFrame) layoutByFrameSize();
            synchronized (lock) {
                if (!surfaceReady) return;
                Canvas c = getHolder().lockHardwareCanvas();
                if (c == null) return;
                try {
                    c.drawColor(Color.BLACK);
                    c.save();
                    boolean turned = canPose();  // under the GPU's layer the panel lies flat
                    if (posed && turned) c.concat(pose);
                    if (away && turned) c.clipRect(0, 0, 0, 0);
                    else if (watch) c.clipPath(outline); else c.clipRect(screen);
                    long now = SystemClock.uptimeMillis();
                    float shown = iosShown(now);
                    if (failed) {
                        // The boot ended and the Home Screen never came: the reason is the screen,
                        // whatever the link still sends from a panel that answers but went nowhere.
                        drawFailure(c);
                    } else {
                        // The frames the link brings are under the animation, which fades off them;
                        // the GPU's layer is over it and fades in instead (placeLayer), the animation
                        // whole under it.
                        if (frame != null && panelOn && shown > 0) c.drawBitmap(frame, null, screen, bitmapPaint);
                        if (splashStart != 0) drawSplash(c, splashTime(now), frame != null ? 1 - shown : 1);
                    }
                    c.restore();
                } finally {
                    getHolder().unlockCanvasAndPost(c);
                }
                alpha = shown(SystemClock.uptimeMillis());
            }
            // A failure shows nothing of the GPU's own layer, whatever the link says it has
            // ready: the reason is the screen.
            DisplayLink.alpha(this, failed ? 0 : alpha);
            refreshGestureExclusion();
        }
    }

    /**
     * The boot ended before the Home Screen: what failed, and the log's word on it, where the
     * picture would be. The link can still answer (a panel that never reached SpringBoard):
     * frames do not take this away.
     */
    private void drawFailure(Canvas c) {
        textPaint.setAlpha(230);
        textPaint.setTextAlign(Paint.Align.CENTER);
        textPaint.setTextSize(screen.width() * 0.045f);
        c.drawText(status, screen.centerX(), screen.centerY() - screen.width() * 0.03f, textPaint);
        textPaint.setTextSize(screen.width() * 0.03f);
        float room = screen.width() * 0.92f;
        String said = statusDetail;  // one read: a boot's word can land meanwhile
        android.text.TextPaint line = new android.text.TextPaint(textPaint);
        line.setTextAlign(Paint.Align.LEFT);
        android.text.StaticLayout detail = android.text.StaticLayout.Builder
                .obtain(said, 0, said.length(), line, (int) room)
                .setAlignment(android.text.Layout.Alignment.ALIGN_CENTER)
                .setMaxLines(3)
                .setEllipsize(android.text.TextUtils.TruncateAt.END)
                .build();
        c.save();
        c.translate(screen.centerX() - room / 2, screen.centerY());
        detail.draw(c);
        c.restore();
    }

    /**
     * Lays the panel out again where the host's pictures are a size the rectangle was not made
     * for. The main thread's: the link calls it through DisplayLink.onFrameSize, and a draw does
     * it too, for a picture that came while the view was drawing.
     */
    void layoutByFrameSize() {
        long size = DisplayLink.frameSize();
        if (size == 0 || size == laidOutSize || watch) return;
        if (getWidth() <= 0 || getHeight() <= 0) return;
        layoutScreen(getWidth(), getHeight());
    }

    /** Keeps the picture moving while the animation tells its story or fades, or may soon start. */
    private void keepMoving() {
        boolean moving;
        synchronized (lock) {
            long now = SystemClock.uptimeMillis();
            boolean up = up(now);
            moving = surfaceReady && (splashStart == 0 ? !up
                    : splashFade != 0 || up || now - splashStart < (long) (BootAnimation.INTRO * 1000));
        }
        if (moving && !ticking) {
            ticking = true;
            Choreographer.getInstance().postFrameCallback(tick);
        }
    }

    /** How far into its story the animation is at `now`, in seconds: it holds still at the end. Holds lock. */
    private float splashTime(long now) {
        return Math.min(BootAnimation.INTRO, (now - splashStart) / 1000f);
    }

    /**
     * How much of iOS shows at `now`, from 0 (the animation alone) to 1 (iOS alone), and
     * the animation's state moved on to then. Holds lock.
     */
    private float iosShown(long now) {
        if (!up(now)) {
            splashFade = 0;
            if (splashStart == 0 && now - downSince >= SPLASH_AFTER_MS) splashStart = now;
        } else if (splashStart != 0) {
            if (splashFade == 0 && homeShown(now) && now - splashStart >= (long) (BootAnimation.INTRO * 1000))
                splashFade = now;
            if (splashFade != 0 && now - splashFade >= SPLASH_FADE_MS) splashStart = splashFade = 0;
        }
        return shown(now);
    }

    /** The Apple logo is gone from iOS's screen, the Home Screen there (class comment). Holds lock. */
    private boolean homeShown(long now) {
        if (!ready) return true;  // up without a word (READY_AT_LATEST_MS): no telling
        long frames = DisplayLink.frames() + linkFrames;
        if (frames != framesSeen) {
            framesSeen = frames;
            lastFrameAt = now;
            if (firstFrameAt == 0 && frames != framesAtReady) firstFrameAt = now;
        }
        if (firstFrameAt == 0) return now - readyAt >= NO_FRAMES_MS;
        return now - lastFrameAt >= QUIET_MS || now - firstFrameAt >= MOVING_MS;
    }

    /** iOS is there with its Home Screen (or should be by now). Holds lock. */
    private boolean up(long now) {
        return connected && (ready || now - connectedAt >= readyAtLatest);
    }

    /** iosShown without moving anything on. Holds lock. */
    private float shown(long now) {
        if (splashStart == 0) return up(now) ? 1 : 0;  // not yet started: black
        return splashFade == 0 ? 0 : Math.min(1, (float) (now - splashFade) / SPLASH_FADE_MS);
    }

    /** The animation `t` seconds in, over the panel; under it, once its story is told, the status. */
    private void drawSplash(Canvas c, float t, float opacity) {
        int saved = opacity < 1 ? c.saveLayerAlpha(screen, (int) (255 * opacity)) : c.save();
        c.drawColor(Color.BLACK);
        float unit = screen.width() * SPLASH_WIDTH / BootAnimation.WIDTH;
        float cy = screen.centerY() - (BootAnimation.TOP + BootAnimation.BOTTOM) / 2 * unit;
        animation.draw(c, screen.centerX(), cy, unit, t);
        float told = Math.max(0, Math.min(1, (t - BootAnimation.INTRO + 0.6f) / 0.6f));
        if (told > 0) {
            float y = cy + BootAnimation.BOTTOM * unit + screen.width() * 0.14f;
            textPaint.setAlpha((int) (200 * told));
            textPaint.setTextSize(screen.width() * 0.045f);
            c.drawText(status, screen.centerX(), y, textPaint);
            textPaint.setTextSize(screen.width() * 0.03f);
            // The detail is a line of the log: a boot's failure can be longer than the panel is
            // wide, and its start - the process and its signal - is what is looked for. Two
            // lines, the second cut short, rather than one that loses both ends.
            float room = screen.width() * 0.92f;
            String said = statusDetail;  // one read: a boot's word can land meanwhile
            android.text.TextPaint line = new android.text.TextPaint(textPaint);
            line.setTextAlign(Paint.Align.LEFT);
            android.text.StaticLayout detail = android.text.StaticLayout.Builder
                    .obtain(said, 0, said.length(), line, (int) room)
                    .setAlignment(android.text.Layout.Alignment.ALIGN_CENTER)
                    .setMaxLines(2)
                    .setEllipsize(android.text.TextUtils.TruncateAt.END)
                    .build();
            c.save();
            c.translate(screen.centerX() - room / 2, y + screen.width() * 0.07f - line.getTextSize());
            detail.draw(c);
            c.restore();
        }
        c.restoreToCount(saved);
    }

    // ---- the link (its reader thread) ----

    @Override
    public void onFrame(int width, int height, ByteBuffer pixels) {
        boolean resized = false;
        synchronized (lock) {
            if (frame == null || frame.getWidth() != width || frame.getHeight() != height) {
                frame = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888);
                resized = true;
            }
            frame.copyPixelsFromBuffer(pixels);
            ++linkFrames;
        }
        if (resized) layoutScreen(getWidth(), getHeight());
        draw();
    }

    @Override
    public void onPower(boolean on) {
        panelOn = on;
        placeLayer();
        draw();
        refreshGestureExclusion();
    }

    /**
     * iOS draws `hz` times a second at most: this window asks for the mode of the screen that
     * refreshes so (the slowest that is fast enough, of those as large as the one it is in),
     * and the layer of the GPU's pictures for that rate. What the system gives is its to say.
     */
    @Override
    public void onRefreshRate(int hz) {
        requestedHz = hz;
        DisplayLink.frameRate(this, hz);
        post(() -> {
            Display display = getDisplay();
            if (display == null || !(getContext() instanceof Activity)) return;
            Display.Mode now = display.getMode(), best = null;
            for (Display.Mode m : display.getSupportedModes()) {
                if (m.getPhysicalWidth() != now.getPhysicalWidth() || m.getPhysicalHeight() != now.getPhysicalHeight())
                    continue;
                boolean enough = m.getRefreshRate() > hz - 1, bestEnough = best != null && best.getRefreshRate() > hz - 1;
                if (best == null || (enough && !bestEnough)
                        || (enough == bestEnough && (enough ? m.getRefreshRate() < best.getRefreshRate()
                                                            : m.getRefreshRate() > best.getRefreshRate())))
                    best = m;
            }
            if (best == null) return;
            Window window = ((Activity) getContext()).getWindow();
            WindowManager.LayoutParams attrs = window.getAttributes();
            if (attrs.preferredDisplayModeId == best.getModeId()) return;
            attrs.preferredDisplayModeId = best.getModeId();
            window.setAttributes(attrs);
        });
    }

    @Override
    public void onConnection(PanelLink source, boolean isConnected) {
        synchronized (lock) {
            if (link != source) return;
            long now = SystemClock.uptimeMillis();
            boolean wasUp = up(now);
            connected = isConnected;
            connectedAt = now;
            if (wasUp) downSince = now;
        }
        if (isConnected) postDelayed(() -> { draw(); keepMoving(); }, readyAtLatest);
        if (!isConnected) java.util.Arrays.fill(pointerOfFinger, -1);
        draw();
        post(this::keepMoving);
        refreshGestureExclusion();
    }

    /** Whether iOS's Home Screen is up, its boot screen gone (HomeReady). Any thread. */
    void onReady(boolean isReady) {
        synchronized (lock) {
            long now = SystemClock.uptimeMillis();
            boolean wasUp = up(now);
            if (isReady && !ready) {
                readyAt = now;
                framesAtReady = framesSeen = DisplayLink.frames() + linkFrames;
                firstFrameAt = 0;
            }
            ready = isReady;
            if (wasUp && !up(now)) downSince = now;
        }
        draw();
        post(this::keepMoving);
        refreshGestureExclusion();
    }

    // ---- touches ----

    private int fingerOf(int pointerId, boolean assign) {
        for (int f = 0; f < MAX_FINGERS; ++f)
            if (pointerOfFinger[f] == pointerId) return f;
        if (assign)
            for (int f = 0; f < MAX_FINGERS; ++f)
                if (pointerOfFinger[f] < 0) {
                    pointerOfFinger[f] = pointerId;
                    return f;
                }
        return -1;
    }

    /** When a touch sample was taken, on the monotonic clock: what iOS takes a finger's speed from. */
    private static long timeOf(MotionEvent e) {
        return android.os.Build.VERSION.SDK_INT >= 34 ? e.getEventTimeNanos() : e.getEventTime() * 1000000L;
    }

    private static long timeOf(MotionEvent e, int h) {
        return android.os.Build.VERSION.SDK_INT >= 34 ? e.getHistoricalEventTimeNanos(h) : e.getHistoricalEventTime(h) * 1000000L;
    }

    /**
     * Of a finger's first sample: the top or bottom edge where it came down this close to it.
     * iOS goes Home, opens Control Center and so on only for a finger that comes in over the
     * edge, as an iPhone's glass reports one: at its rim (ikernel takes 2 mm of the panel for
     * that). Android's screens report a finger's first contact further in: an S25 Ultra 50 to
     * 65 px of 3120 above the bottom, 3 mm, and iOS took the swipe Home that began there for
     * one on the content. How far in depends on the glass, not on iOS's panel, so the band is
     * in mm of this screen. 5 mm of it are within the safe areas iOS keeps clear of controls
     * (the Home indicator's, the status bar's) on any phone's screen.
     */
    private float atRim(float py) {
        android.util.DisplayMetrics m = getResources().getDisplayMetrics();
        float dpi = m.ydpi >= 100 && m.ydpi <= 1000 ? m.ydpi : m.densityDpi;  // some report no ydpi
        float band = RIM_MM / 25.4f * dpi;
        synchronized (lock) {
            if (py >= screen.bottom - band) return screen.bottom;
            if (py <= screen.top + band) return screen.top;
            return py;
        }
    }

    private void send(long nanos, int finger, int phase, float px, float py) {
        float x, y;
        synchronized (lock) {
            x = (px - screen.left) / screen.width();
            y = (py - screen.top) / screen.height();
        }
        fingerX[finger] = Math.max(0f, Math.min(1f, x));
        fingerY[finger] = Math.max(0f, Math.min(1f, y));
        link.touch(nanos, finger, phase, fingerX[finger], fingerY[finger]);
    }

    // ---- Android's back ----
    //
    // iOS has no back key: its back is the swipe in from the left edge (a navigation stack
    // pops, Safari goes back a page). Android's back gesture from the left edge becomes that
    // swipe as it happens (MainActivity passes on the system's progress), so the page follows
    // the finger. A back with no gesture to follow (the button) does nothing.

    /** A finger slot held by the back swipe, not by a pointer. */
    private static final int SYNTHETIC = -2;
    /** Where a committed back's finger leaves the glass, at least: past iOS's halfway. */
    private static final float BACK_COMMIT_X = 0.6f;
    private static final int BACK_END_STEPS = 4;
    private static final long BACK_END_STEP_MS = 12;
    private int backFinger = -1;       // main thread: the slot of the swipe under way
    private boolean backEnding;        // main thread: it is moving to its end
    private float backX, backY;        // where it is on the panel, 0..1

    /**
     * A back gesture begins from the left or the right edge, the finger at (touchX, touchY)
     * on this view. False if there is no iOS on the panel to take it.
     */
    boolean backStart(float touchX, float touchY) {
        if (!showsIos()) return false;
        if (backFinger >= 0) return true;  // the last one is still ending
        int f = fingerOf(SYNTHETIC, true);
        if (f < 0) return true;  // every finger down
        backFinger = f;
        backEnding = false;
        backX = 0f;
        backY = panelY(touchY);
        link.touch(0, f, PanelLink.DOWN, 0f, backY);  // at the rim: iOS sees a finger come in over the edge
        backMove(touchX, touchY);
        return true;
    }

    /** The finger moved: as far from the panel's left edge as it is from the edge it came in at. */
    void backMove(float touchX, float touchY) {
        if (!backHeld() || backEnding) return;
        float x;
        synchronized (lock) {
            x = (touchX - screen.left) / screen.width();
        }
        backX = Math.max(0f, Math.min(1f, x));
        backY = panelY(touchY);
        link.touch(0, backFinger, PanelLink.MOVE, backX, backY);
    }

    /**
     * The gesture ends: committed, the finger flicks on past halfway (whatever Android
     * decided, iOS decides again from where the finger leaves and how fast); cancelled, it
     * goes back to the edge, and the page with it.
     */
    void backEnd(boolean commit) {
        if (!backHeld() || backEnding) return;
        backEnding = true;
        final int f = backFinger;
        final float from = backX, to = commit ? Math.max(backX, BACK_COMMIT_X) : 0f;
        for (int s = 1; s <= BACK_END_STEPS; ++s) {
            final int step = s;
            postDelayed(() -> {
                if (backFinger != f || !backHeld()) return;
                backX = from + (to - from) * step / BACK_END_STEPS;
                link.touch(0, f, PanelLink.MOVE, backX, backY);
                if (step == BACK_END_STEPS) {
                    link.touch(0, f, PanelLink.UP, backX, backY);
                    pointerOfFinger[f] = -1;
                    backFinger = -1;
                }
            }, s * BACK_END_STEP_MS);
        }
    }

    /** iOS is on the panel, to take a back gesture. */
    boolean showsIos() {
        if (link == null || !panelOn || waking) return false;
        synchronized (lock) {
            return connected && splashStart == 0;
        }
    }

    /** The back swipe holds its slot still (a lost link frees every slot). */
    private boolean backHeld() {
        if (backFinger >= 0 && pointerOfFinger[backFinger] != SYNTHETIC) backFinger = -1;
        return backFinger >= 0;
    }

    private float panelY(float py) {
        synchronized (lock) {
            return Math.max(0f, Math.min(1f, (py - screen.top) / screen.height()));
        }
    }

    static final int EDGE_NONE = 0, EDGE_LEFT = 1, EDGE_RIGHT = 2;
    /** How far from a side edge a finger comes down for Android's back gesture, at most. */
    private static final float BACK_EDGE_DP = 64f;
    private float downX = -1;  // main thread: where the touch under way came down, -1: none
    private int takenEdge;     // main thread: see takenEdge()

    /**
     * Before Android 14 a back says nothing of its gesture. But the gesture begins as a touch
     * of this view's, which Android takes away (ACTION_CANCEL) once it sees a back in it: where
     * that touch came down says the edge.
     */
    private void noteEdge(MotionEvent e) {
        int action = e.getActionMasked();
        if (action == MotionEvent.ACTION_DOWN) {
            downX = e.getX();
            takenEdge = EDGE_NONE;
        } else if (action == MotionEvent.ACTION_UP) {
            downX = -1;
        } else if (action == MotionEvent.ACTION_CANCEL && downX >= 0) {
            float edge = Math.min(getWidth() / 4f, BACK_EDGE_DP * getResources().getDisplayMetrics().density);
            takenEdge = downX <= edge ? EDGE_LEFT : downX >= getWidth() - edge ? EDGE_RIGHT : EDGE_NONE;
            downX = -1;
        }
    }

    /**
     * The side edge at which the last touch came down, if Android took that touch away and none
     * has come down since (EDGE_NONE otherwise): the edge of the back gesture that ends now.
     * Asked once: the answer is forgotten.
     */
    int takenEdge() {
        int edge = takenEdge;
        takenEdge = EDGE_NONE;
        return edge;
    }

    @Override
    public boolean onTouchEvent(MotionEvent e) {
        noteEdge(e);  // before the pose: the edge is this screen's, not the turned panel's
        android.graphics.Matrix back = null;
        if (canPose()) {  // the GPU's layer lies flat, whatever the pose was when it came
            synchronized (lock) {
                if (away) return true;
                if (posed) back = new android.graphics.Matrix(poseBack);
            }
        }
        if (back == null) return touch(e);
        MotionEvent on = MotionEvent.obtain(e);  // where the finger is on the panel as it is turned
        on.transform(back);
        try {
            return touch(on);
        } finally {
            on.recycle();
        }
    }

    private boolean touch(MotionEvent e) {
        if (link == null) return false;
        int action = e.getActionMasked();
        if (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_MOVE) DisplayLink.boost();
        synchronized (lock) {
            if (splashStart != 0) {  // the animation covers the panel: iOS gets no touch it cannot show
                if (up(SystemClock.uptimeMillis()) && splashFade == 0 && action == MotionEvent.ACTION_DOWN) {
                    splashFade = SystemClock.uptimeMillis();  // iOS is up: one cuts the story short
                    post(this::keepMoving);
                }
                return true;
            }
        }
        // A dark panel (a phone left with its lock screen): the touch that finds it so is the
        // side button, held for as long as the finger is down, and iOS sees no touch of it.
        if (action == MotionEvent.ACTION_DOWN && !panelOn) {
            waking = true;
            refreshGestureExclusion();
            link.key(PanelLink.USAGE_POWER, true);
        }
        if (waking) {
            if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                waking = false;
                refreshGestureExclusion();
                link.key(PanelLink.USAGE_POWER, false);
            }
            return true;
        }
        if (action == MotionEvent.ACTION_DOWN) GpuWarm.touch(getContext());  // what it starts comes once it lifts or moves
        switch (action) {
            case MotionEvent.ACTION_DOWN:
            case MotionEvent.ACTION_POINTER_DOWN: {
                int i = e.getActionIndex();
                int f = fingerOf(e.getPointerId(i), true);
                if (f >= 0) send(timeOf(e), f, PanelLink.DOWN, e.getX(i), atRim(e.getY(i)));
                break;
            }
            case MotionEvent.ACTION_MOVE:
                // Every sample the system batched, so fast swipes keep their shape, each with
                // its own time and in the order of those: they all arrive in one moment.
                for (int h = 0; h <= e.getHistorySize(); ++h) {
                    boolean last = h == e.getHistorySize();
                    long at = last ? timeOf(e) : timeOf(e, h);
                    for (int i = 0; i < e.getPointerCount(); ++i) {
                        int f = fingerOf(e.getPointerId(i), false);
                        if (f < 0) continue;
                        if (last) send(at, f, PanelLink.MOVE, e.getX(i), e.getY(i));
                        else send(at, f, PanelLink.MOVE, e.getHistoricalX(i, h), e.getHistoricalY(i, h));
                    }
                }
                break;
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_POINTER_UP: {
                int i = e.getActionIndex();
                int f = fingerOf(e.getPointerId(i), false);
                if (f >= 0) {
                    send(timeOf(e), f, PanelLink.UP, e.getX(i), e.getY(i));
                    pointerOfFinger[f] = -1;
                }
                break;
            }
            case MotionEvent.ACTION_CANCEL:
                for (int i = 0; i < e.getPointerCount(); ++i) {
                    int f = fingerOf(e.getPointerId(i), false);
                    if (f >= 0) {
                        send(timeOf(e), f, PanelLink.CANCEL, e.getX(i), e.getY(i));
                        pointerOfFinger[f] = -1;
                    }
                }
                break;
            default:
                break;
        }
        return true;
    }
}
