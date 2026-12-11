// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.view.Surface;

/**
 * The panel's pictures with no copy (app/jni/display.c, kernel/display_link.h): the buffers the
 * GPU drew them into, set on a layer over the panel's view. Where the device or the system
 * has none of it (no library, Android before 10), nothing here does anything and the panel
 * shows the frames the panel link brings.
 */
final class DisplayLink {
    // The native display presents one panel. A previous Activity can destroy its surface
    // after the replacement has attached (for example after installing an update).
    private static volatile PanelView owner;

    /** Whether this device has it. */
    static final boolean LOADED = load();

    private static boolean load() {
        try {
            System.loadLibrary("idroidpanel");
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** The surface the layer lies on, or null when there is none. */
    static synchronized void surface(PanelView view, Surface surface) {
        if (!LOADED || (surface == null && owner != view)) return;
        owner = surface == null ? null : view;
        setSurface(surface);
    }

    /** The panel's rectangle on that surface, and whether the panel is on. */
    static synchronized void panel(PanelView view, int left, int top, int width, int height, boolean on) {
        if (view == owner) setPanel(left, top, width, height, on);
    }

    /** How much the layer shows, from 0 (hidden: what is under it shows) to 1. */
    static synchronized void alpha(PanelView view, float alpha) {
        if (view == owner) setAlpha(alpha);
    }

    /** How many frames the layer has been given, all told (0 where there is no layer). */
    static long frames() {
        return LOADED ? frameCount() : 0;
    }

    /**
     * The size of the picture the host's frames carry, as the last one said it: width in the
     * high half of the long, height in the low, 0 where none has come. Under hardware rendering
     * no frame reaches the panel's bitmap, so this is where its layout learns the panel's shape.
     */
    static long frameSize() {
        return LOADED ? frameSizeNative() : 0;
    }

    /**
     * Called from the link's thread when the pictures' size is new (its first, or another);
     * the panel lays out again by it. The main thread's, where there is one to post to.
     */
    private static void onFrameSize() {
        PanelView view = owner;
        if (view != null) view.post(view::layoutByFrameSize);
    }

    /** How many pictures a second the layer gets at most: what it asks the screen to refresh at. */
    static synchronized void frameRate(PanelView view, float hz) {
        if (view == owner) setFrameRate(hz);
    }

    /** Hints Android ADPF that interactive touch/gesture work is starting. */
    static void boost() {
        if (LOADED) hintBoost();
    }

    private static native void setSurface(Surface surface);

    private static native void setFrameRate(float hz);

    private static native void setAlpha(float alpha);

    private static native long frameCount();

    private static native long frameSizeNative();

    private static native void setPanel(int left, int top, int width, int height, boolean on);

    private static native void hintBoost();

    private DisplayLink() {}
}
