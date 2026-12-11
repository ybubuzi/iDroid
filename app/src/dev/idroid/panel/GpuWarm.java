// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import java.io.File;

/**
 * The GPU's clock raised as a finger comes down (app/jni/warm.c says why and how), where iOS
 * draws on the GPU: its pictures come through the display link. An empty file no-gpu-warm in
 * the app's files directory turns it off from the app's next start, for measuring without it.
 */
final class GpuWarm {
    private static Boolean off;  // main thread: read once

    private GpuWarm() { }

    /** A finger came down on iOS's panel. */
    static void touch(Context c) {
        if (DisplayLink.frames() == 0) return;  // also loads the library (DisplayLink.LOADED)
        if (off == null) off = new File(c.getFilesDir(), "no-gpu-warm").exists();
        if (!off) touch0();
    }

    private static native void touch0();
}
