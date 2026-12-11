// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import java.io.Closeable;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;

/**
 * Where the phone's linear actuator ends: iOS's haptics, which it plays as a waveform on an
 * audio device (guest/audio). Android has no way to play a waveform on a motor, so this finds
 * the events in it (HapticDetector) and plays those (Haptics). The app listens while it is on
 * the screen; the guest's driver connects each time iOS starts the actuator (open_haptic in
 * kernel/bsd.cpp) and sends a record each IO cycle: 16-bit samples, 48 kHz, one channel.
 */
final class HapticLink implements Closeable {
    private static final String TAG = "iDroidHaptic";
    private static final int RATE = 48000;
    private static final int STOPPED_MS = 100;  // without a record: iOS stopped the actuator
    private static final int STARTED_MS = 3000;  // of the Home Screen: iOS has started

    private final Context app;
    private final LocalSocket bound;
    private final LocalServerSocket listener;
    private final Haptics haptics;
    private volatile boolean closed;
    private LocalSocket current;  // guarded by this

    /** Null where the socket cannot be made: iOS goes without haptics. */
    static HapticLink open(Context c) {
        try {
            return new HapticLink(c);
        } catch (IOException e) {
            Log.w(TAG, "cannot serve haptics", e);
            return null;
        }
    }

    private HapticLink(Context c) throws IOException {
        app = c.getApplicationContext();
        haptics = Haptics.of(c);
        File path = new File(c.getFilesDir(), "haptic.sock");
        path.delete();  // only here: as this link closes, the next one's may be there
        bound = new LocalSocket(LocalSocket.SOCKET_SEQPACKET);
        try {
            bound.bind(new LocalSocketAddress(path.getPath(), LocalSocketAddress.Namespace.FILESYSTEM));
            listener = new LocalServerSocket(bound.getFileDescriptor());
        } catch (IOException e) {
            bound.close();
            throw e;
        }
        Thread t = new Thread(this::serve, "haptic-link");
        t.setPriority(Thread.MAX_PRIORITY);
        t.start();
    }

    @Override
    public void close() {
        synchronized (this) {
            closed = true;
            shutdown(bound.getFileDescriptor());  // ends accept()
            if (current != null) shutdown(current.getFileDescriptor());
        }
    }

    private static void shutdown(FileDescriptor fd) {
        try { Os.shutdown(fd, OsConstants.SHUT_RDWR); } catch (ErrnoException ignored) { }
    }

    private void serve() {
        try {
            while (!closed) {
                LocalSocket accepted = listener.accept();
                try (LocalSocket peer = accepted) {
                    synchronized (this) {
                        if (closed) break;
                        current = peer;
                    }
                    // As it starts, iOS takes the charger it finds for one plugged in just now, and
                    // vibrates for it, up to a second after the Home Screen is there: none of that.
                    // (The driver connects again for as long as the actuator runs.)
                    if (peer.getPeerCredentials().getUid() == android.os.Process.myUid()
                            && HomeReady.isSince(app, STARTED_MS))
                        play(peer.getFileDescriptor());
                } catch (ErrnoException | IOException e) {  // this connection's: the next may do
                    Log.w(TAG, "haptic link", e);
                } finally {
                    synchronized (this) { current = null; }
                }
            }
        } catch (IOException e) {
            if (!closed) Log.w(TAG, "haptic link closed", e);
        } finally {
            try { listener.close(); } catch (IOException ignored) { }
            try { bound.close(); } catch (IOException ignored) { }
        }
    }

    /** One connection's haptics, until it ends. */
    private void play(FileDescriptor fd) throws ErrnoException {
        HapticDetector detector = new HapticDetector(RATE, haptics);
        byte[] record = new byte[1 << 14];  // an IO cycle is 256 samples, 4096 at most
        StructPollfd poll = new StructPollfd();
        poll.fd = fd;
        poll.events = (short) OsConstants.POLLIN;
        try {
            while (!closed) {
                if (Os.poll(new StructPollfd[] {poll}, detector.active() ? STOPPED_MS : -1) == 0) {
                    detector.end();
                    continue;
                }
                int n = Os.read(fd, record, 0, record.length);
                if (n <= 0) return;
                detector.feed(record, n);
            }
        } catch (java.io.InterruptedIOException e) {
            // The connection ends with it.
        } finally {
            detector.end();
        }
    }
}
