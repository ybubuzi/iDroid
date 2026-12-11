// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.StatFs;
import android.provider.OpenableColumns;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import android.widget.Toast;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Puts IPA files into iOS (InstallActivity hands them to MainActivity, which calls this).
 * The app's part is unpacking: an IPA's Payload/ goes into iOS's inbox,
 * /private/var/mobile/Media/iDroidInbox/NAME (written as NAME.part, renamed when whole), and
 * a byte into the FIFO .wake there wakes the installer daemon in iOS
 * (guest/installer/idroid-installd.m), which installs it: its icon appears on the Home
 * Screen, or iOS says why not. While iOS is not running nobody reads the FIFO: the daemon
 * looks into the inbox when it starts.
 */
final class Installer {
    private static final String TAG = "iDroid";
    static final String ACTION = "dev.idroid.panel.netfix.INSTALL";
    private static final ExecutorService worker = Executors.newSingleThreadExecutor();

    private Installer() { }

    /** The name a content provider gives the file, or null. */
    static String displayName(Context c, Uri u) {
        if ("file".equals(u.getScheme())) return u.getLastPathSegment();
        try (Cursor cur = c.getContentResolver().query(u, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cur != null && cur.moveToFirst() && !cur.isNull(0)) return cur.getString(0);
        } catch (RuntimeException e) {
            Log.w(TAG, "no name for " + u, e);
        }
        return null;
    }

    /** Installs the files of an ACTION intent (in its clip), one after the other. */
    static void handle(Context c, Intent intent) {
        if (intent == null || !ACTION.equals(intent.getAction()) || intent.getClipData() == null) return;
        Context app = c.getApplicationContext();
        // The iPhone's inbox, whatever device the app is by the time a file is unpacked: the
        // installer daemon is the iPhone's (InstallActivity takes no file as another device).
        File home = Device.PHONE.home(app);
        ClipData clip = intent.getClipData();
        for (int i = 0; i < clip.getItemCount(); i++) {
            Uri u = clip.getItemAt(i).getUri();
            if (u != null) worker.execute(() -> install(app, home, u));
        }
    }

    private static void install(Context c, File home, Uri uri) {
        File inbox = new File(home, "root/private/var/mobile/Media/iDroidInbox");
        String name = displayName(c, uri);
        if (name == null) name = String.valueOf(uri.getLastPathSegment());
        String entry = new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.ROOT).format(new Date());
        File part = new File(inbox, entry + ".part");
        try {
            if (!inbox.isDirectory() && !inbox.mkdirs()) throw new IOException("cannot make " + inbox);
            long size = size(c, uri), free = new StatFs(inbox.getPath()).getAvailableBytes();
            if (size > 0 && size * 2 > free) {  // the app unpacked is about as big again
                toast(c, c.getString(R.string.ipa_no_space, Setup.bytes(size * 2), Setup.bytes(free)));
                return;
            }
            int found = unpack(c, uri, part);
            if (found != 0) {
                deleteAll(part);
                toast(c, c.getString(found < 0 ? R.string.ipa_not_zip : R.string.ipa_no_payload, name));
                return;
            }
            if (!part.renameTo(new File(inbox, entry))) throw new IOException("cannot rename " + part);
        } catch (IOException | SecurityException e) {
            Log.e(TAG, "cannot unpack " + uri, e);
            deleteAll(part);
            toast(c, c.getString(R.string.ipa_read_failed, name));
            return;
        }
        wake(new File(inbox, ".wake"));
    }

    /** Payload/ of the IPA into `to`. 0: done; -1: not a ZIP archive; 1: no Payload/ in it. */
    private static int unpack(Context c, Uri uri, File to) throws IOException {
        try (InputStream raw = c.getContentResolver().openInputStream(uri)) {
            if (raw == null) throw new IOException("no stream");
            ZipInputStream zip = new ZipInputStream(new BufferedInputStream(raw, 1 << 16));
            boolean any = false, payload = false;
            byte[] buf = new byte[1 << 16];
            for (ZipEntry e; (e = zip.getNextEntry()) != null; ) {
                any = true;
                if (!e.getName().startsWith("Payload/")) continue;  // iTunesMetadata, SwiftSupport, Symbols
                payload = true;
                File f = new File(to, e.getName());
                if (!f.getCanonicalPath().startsWith(to.getCanonicalPath() + File.separator)) continue;
                if (e.isDirectory()) {
                    f.mkdirs();
                    continue;
                }
                f.getParentFile().mkdirs();
                try (OutputStream out = new FileOutputStream(f)) {
                    for (int n; (n = zip.read(buf)) > 0; ) out.write(buf, 0, n);
                }
            }
            return !any ? -1 : payload ? 0 : 1;
        }
    }

    private static long size(Context c, Uri u) {
        try (Cursor cur = c.getContentResolver().query(u, new String[] {OpenableColumns.SIZE}, null, null, null)) {
            if (cur != null && cur.moveToFirst() && !cur.isNull(0)) return cur.getLong(0);
        } catch (RuntimeException e) {
            Log.w(TAG, "no size for " + u, e);
        }
        return -1;
    }

    /** A byte into the daemon's FIFO; nothing if nobody reads it (iOS not running yet). */
    private static void wake(File fifo) {
        try {
            FileDescriptor fd = Os.open(fifo.getPath(), OsConstants.O_WRONLY | OsConstants.O_NONBLOCK, 0);
            try {
                Os.write(fd, new byte[] {'\n'}, 0, 1);
            } finally {
                Os.close(fd);
            }
        } catch (ErrnoException | IOException e) {
            Log.i(TAG, "installer not running (" + e.getMessage() + "): it looks when iOS starts");
        }
    }

    private static void toast(Context c, String text) {
        Log.w(TAG, text);
        new Handler(Looper.getMainLooper()).post(() -> Toast.makeText(c, text, Toast.LENGTH_LONG).show());
    }

    private static void deleteAll(File f) {
        File[] children = f.listFiles();
        if (children != null) for (File ch : children) deleteAll(ch);
        f.delete();
    }
}
